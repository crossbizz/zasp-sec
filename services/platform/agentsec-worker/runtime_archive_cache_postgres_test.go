package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations/baseline"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeevent"
)

// ZASP_RUNTIME_CACHE_POSTGRES_TEST=1 go test ./agentsec-worker -run TestRuntimeArchiveCacheOnPostgres
// Requires local PostgreSQL 16+ with pgcrypto. Own the entire cluster so the
// service logins and catalog seal are exactly those of a fresh installation.
func TestRuntimeArchiveCacheOnPostgres(t *testing.T) {
	if os.Getenv("ZASP_RUNTIME_CACHE_POSTGRES_TEST") != "1" {
		t.Skip("requires disposable PostgreSQL with pgcrypto")
	}
	dsn := startSingleRecoveryScalarPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(context.Background())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE ROLE zasp_operator LOGIN CREATEROLE BYPASSRLS")
	exec("ALTER DATABASE postgres OWNER TO zasp_operator")
	installer, err := pgx.Connect(ctx, strings.Replace(dsn, "zasp_test@", "zasp_operator@", 1))
	if err != nil {
		t.Fatal(err)
	}
	defer installer.Close(context.Background())
	if err = baseline.Install(ctx, installer); err != nil {
		t.Fatal(err)
	}

	body := runtimeOTLPIndexBody()
	lease := runtimeArchiveLease(t, body)
	lease.LeaseExpiresAt = time.Now().Add(15 * time.Minute)
	key, ok := runtimeArchiveKey(lease, "runtime-evidence")
	if !ok {
		t.Fatal("invalid raw object")
	}
	var api runtimeArchiveAPI = managedRuntimeS3{&runtimeArchiveAPIStub{body: body, lease: lease}}
	var wrapper runtimeCacheKeyWrapper = &archiveCacheFixture{}
	acknowledge := func() {}
	if port := os.Getenv("ZASP_RUNTIME_CACHE_MOTO_PORT"); port != "" {
		api, wrapper, acknowledge = runtimeStorageDrill(t, ctx, port, &lease, key, body)
	}
	s3 := &runtimeReadCounter{runtimeArchiveAPI: api}
	args := pgx.NamedArgs{"o": lease.Scope.OrganizationID().String(), "w": lease.Scope.WorkspaceID().String(), "e": lease.Scope.EnvironmentID().String(), "b": lease.BatchID.String(), "g": lease.Generation, "s": strings.Split(key, "/")[5], "key": key, "ref": lease.InputReference, "version": lease.InputVersionID, "sum": lease.InputDigest[:], "size": len(body)}
	exec(`
 INSERT INTO zasp_sensors(organization_id,workspace_id,environment_id,id,name,kind,state)
 VALUES(@o,@w,@e,@s,'Cache verification','otlp','active');
 INSERT INTO zasp_sensor_tokens(organization_id,workspace_id,environment_id,sensor_id,id,salt,token_hash,expires_at)
 VALUES(@o,@w,@e,@s,@b,digest('salt','sha256'),digest('hash','sha256'),clock_timestamp()+interval '1 hour');
 INSERT INTO zasp_runtime_batch_authorities(organization_id,workspace_id,environment_id,batch_id,sensor_id,sensor_token_id,token_generation,batch_generation,
  idempotency_key,request_digest,content_digest,source_kind,payload_media_type,payload_schema_version,payload_size_bytes,event_count,
  raw_artifact_key,state)
 VALUES(@o,@w,@e,@b,@s,@b,1,@g,'runtime-cache-test-001',digest('a','sha256'),@sum,'otlp','application/json','runtime-event-v1',@size,1,@key,'uploading');
 SELECT zasp_authorization80_runtime.runtime_commit_reserved_batch(@o,@w,@e,@b,@g,digest('a','sha256'),
  'pid_70000002-0000-4000-8000-000000000010','pid_70000002-0000-4000-8000-000000000011',@ref,@key,@version,@sum,@size,'AES256');
 INSERT INTO zasp_runtime_deliveries(organization_id,workspace_id,environment_id,batch_id,batch_generation,message_id,message_digest,receive_count,
  disposition,lease_owner,lease_token,lease_expires_at,visibility_deadline)
 VALUES(@o,@w,@e,@b,@g,'sensor-delivery',digest('message','sha256'),1,'held','coordinator','coordinator-lease-fixture',
  clock_timestamp()+interval '15 minutes',clock_timestamp()+interval '15 minutes');
 `, pgx.QueryExecModeSimpleProtocol, args)
	for _, stage := range []struct {
		principal, worker string
		mode              workerMode
	}{
		{"zasp_svc_archive", "runtime-archive", workerModeRuntimeArchive},
		{"zasp_svc_index", "runtime-index", workerModeRuntimeIndex},
		{"zasp_svc_correlation", "runtime-correlate", workerModeRuntimeCorrelation},
		{"zasp_svc_runtime_projection", "runtime-project", workerModeRuntimeProjection},
		{"zasp_svc_index", "search-worker", workerModeRuntimeIndex},
	} {
		auth := runtimeArchiveCredentials{worker: stage.worker, token: "lease-token-abcdef12345"}
		if stage.worker == "search-worker" {
			auth.session, auth.token = true, "search-lease-token-0001"
			// The deployed triggers enqueue search only after a committed projection.
			exec(`
   UPDATE zasp_runtime_stage_work SET state='succeeded',completed_at=clock_timestamp() WHERE batch_id=@b AND stage='complete';
   INSERT INTO zasp_runtime_session_projection_receipts(organization_id,workspace_id,environment_id,batch_id,batch_generation,receipt_digest,event_ids)
   VALUES(@o,@w,@e,@b,@g,@sum,ARRAY['event-1']);
   UPDATE zasp_runtime_sandbox_search_outbox SET state='leased',attempt=1,worker_id='search-worker',lease_digest=digest('search-lease-token-0001','sha256'),
    lease_until=clock_timestamp()+interval '15 minutes' WHERE batch_id=@b;
   `, pgx.QueryExecModeSimpleProtocol, args)
		}
		database, err := openWorkerRuntimeDatabase(ctx, workerRuntimeConfig{
			Mode:                   stage.mode,
			DatabaseAuthority:      runtimeDatabaseAuthority(stage.mode),
			RuntimeDatabaseProfile: migrations.AuthorizationRuntimeProfileName,
			PostgresDSN:            strings.Replace(dsn, "zasp_test@", stage.principal+"@", 1),
			BatchSize:              1, PollInterval: time.Minute,
		})
		if err != nil {
			t.Fatalf("runtime profile %s: %v", stage.mode, err)
		}
		defer database.Close()
		if !auth.session {
			_, authority, _ := runtimeStageBinding(stage.mode)
			pipeline, err := runtimeevent.NewPostgresCurrentRuntimePipelineRepository(database, authority)
			if err != nil {
				t.Fatal(err)
			}
			leases, err := pipeline.ClaimStages(ctx, auth.worker, auth.token, 300, 1)
			if err != nil || len(leases) != 1 || leases[0].BatchID != lease.BatchID || leases[0].InputDigest != lease.InputDigest {
				t.Fatalf("%s could not lease the batch: %v", stage.mode, err)
			}
		}
		cache := &runtimeArchiveCache{database: database, keys: wrapper}
		reader, err := newRuntimeArchiveExecutor(runtimeArchiveExecutorConfig{API: s3, Bucket: "runtime-evidence", ExpectedOwner: "123456789012", MaximumBytes: 1 << 20, Cache: cache})
		if err != nil {
			t.Fatal(err)
		}
		invalid := auth
		invalid.token = "invalid-lease-token"
		if _, err := cache.envelope(ctx, lease, invalid, nil); err == nil {
			t.Fatalf("%s read outside its lease", stage.worker)
		}
		got, err := reader.Read(context.WithValue(ctx, runtimeArchiveLeaseKey{}, auth), lease)
		if err != nil || !bytes.Equal(got, body) || s3.getCalls != 1 {
			t.Fatalf("%s GET=%d err=%v", stage.worker, s3.getCalls, err)
		}
		clear(got)
		if !auth.session {
			// Pass the verified version on as the fixture result. The separate
			// executor test checks production receipt creation and decoding.
			exec(`
   UPDATE zasp_runtime_stage_work SET state='succeeded',lease_owner=null,lease_token=null,lease_expires_at=null,
    completed_at=clock_timestamp(),effect_digest=@sum,result_reference=@ref,result_version_id=@version,result_digest=@sum
    WHERE batch_id=@b AND state='leased';
   UPDATE zasp_runtime_stage_work SET input_digest=@sum,predecessor_digest=@sum WHERE batch_id=@b AND state='pending';
   `, pgx.QueryExecModeSimpleProtocol, args)
		}
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM zasp_runtime_archive_cache").Scan(&count); err != nil || count != 0 {
		t.Fatalf("session cache cleanup rows=%d err=%v", count, err)
	}
	acknowledge()
}

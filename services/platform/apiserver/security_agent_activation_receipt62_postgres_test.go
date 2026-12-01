package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

func TestSecurityAgentDeletedActivationReceiptPostgres(t *testing.T) {
	runOrderedProgressionFixture(t, func(_ context.Context, owner, _, api *pgx.Conn, o, w, e, testID, actor string) {
		// Give the receipt checks and three release transitions their own time after fixture setup.
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		// Install the exact original release as it existed before the receipt reader.
		release := migrations.ProductionSecurityAgentPublic()
		if err := pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, release.UpSQL()); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO zasp_ordered_public62.registration(checksum,fingerprint) VALUES($1,$2)`,
				release.Checksum(), migrations.SecurityAgentPublicFingerprint())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		public62Seed(t, ctx, owner, o, w, e, testID, actor)
		const otherEnvironment = "pid_62000000-0000-4000-8000-000000000092"
		if _, err := owner.Exec(ctx, `INSERT INTO zasp_environments(id,organization_id,workspace_id,name,environment_class)
			VALUES($3,$1,$2,'Other receipt environment','staging');
			INSERT INTO zasp_authorized_scopes(principal_id,organization_id,workspace_id,environment_id,label,permissions)
			VALUES($4,$1,$2,$3,'Other receipt environment','["view","manage_workflows","run_tests"]')`,
			pgx.QueryExecModeSimpleProtocol, o, w, otherEnvironment, actor); err != nil {
			t.Fatal(err)
		}
		key := "receipt-" + public62Definition
		const body = `{"activation":"supervised"}`
		handler, identity := orderedHTTPPostgresHandler(t, api, o, w, e, actor)
		issued := orderedHTTPCall(t, handler, identity, "activateSecurityAgent", public62Definition, body, key, 1, http.StatusOK)
		if tag, err := owner.Exec(ctx, `UPDATE zasp_security_agent_definitions SET deleted_at=clock_timestamp() WHERE definition_id=$1`, public62Definition); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("soft delete %s: %v", tag, err)
		}
		initial := public62Snapshot(t, ctx, owner)
		orderedHTTPCall(t, handler, identity, "activateSecurityAgent", public62Definition, body, key, 1, http.StatusNotFound)
		runner := precisionMigrationRunner(t, owner)
		if err := runner.UpgradeProductionSecurityAgentLegacy62Reader(ctx); err != nil {
			t.Fatal(err)
		}
		conn, err := pgx.ConnectConfig(ctx, api.Config().Copy())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		restarted, identity := orderedHTTPPostgresHandler(t, conn, o, w, e, actor)
		replay := orderedHTTPCall(t, restarted, identity, "activateSecurityAgent", public62Definition, body, key, 1, http.StatusOK)
		if replay.Body.String() != issued.Body.String() || replay.Header().Get("ETag") != `"2"` || replay.Header().Get("ETag") != issued.Header().Get("ETag") {
			t.Fatal("historical activation response changed")
		}
		orderedHTTPProof(t, ctx, owner, o, actor, "activateSecurityAgent", key, replay)
		orderedHTTPCall(t, restarted, identity, "activateSecurityAgent", public62Definition, body, key, 2, http.StatusConflict)
		repo, _ := public62GoRepository(t, conn, o, w, e, actor)
		if raw, err := repo.invoke(ctx, identity, "activate_resource", map[string]any{
			"definition_id": public62Definition, "definition_version": int64(1), "activation": "supervised", "idempotency_key": key + "-new",
		}); !errors.Is(err, ErrRepositoryNotFound) || raw != nil {
			t.Fatalf("unissued activation on a deleted definition returned %s %v", raw, err)
		}

		intent := func(caller, env, definition, requestKey string, version int) map[string]any {
			q := public62Request(o, w, env, caller, "activate_resource")
			q["definition_id"], q["definition_version"], q["activation"], q["idempotency_key"] = definition, version, "supervised", requestKey
			return q
		}
		original := intent(actor, e, public62Definition, key, 1)
		invalidMode := intent(actor, e, public62Definition, key, 1)
		invalidMode["activation"] = "draft"
		read := func(tx pgx.Tx, q map[string]any) ([]byte, error) {
			request, err := json.Marshal(q)
			if err != nil {
				return nil, err
			}
			var response []byte
			err = tx.QueryRow(ctx, migrations.SecurityAgentActivationReceipt62SQL(), release.Checksum(), migrations.SecurityAgentPublicFingerprint(),
				migrations.SecurityAgentActivationReceipt62Checksum(), migrations.SecurityAgentActivationReceipt62Fingerprint(), request).Scan(&response)
			return response, err
		}
		for _, tc := range []struct {
			name    string
			request map[string]any
			exists  bool
			code    string
		}{
			{"issued receipt", original, true, ""},
			{"unissued key", intent(actor, e, public62Definition, key+"-new", 1), false, ""},
			{"different authorized actor", intent(orderedProgressionApprover, e, public62Definition, key, 1), false, ""},
			{"different authorized environment", intent(actor, otherEnvironment, public62Definition, key, 1), false, ""},
			{"different version", intent(actor, e, public62Definition, key, 2), false, "23505"},
			{"different definition", intent(actor, e, public62Finding, key, 1), false, "23505"},
			{"invalid activation mode", invalidMode, false, "22023"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var raw []byte
				err := pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
					var lookupErr error
					raw, lookupErr = read(tx, tc.request)
					return lookupErr
				})
				if tc.code != "" {
					var sqlErr *pgconn.PgError
					if !errors.As(err, &sqlErr) || sqlErr.Code != tc.code || raw != nil {
						t.Fatalf("expected %s and no response, got %s %v", tc.code, raw, err)
					}
					return
				}
				if err != nil || (raw != nil) != tc.exists {
					t.Fatalf("historical response %s: %v", raw, err)
				}
				if !tc.exists {
					return
				}
				var persisted, got map[string]any
				var saved []byte
				if err := owner.QueryRow(ctx, `SELECT response FROM zasp_security_agent_request_receipts
					WHERE organization_id=$1 AND workspace_id=$2 AND environment_id=$3 AND principal_id=$4 AND operation='activateSecurityAgent' AND idempotency_key=$5`,
					o, w, e, actor, key).Scan(&saved); err != nil {
					t.Fatal(err)
				}
				if json.Unmarshal(saved, &persisted) != nil || json.Unmarshal(raw, &got) != nil || persisted["replayed"] != false {
					t.Fatal("invalid activation receipt")
				}
				persisted["replayed"] = true
				if !jsonEqualMaps(persisted, got) {
					t.Fatal("read differs from the exact issued receipt")
				}
			})
		}
		for _, tc := range []struct{ name, change, value, code string }{
			{"currently live definition", `UPDATE zasp_security_agent_definitions SET deleted_at=NULL WHERE definition_id=$1`, public62Definition, ""},
			{"revoked membership", `UPDATE zasp_identity_memberships SET active=false WHERE principal_id=$1`, actor, "42501"},
			{"view only", `UPDATE zasp_identity_memberships SET role='read_only_viewer' WHERE principal_id=$1`, actor, "42501"},
			{"environment scope removed", `DELETE FROM zasp_authorized_scopes WHERE principal_id=$1`, actor, "42501"},
			{"modified audit", `UPDATE zasp_security_agent_audit SET event_digest=decode(repeat('00',32),'hex') WHERE body->'request'->>'idempotency_key'=$1`, key, "55000"},
			{"modified history", `UPDATE zasp_security_agent_definition_versions SET definition_digest=decode(repeat('00',32),'hex') WHERE definition_id=$1 AND version=2`, public62Definition, "55000"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tx, err := owner.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if tag, err := tx.Exec(ctx, tc.change, tc.value); err != nil || tag.RowsAffected() == 0 {
					t.Fatalf("fixture change %s: %v", tag, err)
				}
				if _, err := tx.Exec(ctx, `SET LOCAL SESSION AUTHORIZATION `+pgx.Identifier{api.Config().User}.Sanitize()); err != nil {
					t.Fatal(err)
				}
				raw, err := read(tx, original)
				if tc.code == "" {
					if err != nil || raw != nil {
						t.Fatalf("live definition returned historical activation: %s %v", raw, err)
					}
					return
				}
				var sqlErr *pgconn.PgError
				if !errors.As(err, &sqlErr) || sqlErr.Code != tc.code || raw != nil {
					t.Fatalf("expected %s and no response, got %s %v", tc.code, raw, err)
				}
			})
		}
		if public62Snapshot(t, ctx, owner) != initial {
			t.Fatal("historical replay changed the definition, history, run, receipts or audit")
		}
		var jobs int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM zasp_sa_multistep_prior.planning_jobs`).Scan(&jobs); err != nil || jobs != 0 {
			t.Fatalf("historical replay left %d planning jobs: %v", jobs, err)
		}
		if err := runner.UpProductionSecurityAgentWorker(ctx); err != nil {
			t.Fatal(err)
		}
		err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			_, lookupErr := read(tx, original)
			return lookupErr
		})
		var sqlErr *pgconn.PgError
		if !errors.As(err, &sqlErr) || sqlErr.Code != "55000" {
			t.Fatalf("release 63 accepted the release-62 receipt reader: %v", err)
		}
		if err := runner.DownProductionSecurityAgentWorker(ctx); err != nil {
			t.Fatalf("restore release 62: %v (context %v)", err, ctx.Err())
		}
		restored := orderedHTTPCall(t, restarted, identity, "activateSecurityAgent", public62Definition, body, key, 1, http.StatusOK)
		if restored.Body.String() != issued.Body.String() {
			t.Fatal("returning to release 62 changed the original receipt")
		}
		if err := runner.DownProductionSecurityAgentPublic(ctx); err != nil {
			t.Fatalf("restore release 61: %v (context %v)", err, ctx.Err())
		}
		var removed bool
		if err := owner.QueryRow(ctx, `SELECT to_regnamespace('zasp_receipt62') IS NULL`).Scan(&removed); err != nil || !removed {
			t.Fatalf("returning to release 61 retained the receipt reader: %v", err)
		}
		if public62Snapshot(t, ctx, owner) != initial {
			t.Fatal("release transitions changed the historical data")
		}
	})
}

package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestSecurityAgentLegacy62ReadUpgradePostgres(t *testing.T) {
	runOrderedProgressionFixture(t, func(ctx context.Context, owner, _, api *pgx.Conn, o, w, e, testID, actor string) {
		runner := precisionMigrationRunner(t, owner)
		if err := runner.UpProductionSecurityAgentPublic(ctx); err != nil {
			t.Fatal(err)
		}
		public62Seed(t, ctx, owner, o, w, e, testID, actor)
		const legacyDefinition = "pid_ffffffff-ffff-4fff-8fff-fffffffffff1"
		const run = "pid_f2000001-0000-4000-8000-000000000001"
		const missing = "pid_11000001-0000-4000-8000-000000000099"
		triggerKeyLegacyFixture(t, ctx, owner, api, o, w, e, actor, legacyDefinition, "production-legacy-detail-upgrade")
		// A stored, unexecuted finding-response step exercises the public action
		// projection and its redaction of private fields.
		const step = "pid_62000006-0000-4000-8000-000000000006"
		const redactionMarker = "hidden-" + step
		if _, err := owner.Exec(ctx, `INSERT INTO zasp_security_agent_plans
			(organization_id,workspace_id,environment_id,run_id,definition_id,definition_version,trigger_digest,catalog_version,plan,plan_hash,expires_at)
			SELECT organization_id,workspace_id,environment_id,run_id,definition_id,definition_version,decode(repeat('c',64),'hex'),
				'security-agent-actions-v1',plan,digest(convert_to(plan::text,'UTF8'),'sha256'),clock_timestamp()+interval '1 hour'
			FROM zasp_security_agent_runs CROSS JOIN LATERAL (SELECT jsonb_build_object('steps',jsonb_build_array(
				jsonb_build_object('index',0,'step_id',$2::text,'action','update_finding_response','target_id',trigger_id,
				'expected_version',1,'target_status','under_review','credential',$3::text))) AS plan) p WHERE run_id=$1;
			UPDATE zasp_security_agent_runs r SET plan_hash=p.plan_hash FROM zasp_security_agent_plans p
			WHERE (r.organization_id,r.workspace_id,r.environment_id,r.run_id)=(p.organization_id,p.workspace_id,p.environment_id,p.run_id) AND r.run_id=$1;
			INSERT INTO zasp_security_agent_steps(organization_id,workspace_id,environment_id,run_id,step_id,step_index,action_key,input_digest,authorization_result,state)
			SELECT organization_id,workspace_id,environment_id,run_id,$2,0,'update_finding_response',plan_hash,'allow','queued'
			FROM zasp_security_agent_plans WHERE run_id=$1`, pgx.QueryExecModeSimpleProtocol, run, step, redactionMarker); err != nil {
			t.Fatal(err)
		}

		const viewer = "pid_62000001-0000-4000-8000-000000000001"
		const siblingEnv = "pid_62000002-0000-4000-8000-000000000002"
		const otherOrg = "pid_62000003-0000-4000-8000-000000000003"
		const otherWorkspace = "pid_62000004-0000-4000-8000-000000000004"
		const otherEnv = "pid_62000005-0000-4000-8000-000000000005"
		if _, err := owner.Exec(ctx, `INSERT INTO zasp_organizations(id,name,domain) VALUES($5,'Other reader tenant','other-reader.invalid');
			INSERT INTO zasp_workspaces(id,organization_id,name) VALUES($6,$5,'Other reader workspace');
			INSERT INTO zasp_environments(id,organization_id,workspace_id,name,environment_class) VALUES
				($4,$1,$2,'Sibling reader environment','staging'),($7,$5,$6,'Other reader environment','staging');
			INSERT INTO zasp_identity_memberships(principal_id,organization_id,organization_reference,member_reference,role,active) VALUES
				($8,$1,'legacy-reader-primary','legacy-reader-primary-member','read_only_viewer',true),
				($8,$5,'legacy-reader-other','legacy-reader-other-member','read_only_viewer',true);
			INSERT INTO zasp_authorized_scopes(principal_id,organization_id,workspace_id,environment_id,label,permissions) VALUES
				($8,$1,$2,$3,'Legacy primary','["view"]'),($8,$1,$2,$4,'Legacy sibling','["view"]'),($8,$5,$6,$7,'Legacy other tenant','["view"]')`,
			pgx.QueryExecModeSimpleProtocol, o, w, e, siblingEnv, otherOrg, otherWorkspace, otherEnv, viewer); err != nil {
			t.Fatal(err)
		}
		_, primary := orderedResourceGo(t, api, o, w, e, viewer)
		_, sibling := orderedResourceGo(t, api, o, w, siblingEnv, viewer)
		_, foreign := orderedResourceGo(t, api, otherOrg, otherWorkspace, otherEnv, viewer)
		primary.Permissions, sibling.Permissions, foreign.Permissions = []string{"view"}, []string{"view"}, []string{"view"}

		// The single finding-response step has the same public shape in v54
		// and the v55 public step projection. Compare its complete redaction
		// independently of the new reader, including the private fixture field.
		var envelope json.RawMessage
		if err := api.QueryRow(ctx, postgresSecurityAgentRunContextV54SQL, o, w, e, run).Scan(&envelope); err != nil {
			t.Fatal(err)
		}
		expected, err := decodeSecurityAgentRunContextEnvelope(envelope, run)
		if err != nil || expected.Run.ID != run || expected.Run.AgentID != legacyDefinition || expected.RunContext == nil ||
			len(expected.ActionDetails) != 1 || expected.ActionDetails[0].StepID != step || expected.ActionDetails[0].Action != "update_finding_response" {
			t.Fatalf("legacy reference detail unavailable: %v", err)
		}
		want, err := json.Marshal(expected)
		if err != nil || bytes.Contains(want, []byte(redactionMarker)) {
			t.Fatalf("invalid redacted reference: %v", err)
		}
		handler := func(c *pgx.Conn, enabled bool) http.Handler {
			t.Helper()
			db, err := NewPostgresJSONDatabase(&integrationPostgresDriver{connection: c})
			if err != nil {
				t.Fatal(err)
			}
			repo := &PostgresRepository{database: db, schema: SecurityAgentSessionIsolationSchemaVersion, securityAgentExecution: true}
			h, err := newSecurityAgentProductionHTTPHandler(ctx, repo, http.NotFoundHandler(), SecurityAgentPublicHandlerConfig{
				Clock: time.Now, NewProductID: newWorkflowProductID, SigningKey: securityAgentTestSigningKey,
			}, enabled)
			if err != nil {
				t.Fatal(err)
			}
			return h
		}

		snapshot := func() string {
			return public62Snapshot(t, ctx, owner) + orderedAdmissionSnapshot(t, ctx, owner, run)
		}
		initial := snapshot()
		off, on := handler(api, false), handler(api, true)
		for _, h := range []http.Handler{off, on} {
			readLegacy62Detail(t, h, primary, run, http.StatusServiceUnavailable)
		}
		for i := 0; i < 2; i++ {
			if err := runner.UpgradeProductionSecurityAgentLegacy62Reader(ctx); err != nil {
				t.Fatalf("operator upgrade attempt %d: %v", i+1, err)
			}
		}
		restarted, err := pgx.ConnectConfig(ctx, api.Config().Copy())
		if err != nil {
			t.Fatal(err)
		}
		defer restarted.Close(ctx)
		for _, h := range []http.Handler{off, on, handler(restarted, false), handler(restarted, true)} {
			if got := readLegacy62Detail(t, h, primary, run, http.StatusOK); !bytes.Equal(want, got) {
				t.Fatal("legacy detail differs from the predecessor's full public projection")
			}
			absent := readLegacy62Detail(t, h, primary, missing, http.StatusNotFound)
			for _, scope := range []RequestIdentity{sibling, foreign} {
				if got := readLegacy62Detail(t, h, scope, run, http.StatusNotFound); !bytes.Equal(absent, got) {
					t.Fatal("foreign detail differs from a missing run")
				}
			}
		}
		for _, fault := range []struct{ name, remove, restore string }{
			{"revoked membership", `UPDATE zasp_identity_memberships SET active=false WHERE principal_id=$1 AND organization_id=$2`,
				`UPDATE zasp_identity_memberships SET active=true WHERE principal_id=$1 AND organization_id=$2`},
			{"environment view removed", `DELETE FROM zasp_authorized_scopes WHERE principal_id=$1 AND organization_id=$2 AND label='Legacy primary'`,
				`INSERT INTO zasp_authorized_scopes(principal_id,organization_id,workspace_id,environment_id,label,permissions)
				SELECT $1,$2,workspace_id,environment_id,'Legacy primary','["view"]' FROM zasp_security_agent_runs
				WHERE organization_id=$2 AND run_id='pid_f2000001-0000-4000-8000-000000000001'`},
		} {
			t.Run(fault.name, func(t *testing.T) {
				if _, err := owner.Exec(ctx, fault.remove, viewer, o); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := owner.Exec(ctx, fault.restore, viewer, o); err != nil {
						t.Error(err)
					}
				})
				// The original ordered classifier reports an unavailable object
				// before delegation. The scoped reader returns a permission denial.
				for _, mode := range []struct {
					h      http.Handler
					status int
				}{{off, http.StatusForbidden}, {on, http.StatusServiceUnavailable}} {
					denied := readLegacy62Detail(t, mode.h, primary, run, mode.status)
					if got := readLegacy62Detail(t, mode.h, primary, missing, mode.status); !bytes.Equal(denied, got) {
						t.Fatal("revoked view reveals run existence")
					}
				}
			})
		}
		for _, h := range []http.Handler{off, on} {
			if got := readLegacy62Detail(t, h, primary, run, http.StatusOK); !bytes.Equal(want, got) {
				t.Fatal("restored view returned different detail")
			}
		}
		for _, fault := range []string{
			`UPDATE zasp_security_agent_definition_versions h SET definition_digest=decode(repeat('00',32),'hex')
				FROM zasp_security_agent_runs r WHERE r.run_id=$1 AND h.definition_id=r.definition_id AND h.version=r.definition_version`,
			`UPDATE zasp_security_agent_definition_versions h SET
				definition=jsonb_set(h.definition,'{allowed_actions}','["unknown_read_fixture"]'),
				definition_digest=digest(convert_to(jsonb_set(h.definition,'{allowed_actions}','["unknown_read_fixture"]')::text,'UTF8'),'sha256')
				FROM zasp_security_agent_runs r WHERE r.run_id=$1 AND h.definition_id=r.definition_id AND h.version=r.definition_version`,
		} {
			if _, err := owner.Exec(ctx, "BEGIN"); err != nil {
				t.Fatal(err)
			}
			func() {
				defer owner.Exec(ctx, "ROLLBACK")
				if cmd, err := owner.Exec(ctx, fault, run); err != nil || cmd.RowsAffected() != 1 {
					t.Fatalf("historical fixture fault changed %d rows: %v", cmd.RowsAffected(), err)
				}
				if _, err := owner.Exec(ctx, `SET LOCAL SESSION AUTHORIZATION `+pgx.Identifier{api.Config().User}.Sanitize()); err != nil {
					t.Fatal(err)
				}
				readLegacy62Detail(t, handler(owner, false), primary, run, http.StatusServiceUnavailable)
			}()
		}
		if _, err := owner.Exec(ctx, `ALTER FUNCTION zasp_legacy62.run_context(text,text,text,text,text,text,text,text,text) SET search_path TO pg_catalog`); err != nil {
			t.Fatal(err)
		}
		if err := runner.UpgradeProductionSecurityAgentLegacy62Reader(ctx); err == nil {
			t.Fatal("operator upgrade accepted a modified reader")
		}
		for _, h := range []http.Handler{off, on} {
			readLegacy62Detail(t, h, primary, run, http.StatusServiceUnavailable)
		}
		if snapshot() != initial {
			t.Fatal("reader installation or queries changed run data, a receipt, or an audit")
		}
	})
}

func readLegacy62Detail(t *testing.T, h http.Handler, id RequestIdentity, rid string, status int) []byte {
	t.Helper()
	r := workflowRequest(t, id, "pid_ffffffff-ffff-4fff-8fff-ffffffffffff", "getSecurityAgentRun", map[string]string{"id": rid}, http.MethodGet, "/api/v1/security-agent-runs/"+rid, "")
	for _, header := range []string{"X-Zasp-Run-Context", "X-Zasp-Action-Details", "X-Zasp-Budget-Details", "X-Zasp-Run-Lifecycle"} {
		r.Header.Set(header, "v1")
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, r)
	if res.Code != status || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("detail status=%d, want %d: %s", res.Code, status, res.Body.Bytes())
	}
	return bytes.TrimSpace(res.Body.Bytes())
}

package apiserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestE01GitHubCoverageOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	viewer := b.member("read_only_viewer", "view")
	integration, connection, credential := b.id(), b.id(), b.id()
	completeRevision, interruptedRevision := strings.Repeat("a", 40), strings.Repeat("b", 40)
	interrupted := b.id()
	const completedPath = "\uFEFFservices/export/package-lock.json"
	const interruptedPath = "services/billing/package-lock.json"
	const deniedPath = "team-private/service/package-lock.json"
	const historicalInvalidPath = "\u00A0obsolete/package-lock.json"
	var repoIDs [6]string
	b.seed(func() {
		b.exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state)
VALUES($1,$2,$3,$4,'github','collector-v1','GitHub','{"authorization_mode":"github_app"}','active')`, b.o, b.w, b.e, integration)
		b.exec(`INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at)
VALUES($1,$2,$3,$4,$5,'github','ref:github/installation/123456','verified',now())`, b.o, b.w, b.e, integration, connection)
		b.exec(`INSERT INTO zasp_connector_credentials(organization_id,workspace_id,environment_id,integration_id,id,provider,credential_class,credential_reference,version,metadata,created_at)
VALUES($1,$2,$3,$4,$5,'github','github_installation_reference','ref:github/installation/123456',1,'{"source":"nango","installation_id":"123456","account_id":"101"}',now()-interval '25 hours')`, b.o, b.w, b.e, integration, credential)
		direct, waiting := b.id(), b.id()
		b.exec(`WITH fixtures(id,status,started,completed,connection) AS (VALUES
 ($5::text,'succeeded',now()-interval '25 hours 90 seconds',now()-interval '25 hours',$8::text),
 ($6::text,'consuming',now()-interval '24 hours 90 seconds',null,null))
INSERT INTO zasp_connector_oauth_attempts(organization_id,workspace_id,environment_id,integration_id,id,provider,principal_id,session_digest,state_hash,pkce_verifier_reference,request_digest,integration_version,configuration_digest,requested_scopes,status,expires_at,consumed_at,completed_at,connection_id,created_at)
SELECT $1,$2,$3,$4,id,'github',$7,digest('fixture','sha256'),digest(id,'sha256'),'ref:oauth/pkce/fixture-123',digest('fixture','sha256'),1,digest('fixture','sha256'),'["read:org","repo"]',status,started+interval '5 minutes',started+interval '1 minute',completed,connection,started FROM fixtures`,
			b.o, b.w, b.e, integration, direct, waiting, viewer.identity.PrincipalID.String(), connection)
		const approvalAudit = `SELECT public.zasp_connector_audit_event($1,$2,$3,$4,$5,'','effect_unknown','','installation_approval_pending','{}')`
		b.exec(approvalAudit, b.o, b.w, b.e, integration, waiting)
		b.exec(`UPDATE zasp_connector_audit SET occurred_at=now()-interval '24 hours' WHERE (organization_id,workspace_id,environment_id,integration_id,oauth_attempt_id,reason_code)=($1,$2,$3,$4,$5,'installation_approval_pending')`, b.o, b.w, b.e, integration, waiting)
		b.exec(approvalAudit, b.o, b.w, b.e, integration, waiting)
		for n := range repoIDs {
			repoIDs[n] = b.id()
			name := fmt.Sprintf("repo-%d", n)
			b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'github_repository','acme/'||$5,'active',now(),now(),'tool','github')`, b.o, b.w, b.e, repoIDs[n], name)
			b.exec(`INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,entity_id,source,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,stable_fields)
VALUES($1,$2,$3,$4,$5,'github','github:repository:'||$6::bigint::text,$7,'present','{"default_branch":"main"}',now(),now(),'github','github_repository',jsonb_build_object('installation_id','123456','owner','acme','repository',$8::text))`,
				b.o, b.w, b.e, integration, repoIDs[n], n+1, b.id(), name)
			if n == 3 || n == 4 {
				continue
			}
			b.exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,enabled,selected_by)
VALUES($1,$2,$3,$4,$5,true,$6)`, b.o, b.w, b.e, integration, repoIDs[n], viewer.identity.PrincipalID.String())
			lockfile := "package-lock.json"
			switch n {
			case 0:
				lockfile = completedPath
			case 1:
				lockfile = historicalInvalidPath
			case 5:
				lockfile = deniedPath
			}
			b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,requested_at,finished_at,receipt)
SELECT $1,$2,$3,$4,$5,$6,$7,$8,$11,$9,123456,101,$10,'complete',created_at+interval '1 hour',created_at+interval '2 hours','{}'
FROM zasp_connector_credentials WHERE (organization_id,workspace_id,environment_id,id)=($1,$2,$3,$9)`,
				b.o, b.w, b.e, integration, repoIDs[n], b.id(), viewer.identity.PrincipalID.String(), completeRevision, credential, n+1, lockfile)
		}
		b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,lease,lease_expires_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$10,$9,123456,101,3,'running',gen_random_uuid(),now()-interval '5 minutes')`,
			b.o, b.w, b.e, integration, repoIDs[2], interrupted, viewer.identity.PrincipalID.String(), interruptedRevision, credential, interruptedPath)
		b.exec(`UPDATE zasp_code_cloud.github_assessments SET receipt='{"native_assessment":{"rule_pack":"zasp-native-rules-1","code":{"engine":"opengrep","version":"2.1.0","scope":"first_party_go","coverage":"complete","files":1},"iac":{"engine":"trivy","version":"0.77.0","scope":"first_party_dockerfile","coverage":"not_applicable","files":0},"excluded_files":2,"unsupported_files":1,"archive_partial":false,"occurrences":[{"path":"fixture-private-native-detail.go"}]}}' WHERE organization_id=$1 AND repository_id=$2`, b.o, repoIDs[0])
	})
	checker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == repoIDs[5] {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return checker.Check(ctx, request)
	})
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	handler, err := NewDiscoveryPublicHTTPHandler(&DiscoveryRepository{database: b.product, schema: DiscoveryExecutionSchemaVersion}, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	response := b.serve(handler, viewer, "listGitHubRepositories", http.MethodGet, "/api/v1/integrations/"+integration+"/repositories", map[string]string{"id": integration}, "", nil)
	var body struct {
		Items []struct {
			ID, Coverage, Reason string
			Enabled              bool            `json:"scan_enabled"`
			Assessment           string          `json:"assessment_id"`
			LockfilePath         string          `json:"lockfile_path"`
			LastRevision         string          `json:"last_complete_revision"`
			LastCompleted        string          `json:"last_completed_at"`
			NativeAssessment     json.RawMessage `json:"native_assessment"`
		} `json:"items"`
		Onboarding struct {
			SetupAttempts     int    `json:"setup_attempts"`
			ConfirmedGrants   int    `json:"confirmed_grants"`
			ApprovalRequests  int    `json:"approval_requests"`
			AwaitingApproval  int    `json:"awaiting_approval"`
			CompleteBaselines int    `json:"complete_baselines"`
			DirectSeconds     *int64 `json:"median_direct_install_seconds"`
			BaselineSeconds   *int64 `json:"p90_complete_baseline_seconds"`
			WaitSeconds       *int64 `json:"median_admin_wait_seconds"`
		} `json:"onboarding"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Items) != 5 {
		t.Fatalf("repository assessment coverage = %d %s", response.Code, response.Body)
	}
	complete, enabled, unknown, unassessed := 0, 0, 0, 0
	for _, item := range body.Items {
		wantLockfile := map[string]string{repoIDs[0]: completedPath, repoIDs[2]: interruptedPath}[item.ID]
		if item.LockfilePath != wantLockfile {
			t.Fatalf("T-R09 repository %s returned lockfile %q, want %q", item.ID, item.LockfilePath, wantLockfile)
		}
		if item.ID == repoIDs[0] && (!strings.Contains(string(item.NativeAssessment), "opengrep") || strings.Contains(string(item.NativeAssessment), "fixture-private-native-detail")) ||
			item.ID != repoIDs[0] && len(item.NativeAssessment) != 0 {
			t.Fatalf("native scope was missing or included unneeded source details: %s", item.NativeAssessment)
		}
		if item.Enabled {
			enabled++
		}
		switch item.Coverage {
		case "complete":
			complete++
		case "unassessed":
			unassessed++
		case "unknown":
			unknown++
			if item.ID != repoIDs[2] || item.Assessment != interrupted || item.Reason != "assessment_interrupted" || item.LastRevision != completeRevision || item.LastCompleted == "" {
				t.Fatalf("interrupted run erased successful evidence: %+v", item)
			}
		}
	}
	if complete != 2 || enabled != 3 || unknown != 1 || unassessed != 2 || strings.Contains(response.Body.String(), repoIDs[5]) ||
		strings.Contains(response.Body.String(), deniedPath) || strings.Contains(response.Body.String(), historicalInvalidPath) {
		t.Fatalf("coverage counts crossed authorization or conflated history: %s", response.Body)
	}
	onboarding := body.Onboarding
	if onboarding.SetupAttempts != 2 || onboarding.ConfirmedGrants != 1 || onboarding.ApprovalRequests != 1 || onboarding.AwaitingApproval != 1 ||
		onboarding.CompleteBaselines != 3 || onboarding.DirectSeconds == nil || *onboarding.DirectSeconds != 90 || onboarding.WaitSeconds != nil ||
		onboarding.BaselineSeconds == nil || *onboarding.BaselineSeconds != 7200 {
		t.Fatalf("T-P03 signed onboarding summary excluded the wrong cohort or replayed pending approval: %s", response.Body)
	}
	if status := b.text(`SELECT status FROM zasp_code_cloud.github_assessments WHERE id=$1`, interrupted); status != "running" {
		t.Fatalf("coverage read changed interrupted job's durable status to %q", status)
	}
	b.seed(func() {
		b.exec(`UPDATE zasp_code_cloud.github_assessments SET finished_at=requested_at-interval '1 second' WHERE repository_id=$1 AND status='complete'`, repoIDs[0])
	})
	withoutTiming := b.serve(handler, viewer, "listGitHubRepositories", http.MethodGet, "/api/v1/integrations/"+integration+"/repositories", map[string]string{"id": integration}, "", nil)
	if withoutTiming.Code != http.StatusOK || strings.Contains(withoutTiming.Body.String(), `"onboarding"`) || !strings.Contains(withoutTiming.Body.String(), repoIDs[0]) {
		t.Fatalf("T-P03 an inconsistent timing record withheld repository coverage: %d %s", withoutTiming.Code, withoutTiming.Body)
	}
	b.seed(func() {
		b.exec(`UPDATE zasp_inventory_source_observations SET attributes=attributes||'{"archived":true}'::jsonb
WHERE (organization_id,workspace_id,environment_id,integration_id,entity_id)=($1,$2,$3,$4,$5)`, b.o, b.w, b.e, integration, repoIDs[0])
	})
	stale := b.serve(handler, viewer, "listGitHubRepositories", http.MethodGet, "/api/v1/integrations/"+integration+"/repositories", map[string]string{"id": integration}, "", nil)
	if stale.Code != http.StatusOK || strings.Contains(stale.Body.String(), completedPath) || !strings.Contains(stale.Body.String(), interruptedPath) {
		t.Fatalf("T-R09 stale source exposed a lockfile or affected another row: %d %s", stale.Code, stale.Body)
	}
}

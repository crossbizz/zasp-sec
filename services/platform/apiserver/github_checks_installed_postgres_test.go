//go:build !siteworker

package apiserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestP04P05GitHubChecksOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	viewer := b.member("read_only_viewer", "view")
	integration, repository, credential, connection := b.id(), b.id(), b.id(), b.id()
	repositoryDigest := sha256.Sum256([]byte(repository))
	providerRepository := int64(binary.BigEndian.Uint64(repositoryDigest[:8])%(1<<48) + 1)
	base, head := strings.Repeat("a", 40), strings.Repeat("b", 40)
	b.seed(func() {
		b.exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state)
VALUES($1,$2,$3,$4,'github','collector-v1','GitHub','{"authorization_mode":"github_app"}','active')`, b.o, b.w, b.e, integration)
		b.exec(`INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at)
VALUES($1,$2,$3,$4,$5,'github','ref:github/installation/110','verified',now())`, b.o, b.w, b.e, integration, connection)
		b.exec(`INSERT INTO zasp_connector_credentials(organization_id,workspace_id,environment_id,integration_id,id,provider,credential_class,credential_reference,version,metadata,created_at)
VALUES($1,$2,$3,$4,$5,'github','github_installation_reference','ref:github/installation/110',1,'{"source":"nango","installation_id":"110","account_id":"55","app_id":"11"}',now()-interval '3 minutes')`, b.o, b.w, b.e, integration, credential)
		b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'github_repository','acme/defensive-demo','active',now(),now(),'tool','github')`, b.o, b.w, b.e, repository)
		b.exec(`INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,entity_id,source,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,stable_fields)
VALUES($1,$2,$3,$4,$5,'github','github:repository:'||$6::bigint::text,$7,'present','{"default_branch":"main"}',now(),now(),'github','github_repository','{"installation_id":"110","owner":"acme","repository":"defensive-demo"}')`, b.o, b.w, b.e, integration, repository, providerRepository, b.id())
		b.exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,enabled,selected_by)
VALUES($1,$2,$3,$4,$5,true,$6)`, b.o, b.w, b.e, integration, repository, viewer.identity.PrincipalID.String())
		b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,requested_at,finished_at,receipt)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'package-lock.json',$9,110,55,$10,'complete',now()-interval '2 minutes',now()-interval '1 minute','{}')`, b.o, b.w, b.e, integration, repository, b.id(), viewer.identity.PrincipalID.String(), base, credential, providerRepository)
	})
	operator := b.login("zasp_operator")
	const register = `SELECT zasp_code_cloud.github_set_check_binding($1,$2,$3,$4,$5,$6,210,22,220,ARRAY['main'],$7,true)`
	registerScope := []any{b.o, b.w, b.e, integration, repository}
	registerBinding := func(readApp int, budget any, expected bool) {
		t.Helper()
		var registered bool
		if err := operator.QueryRow(b.ctx, register, append(append([]any(nil), registerScope...), readApp, budget)...).Scan(&registered); err != nil || registered != expected {
			t.Fatalf("scope registration=%t want=%t error=%v", registered, expected, err)
		}
	}
	registerBinding(11, b.id(), false)
	registerBinding(21, nil, false)
	registerBinding(21, b.id(), true)
	const keyText = "synthetic installed GitHub pull request webhook fixture"
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	hook, err := NewGitHubPullRequestWebhook(b.product, 21, []byte(keyText), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Truncate(time.Second)
	payload := fmt.Sprintf(`{"action":"synchronize","installation":{"id":210},"repository":{"id":%[1]d,"owner":{"id":55}},"number":7,"pull_request":{"number":7,"state":"open","updated_at":%[2]q,"base":{"ref":"main","sha":%[3]q,"repo":{"id":%[1]d,"owner":{"id":55}}},"head":{"ref":"topic","sha":%[4]q,"repo":{"id":%[1]d,"owner":{"id":55}}}}}`,
		providerRepository, observed.Format(time.RFC3339), base, head)
	send := func(eventID, key string) int {
		t.Helper()
		mac := hmac.New(sha256.New, []byte(key))
		_, _ = mac.Write([]byte(payload))
		request := httptest.NewRequest(http.MethodPost, GitHubPullRequestWebhookPath, strings.NewReader(payload))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-GitHub-Event", "pull_request")
		request.Header.Set("X-GitHub-Delivery", eventID)
		request.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		response := httptest.NewRecorder()
		hook.ServeHTTP(response, request)
		return response.Code
	}
	firstDelivery, replayDelivery := strings.TrimPrefix(b.id(), "pid_"), strings.TrimPrefix(b.id(), "pid_")
	if got := send(firstDelivery, "synthetic incorrect signing key"); got != http.StatusUnauthorized {
		t.Fatalf("invalid signature HTTP %d", got)
	}
	for _, eventID := range []string{firstDelivery, replayDelivery} {
		if got := send(eventID, keyText); got != http.StatusAccepted {
			t.Fatalf("signed pull request HTTP %d", got)
		}
	}
	if count := b.text(`SELECT count(*)::text FROM zasp_code_cloud.github_check_jobs WHERE organization_id=$1`, b.o); count != "1" {
		t.Fatalf("duplicate signed body produced %s queued heads", count)
	}
	worker := b.login("zasp_svc_discovery")
	const token = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	var claim json.RawMessage
	if err := worker.QueryRow(b.ctx, `SELECT zasp_code_cloud.github_claim_check($1::uuid)`, token).Scan(&claim); err != nil || !strings.Contains(string(claim), b.o) || !strings.Contains(string(claim), head) {
		t.Fatalf("worker claim=%s error=%v", claim, err)
	}
	checkScope := append(append([]any(nil), registerScope...), head, token)
	current := func(args []any, expected string) {
		t.Helper()
		var granted json.RawMessage
		if err := worker.QueryRow(b.ctx, `SELECT zasp_code_cloud.github_current_check($1,$2,$3,$4,$5,$6,$7::uuid,'checks_write')`, args...).Scan(&granted); err != nil || string(granted) != expected {
			t.Fatalf("worker current=%s want=%s error=%v", granted, expected, err)
		}
	}
	current(checkScope, "true")
	foreign := append([]any(nil), checkScope...)
	foreign[1] = b.id()
	current(foreign, "false")
	journal := func(name, expected string) {
		t.Helper()
		digest := sha256.Sum256([]byte(strings.Join([]string{"zasp-pr-advisory-v1", b.o, b.w, b.e, strconv.FormatInt(providerRepository, 10), head, name}, "\x00")))
		external := "zasp-pr-advisory-v1:" + hex.EncodeToString(digest[:])
		var granted json.RawMessage
		args := append(append([]any(nil), checkScope...), int64(7), "main", external, name)
		if err := worker.QueryRow(b.ctx, `SELECT zasp_code_cloud.github_journal_check($1,$2,$3,$4,$5,$6,$7::uuid,$8,$9,$10,$11,true)`, args...).Scan(&granted); err != nil || string(granted) != expected {
			t.Fatalf("create claim=%s want=%s error=%v", granted, expected, err)
		}
	}
	journal("Zasp advisory", "true")
	journal("Zasp advisory", "false")
	journal("Zasp required / main", "true")
	var finished json.RawMessage
	if err := worker.QueryRow(b.ctx, `SELECT zasp_code_cloud.github_finish_check($1,$2,$3,$4,$5,$6,$7::uuid,$8,'required',631,'neutral',632,'failure',NULL,false)`, append(checkScope, base)...).Scan(&finished); err != nil || string(finished) != "true" {
		t.Fatalf("worker finish=%s error=%v", finished, err)
	}
	handler, err := NewDiscoveryPublicHTTPHandler(&DiscoveryRepository{database: b.product, schema: DiscoveryExecutionSchemaVersion}, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		response := b.serve(handler, viewer, "listGitHubRepositories", http.MethodGet, "/api/v1/integrations/"+integration+"/repositories", map[string]string{"id": integration}, "", nil)
		if response.Code != http.StatusOK {
			t.Fatalf("coverage HTTP %d %s", response.Code, response.Body)
		}
		return response.Body.String()
	}
	if receipt := read(); !strings.Contains(receipt, `"status": "required"`) && !strings.Contains(receipt, `"status":"required"`) || !strings.Contains(receipt, "Zasp required / main") {
		t.Fatalf("verified provider result missing from repository coverage: %s", receipt)
	}
	b.seed(func() {
		b.exec(`UPDATE zasp_code_cloud.github_check_jobs SET assessed_at=now()-interval '16 minutes' WHERE organization_id=$1`, b.o)
	})
	if receipt := read(); !strings.Contains(receipt, "unverified") || strings.Contains(receipt, "check_run_id") {
		t.Fatalf("stale enforcement still asserted: %s", receipt)
	}
	checker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == repository {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return checker.Check(ctx, request)
	})
	if receipt := read(); strings.Contains(receipt, "pull_checks") || strings.Contains(receipt, repository) {
		t.Fatalf("check receipt leaked through denied repository: %s", receipt)
	}
}

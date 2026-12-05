package apiserver

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// T-G08-a uses real signed intake, durable deployment evidence, and the
// product advisory reader. Workloads without a source finding still appear.
func TestTG08AdvisoryInventoryOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	admin := b.member("security_admin", "manage_api_tokens", "view")
	reader := b.member("read_only_viewer", "view")
	limited := b.member("read_only_viewer", "view")
	repo, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	issue, _ := installedWorkloadTokenIssuer(t, b, repo, admin)
	intake := &discoveryWorkflowSurface{evidenceDB: b.product}
	store, err := deploymentverification.NewStore(verificationOperator{b.login("zasp_operator")})
	if err != nil {
		t.Fatal(err)
	}
	parseID := func(value string) domain.ProductID {
		t.Helper()
		id, err := domain.ParseProductID(value)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mustJSON := func(input any) string {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	const advisory = "ZADV-026"
	const packageName = "@northstar/request-kit"
	workloadIDs := []string{b.id(), b.id(), b.id(), b.id()}
	workloadNames := []string{"Support Assistant", "Billing Worker", "batch-export", "Restricted service"}
	integration, snapshot := b.id(), b.id()
	b.seed(func() {
		for i, id := range workloadIDs {
			kind := "runtime"
			if i == 1 {
				kind = "asset" // Historical Kubernetes inventory uses a canonical Asset ID.
			}
			b.exec(`INSERT INTO public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider,winning_source,winning_integration_id)
VALUES($1,$2,$3,$4,$5,$6,'active',now(),now(),$5,'kubernetes','kubernetes',$7)`, b.o, b.w, b.e, id, kind, workloadNames[i], integration)
			b.exec(`INSERT INTO public.zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,source,entity_id,source_native_id,snapshot_id,source_state,first_seen_at,last_seen_at,source_kind)
VALUES($1,$2,$3,$4,'kubernetes',$5,$5,$6,'present',now(),now(),'kubernetes_workload')`, b.o, b.w, b.e, integration, id, snapshot)
		}
	})
	type enrollment struct{ finding, occurrence, producer string }
	reporters := make([]func(string, string, time.Time) string, len(workloadIDs))
	register := func(index int, original, vulnerable bool) enrollment {
		t.Helper()
		workload := workloadIDs[index]
		kind := "runtime"
		if index == 1 {
			kind = "asset"
		}
		var ids []byte
		if err := b.admin.QueryRow(b.ctx, `SELECT zasp_code_cloud.apply_observations($1,$2,$3,$4::jsonb)`, b.o, b.w, b.e,
			mustJSON([]map[string]any{{"group_key": "advisory-coverage", "observation_key": workload, "finding_type": "dependencies", "title": "Package evidence", "severity": "high",
				"surface": "runtime", "location": "api", "subject_kind": kind, "subject_id": workload, "observed_at": now.Add(-time.Minute), "evidence_id": b.id()}})).Scan(&ids); err != nil {
			t.Fatal(err)
		}
		var rows []struct {
			Finding    string `json:"finding_id"`
			Occurrence string `json:"occurrence_id"`
		}
		if err := json.Unmarshal(ids, &rows); err != nil || len(rows) != 1 {
			t.Fatalf("seed rollout occurrence: %s %v", ids, err)
		}
		credential := issue("Advisory producer "+workloadNames[index], `["submit_assessment_reports"]`)
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		producer, app := b.id(), b.id()
		previous := "sha256:" + strings.Repeat("a", 64)
		replacement := "sha256:" + strings.Repeat("b", 64)
		subject := assessmentreport.Subject{ImageDigest: replacement}
		response := b.serve(intake, admin, "putAssessmentProducerGrant", http.MethodPut, "/api/v1/assessment-producer-grants/"+producer, map[string]string{"id": producer},
			mustJSON(map[string]any{"expected_version": 0, "grant": assessmentProducerGrant{CredentialID: credential.binding.ID, ApplicationID: app,
				ApplicationName: workloadNames[index], Subject: subject, PublicKey: hex.EncodeToString(public), ExpiresAt: now.Add(30 * time.Minute)}}), nil)
		if response.Code != http.StatusOK {
			t.Fatalf("enroll scoped digest producer: %d %s", response.Code, response.Body)
		}
		reporters[index] = func(run, coverage string, observed time.Time) string {
			t.Helper()
			// An empty complete SBOM can establish no match for the advisory.
			// It cannot verify that the replacement package version was deployed.
			components := `[]`
			if vulnerable {
				components = `[{"type":"library","name":"request-kit","version":"2.4.1","purl":"pkg:npm/%40northstar/request-kit@2.4.1"}]`
			}
			body := json.RawMessage(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":` + components + `}`)
			claim := assessmentreport.Envelope{OrganizationID: b.o, WorkspaceID: b.w, EnvironmentID: b.e, ProducerID: producer, ApplicationID: app,
				RunID: run, Subject: subject, Format: assessmentreport.FormatCycloneDX, ReportDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(body)),
				Coverage: coverage, ObservedAt: observed}
			response := b.serve(intake, credential, "submitAssessmentReport", http.MethodPost, assessmentReportPath, nil,
				mustJSON(assessmentSubmission{Envelope: claim, Report: body, Signature: ed25519.Sign(private, claim.SigningMessage())}), nil)
			var receipt struct{ Receipt string }
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &receipt) != nil || !assessmentDigest.MatchString(receipt.Receipt) {
				t.Fatalf("submit current signed SBOM: %d %s", response.Code, response.Body)
			}
			return receipt.Receipt
		}
		target := deploymentverification.Target{Scope: b.scope, FindingID: parseID(rows[0].Finding), OccurrenceID: parseID(rows[0].Occurrence), WorkloadID: parseID(workload),
			DeploymentReaderID: parseID(b.id()), AssessmentReaderID: parseID(producer), DeploymentUID: "deployment-uid", ServiceUID: "service-uid", ContainerName: "api",
			AffectedDigest: previous, ReplacementDigest: replacement, Ecosystem: "npm", Package: packageName, Advisory: advisory,
			AffectedVersion: "2.4.1", ReplacementVersion: "2.4.2", Freshness: time.Hour}
		if err := store.Register(b.ctx, target); err != nil {
			t.Fatal(err)
		}
		key := deploymentverification.Key{Scope: target.Scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
		digest := replacement
		if original {
			digest = previous
		}
		observation := func(reader domain.ProductID) deploymentverification.Observation {
			return deploymentverification.Observation{Scope: b.scope, ReaderID: reader, EvidenceID: parseID(b.id()), Cursor: 1, ObservedAt: now.Add(-time.Minute), IngestedAt: now}
		}
		if _, err := store.ApplyDeployment(b.ctx, key, deploymentverification.Deployment{Observation: observation(target.DeploymentReaderID), WorkloadID: target.WorkloadID,
			DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName, Complete: true, ExpectedReplicas: 1,
			Instances: []deploymentverification.Instance{{UID: "pod-uid", Digest: digest, Eligible: true}}}, now); err != nil {
			t.Fatal(err)
		}
		if !original {
			observed := now.Add(-2 * time.Minute)
			receipt := reporters[index]("baseline-report", "complete", observed)
			versions := []string{}
			if vulnerable {
				versions = []string{target.AffectedVersion}
			}
			if _, err := store.ApplyAssessment(b.ctx, key, deploymentverification.Assessment{Observation: observation(target.AssessmentReaderID), Digest: replacement,
				Ecosystem: target.Ecosystem, Package: target.Package, Advisory: target.Advisory, Complete: true, Affected: vulnerable, Versions: versions, AssessedAt: &observed, ReportReceipt: receipt}, now); err != nil {
				t.Fatal(err)
			}
		}
		return enrollment{rows[0].Finding, rows[0].Occurrence, producer}
	}
	affected := register(0, false, true)
	clear := register(1, false, false)
	register(3, true, false)
	check := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.PrincipalID == limited.identity.PrincipalID.String() && stringIn(request.ResourceID, workloadIDs[3], clear.finding) {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return check.Check(ctx, request)
	})
	handler, err := newRiskHTTPHandler(repo, []byte(strings.Repeat("g", 32)), time.Now, FindingTicketCreatorFunc(func(context.Context, FindingTicketCommand) (FindingTicket, error) {
		return FindingTicket{}, ErrRepositoryUnavailable
	}))
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/advisory-impact?"
	read := func(actor installedPrincipal, id, cursor string) (map[string]advisoryInventoryRow, string) {
		t.Helper()
		rows := map[string]advisoryInventoryRow{}
		first := ""
		for {
			query := url.Values{"advisory": {id}, "limit": {"2"}}
			if cursor != "" {
				query.Set("cursor", cursor)
			}
			response := b.serve(handler, actor, "listAdvisoryImpact", http.MethodGet, path+query.Encode(), nil, "", nil)
			var page struct {
				Advisory string                 `json:"advisory"`
				Items    []advisoryInventoryRow `json:"items"`
				PageInfo struct {
					Cursor string `json:"next_cursor"`
				} `json:"page_info"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || page.Advisory != id || len(page.Items) > 2 {
				_, nativeErr := b.fenced("zasp_svc_api", actor, RoutedOperation{OperationID: "listAdvisoryImpact"}, advisoryInventorySQL, b.o, b.w, b.e, id, "", 2)
				t.Fatalf("read advisory inventory: %d %s (native %v)", response.Code, response.Body, nativeErr)
			}
			for _, row := range page.Items {
				if _, found := rows[row.WorkloadID]; found {
					t.Fatal("advisory pagination repeated a workload")
				}
				rows[row.WorkloadID] = row
			}
			if page.PageInfo.Cursor == "" {
				return rows, first
			}
			if first == "" {
				first = page.PageInfo.Cursor
			}
			cursor = page.PageInfo.Cursor
		}
	}
	rows, cursor := read(reader, advisory, "")
	if len(rows) != 4 || rows[workloadIDs[0]].Impact != "affected" || rows[workloadIDs[0]].Evidence == nil || rows[workloadIDs[0]].Evidence.FindingID != affected.finding ||
		rows[workloadIDs[1]].Impact != "unknown" || rows[workloadIDs[1]].Evidence == nil || rows[workloadIDs[1]].Evidence.Impact != "assessed_without_match" || rows[workloadIDs[1]].Evidence.OccurrenceID != clear.occurrence ||
		rows[workloadIDs[2]].Impact != "unknown" || rows[workloadIDs[2]].Evidence != nil || rows[workloadIDs[3]].Impact != "unknown" || rows[workloadIDs[3]].Evidence != nil || cursor == "" {
		t.Fatalf("expected affected, covered no match and unassessed rows: %+v", rows)
	}
	filtered, _ := read(limited, advisory, "")
	if len(filtered) != 3 || filtered[workloadIDs[1]].Impact != "unknown" || filtered[workloadIDs[1]].Evidence != nil {
		t.Fatalf("restricted workload or finding leaked: %+v", filtered)
	}
	if replay := b.serve(handler, limited, "listAdvisoryImpact", http.MethodGet, path+url.Values{"advisory": {advisory}, "limit": {"2"}, "cursor": {cursor}}.Encode(), nil, "", nil); replay.Code == http.StatusOK {
		t.Fatal("a cursor issued to someone else was accepted")
	}
	reporters[1]("newer-partial", "partial", now.Add(-30*time.Second))
	updated, _ := read(reader, advisory, "")
	if updated[workloadIDs[1]].Impact != "unknown" || updated[workloadIDs[1]].Evidence != nil {
		t.Fatalf("latest partial coverage inherited an older complete statement: %+v", updated)
	}
	setFreshUntil := func(until time.Time) {
		b.exec(`UPDATE zasp_code_cloud.rollout_targets SET deployment_fresh_until=$5 WHERE (organization_id,workspace_id,environment_id,finding_id)=($1,$2,$3,$4)`,
			b.o, b.w, b.e, affected.finding, until)
	}
	setFreshUntil(now.Add(-time.Second))
	stale, _ := read(reader, advisory, "")
	if stale[workloadIDs[0]].Impact != "unknown" || stale[workloadIDs[0]].Evidence != nil {
		t.Fatalf("stale workload evidence still classified impact: %+v", stale)
	}
	setFreshUntil(now.Add(59 * time.Minute))
	revoked := b.serve(intake, admin, "putAssessmentProducerGrant", http.MethodPut, "/api/v1/assessment-producer-grants/"+affected.producer, map[string]string{"id": affected.producer}, `{"expected_version":1,"grant":{"revoke":true}}`, nil)
	if revoked.Code != http.StatusOK {
		t.Fatalf("revoke producer: %d %s", revoked.Code, revoked.Body)
	}
	updated, _ = read(reader, advisory, "")
	if len(updated) != 4 || updated[workloadIDs[0]].Impact != "unknown" || updated[workloadIDs[0]].Evidence != nil {
		t.Fatalf("revocation removed an eligible workload or preserved current exposure: %+v", updated)
	}
}

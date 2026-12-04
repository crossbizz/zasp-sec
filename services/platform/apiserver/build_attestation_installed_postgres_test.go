package apiserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

func TestTG12BuildAttestationOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	admin := b.member("security_admin", "manage_api_tokens", "view")
	repo, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	issue, _ := installedWorkloadTokenIssuer(t, b, repo, admin)
	producer := issue("G12 enrolled publisher", `["submit_assessment_reports"]`)
	sibling := issue("G12 other publisher", `["submit_assessment_reports"]`)
	handler := &discoveryWorkflowSurface{evidenceDB: b.product}
	marshal := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	parseID := func(value string) domain.ProductID {
		t.Helper()
		id, err := domain.ParseProductID(value)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		key, secret, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return key, secret
	}
	buildKey, buildSigner := newKey()
	sbomKey, sbomSigner := newKey()
	now := time.Now().UTC().Truncate(time.Microsecond)
	previous, digest := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	revision := strings.Repeat("c", 40)
	producerID, applicationID, repoID, workload := b.id(), b.id(), b.id(), b.id()
	integration, gitCredential, gitAssessment, workloadIntegration := b.id(), b.id(), b.id(), b.id()
	b.seed(func() {
		b.exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state)
VALUES($1,$2,$3,$4,'github','collector-v1','GitHub','{"authorization_mode":"github_app"}','active')`, b.o, b.w, b.e, integration)
		b.exec(`INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at)
VALUES($1,$2,$3,$4,$5,'github','ref:github/installation/123456','verified',now())`, b.o, b.w, b.e, integration, b.id())
		b.exec(`INSERT INTO zasp_connector_credentials(organization_id,workspace_id,environment_id,integration_id,id,provider,credential_class,credential_reference,version,metadata)
VALUES($1,$2,$3,$4,$5,'github','github_installation_reference','ref:github/installation/123456',1,'{"source":"nango","installation_id":"123456","account_id":"101"}')`, b.o, b.w, b.e, integration, gitCredential)
		b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider,winning_integration_id,winning_source) VALUES
($1,$2,$3,$4,'tool','acme/build-example','active',now(),now(),'tool','github',$6,'github'),
($1,$2,$3,$5,'runtime','Production application','active',now(),now(),'runtime','kubernetes',$7,'kubernetes')`, b.o, b.w, b.e, repoID, workload, integration, workloadIntegration)
		b.exec(`INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,entity_id,source,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,stable_fields)
VALUES($1,$2,$3,$4,$5,'github','github:repository:1',$6,'present','{"default_branch":"main"}',now(),now(),'github','github_repository','{"installation_id":"123456","owner":"acme","repository":"build-example"}')`, b.o, b.w, b.e, integration, repoID, b.id())
		b.exec(`INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,entity_id,source,source_native_id,snapshot_id,source_state,first_seen_at,last_seen_at,provider,source_kind)
VALUES($1,$2,$3,$4,$5,'kubernetes','kubernetes:deployment:production',$6,'present',now(),now(),'kubernetes','kubernetes_workload')`, b.o, b.w, b.e, workloadIntegration, workload, b.id())
		b.exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,enabled,selected_by)
VALUES($1,$2,$3,$4,$5,true,$6)`, b.o, b.w, b.e, integration, repoID, admin.identity.PrincipalID.String())
		b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,finished_at,receipt)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'package-lock.json',$9,123456,101,1,'complete',now(),'{}')`, b.o, b.w, b.e, integration, repoID, gitAssessment, admin.identity.PrincipalID.String(), revision, gitCredential)
	})
	subject := assessmentreport.Subject{ImageDigest: digest}
	enrollment := assessmentProducerGrant{CredentialID: producer.binding.ID, ApplicationID: applicationID, ApplicationName: "G12 production application",
		Subject: subject, PublicKey: hex.EncodeToString(sbomKey), ExpiresAt: now.Add(30 * time.Minute)}
	result := b.serve(handler, admin, "putAssessmentProducerGrant", http.MethodPut, "/api/v1/assessment-producer-grants/"+producerID,
		map[string]string{"id": producerID}, marshal(map[string]any{"expected_version": 0, "grant": enrollment}), nil)
	if result.Code != http.StatusOK {
		t.Fatalf("enroll report producer: %d %s", result.Code, result.Body)
	}
	var receiptBytes []byte
	err = b.admin.QueryRow(b.ctx, `SELECT zasp_code_cloud.apply_observations($1,$2,$3,$4::jsonb)`, b.o, b.w, b.e,
		marshal([]map[string]any{{"group_key": "g12-build-origin", "observation_key": "api", "finding_type": "dependencies", "title": "Runtime evidence",
			"severity": "high", "surface": "runtime", "location": "api", "subject_kind": "runtime", "subject_id": workload,
			"observed_at": now.Add(-time.Minute), "evidence_id": b.id()}})).Scan(&receiptBytes)
	var findings []struct {
		Finding    string `json:"finding_id"`
		Occurrence string `json:"occurrence_id"`
	}
	if err != nil || json.Unmarshal(receiptBytes, &findings) != nil || len(findings) != 1 {
		t.Fatalf("runtime occurrence: %s %v", receiptBytes, err)
	}
	operator := b.login("zasp_operator")
	store, err := deploymentverification.NewStore(verificationOperator{operator})
	if err != nil {
		t.Fatal(err)
	}
	target := deploymentverification.Target{Scope: b.scope, FindingID: parseID(findings[0].Finding), OccurrenceID: parseID(findings[0].Occurrence), WorkloadID: parseID(workload),
		DeploymentReaderID: parseID(b.id()), AssessmentReaderID: parseID(producerID), DeploymentUID: "deployment-uid", ServiceUID: "service-uid", ContainerName: "api",
		AffectedDigest: previous, ReplacementDigest: digest, Ecosystem: "npm", Package: "request-kit", Advisory: "ZADV-026",
		AffectedVersion: "2.4.1", ReplacementVersion: "2.4.2", Freshness: time.Hour}
	if err := store.Register(b.ctx, target); err != nil {
		t.Fatal(err)
	}
	setDeployment := func(cursor uint64, at time.Time, complete bool, images ...string) string {
		t.Helper()
		instances := make([]deploymentverification.Instance, len(images))
		for index, image := range images {
			instances[index] = deploymentverification.Instance{UID: fmt.Sprintf("pod-%d", index), Digest: image, Eligible: true}
		}
		id := parseID(b.id())
		observation := deploymentverification.Observation{Scope: b.scope, ReaderID: target.DeploymentReaderID, EvidenceID: id, Cursor: cursor, ObservedAt: at, IngestedAt: at}
		key := deploymentverification.Key{Scope: b.scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
		if _, err := store.ApplyDeployment(b.ctx, key, deploymentverification.Deployment{Observation: observation, WorkloadID: target.WorkloadID,
			DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName, Complete: complete,
			ExpectedReplicas: len(images), Instances: instances}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		return id.String()
	}

	claim := assessmentreport.BuildProvenance{ProducerID: producerID, ApplicationID: applicationID, TrustVersion: 1,
		OrganizationID: b.o, WorkspaceID: b.w, EnvironmentID: b.e, Kind: assessmentreport.BuildProvenanceKind,
		Issuer: "https://ci.example.invalid", Builder: "ci.example.invalid/builders/release-v1", Workflow: "acme/build-example/release@refs/heads/main",
		RepositoryID: repoID, Commit: revision, ImageDigest: digest, RunID: "build-42", ObservedAt: now.Add(-time.Minute)}
	send := func(caller installedPrincipal, value assessmentreport.BuildProvenance, signature []byte) *httptest.ResponseRecorder {
		t.Helper()
		return b.serve(handler, caller, "submitBuildAttestation", http.MethodPost, buildAttestationPath, nil,
			marshal(buildAttestationInput{Claim: value, Signature: signature}), nil)
	}
	submit := func(caller installedPrincipal, value assessmentreport.BuildProvenance, signingKey ed25519.PrivateKey) *httptest.ResponseRecorder {
		t.Helper()
		return send(caller, value, ed25519.Sign(signingKey, value.SigningMessage()))
	}
	if missing := submit(producer, claim, buildSigner); missing.Code != http.StatusForbidden {
		t.Fatalf("assessment grant implicitly gave build trust: %d %s", missing.Code, missing.Body)
	}
	configure := func(version int, settings any) {
		t.Helper()
		var actual int
		err := operator.QueryRow(b.ctx, `SELECT zasp_code_cloud.configure_build_attestation($1,$2,$3,$4,$5,$6::jsonb)`, b.o, b.w, b.e, producerID, version, marshal(settings)).Scan(&actual)
		if err != nil || actual != version+1 {
			t.Fatalf("operator trusted builder configuration: got %d %v", actual, err)
		}
	}
	settings := map[string]any{"assessment_id": gitAssessment, "finding_id": target.FindingID.String(), "occurrence_id": target.OccurrenceID.String(),
		"issuer": claim.Issuer, "builder": claim.Builder, "workflow": claim.Workflow,
		"public_key": hex.EncodeToString(buildKey), "expires_at": now.Add(20 * time.Minute)}
	configure(0, settings)
	setDeployment(1, now.Add(-2*time.Hour), true, digest)
	if stale := submit(producer, claim, buildSigner); stale.Code != http.StatusForbidden {
		t.Fatalf("expired deployment proved build origin: %d %s", stale.Code, stale.Body)
	}
	setDeployment(2, now.Add(-3*time.Minute), false, digest)
	if partial := submit(producer, claim, buildSigner); partial.Code != http.StatusForbidden {
		t.Fatalf("incomplete deployment proved build origin: %d %s", partial.Code, partial.Body)
	}
	deployment := setDeployment(3, now.Add(-2*time.Minute), true, previous, digest, digest)
	tampered := ed25519.Sign(buildSigner, claim.SigningMessage())
	tampered[0] ^= 1
	if refused := send(producer, claim, tampered); refused.Code != http.StatusForbidden {
		t.Fatalf("tampered signature from the enrolled token was accepted: %d %s", refused.Code, refused.Body)
	}
	first := submit(producer, claim, buildSigner)
	retry := submit(producer, claim, buildSigner)
	var receipt buildAttestationReceipt
	if first.Code != http.StatusOK || retry.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), retry.Body.Bytes()) ||
		json.Unmarshal(first.Body.Bytes(), &receipt) != nil || receipt.Kind != claim.Kind || receipt.ImageDigest != digest ||
		receipt.RepositoryID != repoID || receipt.Commit != revision || !assessmentDigest.MatchString(receipt.Receipt) {
		t.Fatalf("accept and replay exact origin: %d %s; %d %s", first.Code, first.Body, retry.Code, retry.Body)
	}
	if have := b.text(`SELECT deployment_evidence_id FROM zasp_code_cloud.build_attestation_receipts WHERE organization_id=$1 AND producer_id=$2`, b.o, producerID); have != deployment {
		t.Fatalf("recorded deployment evidence %s; want %s", have, deployment)
	}
	if have := b.text(`SELECT count(*)::text FROM zasp_code_cloud.application_assets WHERE organization_id=$1 AND application_id=$2`, b.o, applicationID); have != "0" {
		t.Fatalf("proof fabricated application membership: %s", have)
	}
	appHandler, err := newInventoryHTTPHandler(&PostgresInventoryRepository{database: b.product}, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	readLineage := func(app string, want []applicationBuildLink) {
		t.Helper()
		response := b.serve(appHandler, admin, "getApplication", http.MethodGet, "/api/v1/applications/"+app, map[string]string{"id": app}, "", nil)
		var detail applicationInventoryDetail
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &detail) != nil ||
			detail.BuildLineage == nil || !detail.BuildLineage.Complete || len(detail.BuildLineage.Items) != len(want) {
			t.Fatalf("application lineage expected %d items: %d %s", len(want), response.Code, response.Body)
		}
		for i, link := range want {
			if detail.BuildLineage.Items[i] != link {
				t.Fatalf("lineage row = %+v, want %+v", detail.BuildLineage.Items[i], link)
			}
		}
	}
	graphHandler, err := newRiskHTTPHandler(repo, make([]byte, 32), time.Now, FindingTicketCreatorFunc(func(context.Context, FindingTicketCommand) (FindingTicket, error) {
		return FindingTicket{}, ErrRepositoryUnavailable
	}))
	if err != nil {
		t.Fatal(err)
	}
	readGraph := func(root, direction string) ([]relationshipGraphEdge, int64) {
		t.Helper()
		var edges []relationshipGraphEdge
		var total int64
		const graphPath = "/api/v1/relationship-graph?"
		query := url.Values{"root_id": {root}, "direction": {direction}, "state": {"present"}, "limit": {"1"}}
		for range 10 {
			response := b.serve(graphHandler, admin, "getRelationshipGraph", http.MethodGet, graphPath+query.Encode(), nil, "", nil)
			var page struct {
				Items []relationshipGraphEdge `json:"items"`
				Total int64                   `json:"total_count"`
				Info  struct {
					Cursor  *string `json:"next_cursor"`
					HasMore bool    `json:"has_more"`
				} `json:"page_info"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil ||
				len(page.Items) > 1 || page.Info.HasMore != (page.Info.Cursor != nil) || (query.Has("cursor") && page.Total != total) {
				payload, nativeErr := b.fenced("zasp_svc_api", admin, RoutedOperation{OperationID: "getRelationshipGraph"}, relationshipGraphSQL,
					b.o, b.w, b.e, root, direction, "present", "", 1)
				t.Fatalf("scoped graph page: %d %s (native %s, %v)", response.Code, response.Body, payload, nativeErr)
			}
			total = page.Total
			if len(edges) > 0 && len(page.Items) > 0 && edges[len(edges)-1].ID >= page.Items[0].ID {
				t.Fatal("graph cursor duplicated or reordered an edge")
			}
			edges = append(edges, page.Items...)
			if page.Info.Cursor == nil {
				if total != int64(len(edges)) {
					t.Fatalf("graph count includes unseen edges: %d for %d items", total, len(edges))
				}
				return edges, total
			}
			query.Set("cursor", *page.Info.Cursor)
		}
		t.Fatal("graph pagination did not complete")
		return nil, 0
	}
	_, repoBaseCount := readGraph(repoID, "outgoing")
	_, workloadBaseCount := readGraph(workload, "incoming")
	var edgeID string
	assertGraph := func(root, direction string, wantCount int64, wantReceipt string) {
		t.Helper()
		edges, total := readGraph(root, direction)
		seen := false
		for _, edge := range edges {
			if edge.Type != "verified_build_lineage" {
				continue
			}
			if seen || wantReceipt == "" || edge.FromID != repoID || edge.ToID != workload || edge.RecordID != wantReceipt ||
				edge.EvidenceKind != "build_provenance" || edge.Coverage != "verified" || len(edge.History) != 1 || edge.History[0].RecordID != wantReceipt ||
				(edgeID != "" && edge.ID != edgeID) {
				t.Fatalf("unexpected verified build edge: %+v", edge)
			}
			seen, edgeID = true, edge.ID
		}
		if seen != (wantReceipt != "") || total != wantCount {
			t.Fatalf("expected verified build edge %t and count %d from %s; have %t and %d", wantReceipt != "", wantCount, root, seen, total)
		}
	}
	appMembership := func(app, kind, asset string) {
		t.Helper()
		b.seed(func() {
			b.exec(`INSERT INTO zasp_code_cloud.application_assets(organization_id,workspace_id,environment_id,application_id,subject_kind,subject_id,evidence_id,observed_at)
VALUES($1,$2,$3,$4,$5,$6,$7,now())`, b.o, b.w, b.e, app, kind, asset, b.id())
		})
	}
	appMembership(applicationID, "tool", repoID)
	readLineage(applicationID, nil)
	assertGraph(repoID, "outgoing", repoBaseCount, "")
	appMembership(applicationID, "runtime", workload)
	expectedLink := applicationBuildLink{RepositoryID: repoID, Commit: revision, ImageDigest: digest, WorkloadID: workload, Receipt: receipt.Receipt}
	readLineage(applicationID, []applicationBuildLink{expectedLink})
	assertGraph(repoID, "outgoing", repoBaseCount+1, receipt.Receipt)
	assertGraph(workload, "incoming", workloadBaseCount+1, receipt.Receipt)
	assertGraph(repoID, "incoming", 0, "")
	assertGraph(workload, "outgoing", 0, "")
	otherApp := b.id()
	b.seed(func() {
		b.exec(`INSERT INTO zasp_code_cloud.applications(organization_id,workspace_id,environment_id,application_id,name)
VALUES($1,$2,$3,$4,$5)`, b.o, b.w, b.e, otherApp, enrollment.ApplicationName)
	})
	appMembership(otherApp, "tool", repoID)
	appMembership(otherApp, "runtime", workload)
	readLineage(otherApp, nil)
	assertGraph(repoID, "outgoing", repoBaseCount+1, receipt.Receipt)
	scopeCheck := b.authorizer.Checker
	var hiddenMember string
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if hiddenMember != "" && request.ResourceID == hiddenMember {
			return authorization.Decision{Allowed: false, ModelID: b.authorizer.ModelID}, nil
		}
		return scopeCheck.Check(ctx, request)
	})
	for _, hiddenMember = range []string{repoID, workload} {
		readLineage(applicationID, nil)
		if hiddenMember == repoID {
			assertGraph(workload, "incoming", workloadBaseCount, "")
		} else {
			assertGraph(repoID, "outgoing", repoBaseCount, "")
		}
	}
	hiddenMember = ""
	if state := b.text(`SELECT status->>'disposition' FROM zasp_code_cloud.rollout_targets WHERE organization_id=$1 AND finding_id=$2`,
		b.o, target.FindingID.String()); state != "open" {
		t.Fatalf("build origin changed the runtime disposition: %s", state)
	}
	if denied := submit(sibling, claim, buildSigner); denied.Code != http.StatusForbidden {
		t.Fatalf("sibling credential reused enrolled signer: %d %s", denied.Code, denied.Body)
	}
	if denied := submit(producer, claim, sbomSigner); denied.Code != http.StatusForbidden {
		t.Fatalf("SBOM signer gained build trust: %d %s", denied.Code, denied.Body)
	}
	for name, modify := range map[string]func(*assessmentreport.BuildProvenance){
		"environment": func(value *assessmentreport.BuildProvenance) { value.EnvironmentID = b.id() },
		"application": func(value *assessmentreport.BuildProvenance) { value.ApplicationID = b.id() },
		"commit":      func(value *assessmentreport.BuildProvenance) { value.Commit = strings.Repeat("d", 40) },
		"tag":         func(value *assessmentreport.BuildProvenance) { value.ImageDigest = "image:latest" },
		"kind":        func(value *assessmentreport.BuildProvenance) { value.Kind = "sbom" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := claim
			modify(&changed)
			if response := submit(producer, changed, buildSigner); response.Code != http.StatusForbidden && response.Code != http.StatusBadRequest {
				t.Fatalf("changed claim accepted: %d %s", response.Code, response.Body)
			}
		})
	}
	changed := claim
	changed.ObservedAt = changed.ObservedAt.Add(time.Second)
	if conflict := submit(producer, changed, buildSigner); conflict.Code != http.StatusConflict {
		t.Fatalf("changed run reused receipt: %d %s", conflict.Code, conflict.Body)
	}
	setDeployment(4, now.Add(-time.Minute), true, previous)
	readLineage(applicationID, nil)
	assertGraph(repoID, "outgoing", repoBaseCount, "")
	if rollback := submit(producer, claim, buildSigner); rollback.Code != http.StatusForbidden {
		t.Fatalf("rollback left previous digest authorized: %d %s", rollback.Code, rollback.Body)
	}
	setDeployment(5, now, true, digest)
	readLineage(applicationID, []applicationBuildLink{expectedLink})
	assertGraph(workload, "incoming", workloadBaseCount+1, receipt.Receipt)
	setExpires := func(expires time.Time) {
		t.Helper()
		b.exec(`UPDATE zasp_code_cloud.rollout_targets SET deployment_fresh_until=$6
WHERE (organization_id,workspace_id,environment_id,finding_id,occurrence_id)=($1,$2,$3,$4,$5)`,
			b.o, b.w, b.e, target.FindingID.String(), target.OccurrenceID.String(), expires)
	}
	setExpires(now.Add(-time.Second))
	readLineage(applicationID, nil)
	assertGraph(repoID, "outgoing", repoBaseCount, "")
	setExpires(now.Add(target.Freshness))
	if restored := submit(producer, claim, buildSigner); restored.Code != http.StatusOK || !bytes.Equal(restored.Body.Bytes(), first.Body.Bytes()) {
		t.Fatalf("restored digest lost original retained receipt: %d %s", restored.Code, restored.Body)
	}
	rotatedKey, rotatedSigner := newKey()
	settings["public_key"] = hex.EncodeToString(rotatedKey)
	configure(1, settings)
	readLineage(applicationID, nil)
	assertGraph(repoID, "outgoing", repoBaseCount, "")
	if prior := submit(producer, claim, buildSigner); prior.Code != http.StatusForbidden {
		t.Fatalf("rotation reauthorized the original version: %d %s", prior.Code, prior.Body)
	}
	rotated := claim
	rotated.TrustVersion = 2
	if conflict := submit(producer, rotated, rotatedSigner); conflict.Code != http.StatusConflict {
		t.Fatalf("rotation rewrote the original run receipt: %d %s", conflict.Code, conflict.Body)
	}
	rotated.RunID = "build-43"
	if accepted := submit(producer, rotated, rotatedSigner); accepted.Code != http.StatusOK || bytes.Equal(accepted.Body.Bytes(), first.Body.Bytes()) {
		t.Fatalf("new trusted build could not create a separate receipt: %d %s", accepted.Code, accepted.Body)
	}
	sbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)
	sbomClaim := assessmentreport.Envelope{OrganizationID: b.o, WorkspaceID: b.w, EnvironmentID: b.e, ProducerID: producerID, ApplicationID: applicationID,
		RunID: "independent-sbom", Subject: subject, Format: assessmentreport.FormatCycloneDX, ReportDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(sbom)),
		Coverage: "complete", ObservedAt: now}
	sbomInput := marshal(assessmentSubmission{Envelope: sbomClaim, Report: sbom, Signature: ed25519.Sign(sbomSigner, sbomClaim.SigningMessage())})
	sbomResponse := b.serve(handler, producer, "submitAssessmentReport", http.MethodPost, assessmentReportPath, nil, sbomInput, nil)
	if sbomResponse.Code != http.StatusOK || !strings.Contains(sbomResponse.Body.String(), `"coverage":"complete"`) ||
		strings.Contains(sbomResponse.Body.String(), receipt.Receipt) {
		t.Fatalf("SBOM coverage was conflated with build origin: %d %s", sbomResponse.Code, sbomResponse.Body)
	}
	configure(2, map[string]bool{"revoke": true})
	readLineage(applicationID, nil)
	assertGraph(workload, "incoming", workloadBaseCount, "")
	if revoked := submit(producer, rotated, rotatedSigner); revoked.Code != http.StatusForbidden {
		t.Fatalf("revoked trust kept build intake: %d %s", revoked.Code, revoked.Body)
	}
	sbomRetry := b.serve(handler, producer, "submitAssessmentReport", http.MethodPost, assessmentReportPath, nil, sbomInput, nil)
	if sbomRetry.Code != http.StatusOK || !bytes.Equal(sbomRetry.Body.Bytes(), sbomResponse.Body.Bytes()) {
		t.Fatalf("build revocation changed retained SBOM coverage: %d %s", sbomRetry.Code, sbomRetry.Body)
	}
}

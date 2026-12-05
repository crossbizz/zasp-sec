package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

func TestTP08RemediationReliabilityOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	caller := b.member("security_admin", "view", "view_compliance")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(-4 * time.Hour).Truncate(24 * time.Hour).Add(3 * time.Hour)
	if time.Since(start) < 3*time.Hour {
		start = start.Add(-24 * time.Hour)
	}
	first := start.Add(-time.Hour)
	finding, occurrence, workload, deniedOccurrence, deniedWorkload := b.id(), b.id(), b.id(), b.id(), b.id()
	repository, integration, application, proposal, attempt := b.id(), b.id(), b.id(), b.id(), b.id()
	credential, connection, queuedAttempt, extraProposal := b.id(), b.id(), b.id(), b.id()
	providerRepository := int64(crc32.ChecksumIEEE([]byte(repository))) + 1
	actor := caller.identity.PrincipalID.String()
	revision := strings.Repeat("a", 40)
	b.seed(func() {
		b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'kubernetes_workload','Support workload','active',$7,$7,'asset','kubernetes'),
 ($1,$2,$3,$5,'kubernetes_workload','Denied workload','active',$7,$7,'asset','kubernetes'),
 ($1,$2,$3,$6,'github_repository','Support API','active',$7,$7,'tool','github')`, b.o, b.w, b.e, workload, deniedWorkload, repository, first)
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
VALUES($1,$2,$3,$4,'code_cloud','TEST-RELIABILITY','Dependency fixture','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,first_seen,owner)
VALUES($1,$2,$3,$4,'reliability-fixture','dependencies','environment',$3,$5,'Support Platform')`, b.o, b.w, b.e, finding, first)
		b.exec(`INSERT INTO zasp_code_cloud.period_owner_history(organization_id,workspace_id,environment_id,finding_id,recorded_at,owner)
VALUES($1,$2,$3,$4,$5,'Support Platform')`, b.o, b.w, b.e, finding, first)
		for index, selector := range [][2]string{{occurrence, workload}, {deniedOccurrence, deniedWorkload}} {
			b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,evidence_id,first_seen,last_seen,sla_due)
VALUES($1,$2,$3,$5,$4,$6,'asset',$7,'high','high','runtime',$6,$8,$9,$9,$9::timestamptz+interval '1 day')`, b.o, b.w, b.e, finding, selector[0], fmt.Sprintf("rollout-%d", index), selector[1], b.id(), first)
			b.exec(`INSERT INTO zasp_code_cloud.finding_membership_history(organization_id,workspace_id,environment_id,occurrence_id,finding_id,joined_at)
VALUES($1,$2,$3,$5,$4,$6)`, b.o, b.w, b.e, finding, selector[0], first)
		}
		b.exec(`INSERT INTO zasp_code_cloud.fix_proposals(organization_id,workspace_id,environment_id,finding_id,proposal_id,version,category,body)
VALUES($1,$2,$3,$4,$5,1,'dependencies',jsonb_build_object('id',$5::text,'finding_id',$4::text,'version',1,'category','dependencies')),
 ($1,$2,$3,$4,$6,1,'dependencies',jsonb_build_object('id',$6::text,'finding_id',$4::text,'version',1,'category','dependencies'))`, b.o, b.w, b.e, finding, proposal, extraProposal)
		b.exec(`INSERT INTO zasp_code_cloud.fix_attempts(organization_id,workspace_id,environment_id,finding_id,proposal_id,attempt_id,actor_id,proposal_version,revision,selection,preview,state,external_receipt,created_at,updated_at)
VALUES($1,$2,$3,$4,$5,$6,$7,1,$8,jsonb_build_object('occurrence_ids',jsonb_build_array($9::text)),'{}','draft_opened','https://github.com/acme/support/pull/23',$10,$11)`,
			b.o, b.w, b.e, finding, proposal, attempt, actor, revision, occurrence, start, start.Add(2*time.Minute))
		b.exec(`INSERT INTO zasp_code_cloud.fix_delivery_claim_history(organization_id,workspace_id,environment_id,attempt_id,lease_id,recorded_at)
VALUES($1,$2,$3,$4,$5,$7),($1,$2,$3,$4,$6,$8)`, b.o, b.w, b.e, attempt, b.id(), b.id(), start.Add(30*time.Second), start.Add(time.Minute))
		b.exec(`INSERT INTO zasp_code_cloud.fix_attempts(organization_id,workspace_id,environment_id,finding_id,proposal_id,attempt_id,actor_id,proposal_version,revision,selection,preview,state,writer_generation)
VALUES($1,$2,$3,$4,$5,$6,$7,1,$8,jsonb_build_object('occurrence_ids',jsonb_build_array($9::text)),'{}','queued',1)`,
			b.o, b.w, b.e, finding, extraProposal, queuedAttempt, actor, revision, occurrence)
		b.exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,state)
VALUES($1,$2,$3,$4,'github','v1','GitHub fixture','active')`, b.o, b.w, b.e, integration)
		b.exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,enabled,selected_by)
VALUES($1,$2,$3,$4,$5,true,$6)`, b.o, b.w, b.e, integration, repository, actor)
		b.exec(`INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at)
VALUES($1,$2,$3,$4,$5,'github','ref:github/installation/123456','verified',now())`, b.o, b.w, b.e, integration, connection)
		b.exec(`INSERT INTO zasp_connector_credentials(organization_id,workspace_id,environment_id,id,integration_id,provider,credential_class,credential_reference,version,metadata)
VALUES($1,$2,$3,$4,$5,'github','github_installation_reference','ref:github/installation/123456',1,'{"source":"nango","installation_id":"123456","account_id":"12","app_id":"21"}')`, b.o, b.w, b.e, credential, integration)
		b.exec(`INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,entity_id,source,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,stable_fields)
VALUES($1,$2,$3,$4,$5,'github',$6,$7,'present','{"default_branch":"main"}',$8,$8,'github','github_repository','{"installation_id":"123456","owner":"acme","repository":"support"}')`,
			b.o, b.w, b.e, integration, repository, fmt.Sprintf("github:repository:%d", providerRepository), b.id(), first)
		b.exec(`INSERT INTO zasp_code_cloud.github_check_bindings(organization_id,workspace_id,environment_id,integration_id,repository_id,provider_repository_id,owner_id,discovery_app_id,read_app_id,read_installation_id,checks_app_id,checks_installation_id,enabled,required_branches,lockfile_path)
VALUES($1,$2,$3,$4,$5,$6,12,21,22,1001,23,1002,true,'{}','package-lock.json')`, b.o, b.w, b.e, integration, repository, providerRepository)
		b.exec(`INSERT INTO zasp_code_cloud.github_check_jobs(organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha,pull_number,base_branch,generation,state,observed_at,base_sha,advisory_run,advisory_conclusion,enforcement,assessed_at)
VALUES($1,$2,$3,$4,$5,repeat('b',40),1,'main',1,'complete',$6,$7,11,'success','advisory',$8),
 ($1,$2,$3,$4,$5,repeat('c',40),1,'main',2,'complete',$6,$7,12,'success','advisory',$9)`,
			b.o, b.w, b.e, integration, repository, start.Add(10*time.Minute), revision, start.Add(11*time.Minute), start.Add(30*time.Minute))
		b.exec(`INSERT INTO zasp_code_cloud.applications(organization_id,workspace_id,environment_id,application_id,name)
VALUES($1,$2,$3,$4,'Support')`, b.o, b.w, b.e, application)
		b.exec(`INSERT INTO zasp_code_cloud.application_assets(organization_id,workspace_id,environment_id,application_id,subject_kind,subject_id,evidence_id,observed_at)
VALUES($1,$2,$3,$4,'tool',$5,$6,$7)`, b.o, b.w, b.e, application, repository, b.id(), first)
		for index := 0; index < 2; index++ {
			b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,requested_at,finished_at,receipt)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'package-lock.json',$9,11,12,$10,'complete',$11,$12,'{}')`,
				b.o, b.w, b.e, integration, repository, b.id(), actor, revision, b.id(), providerRepository, start, start.Add(time.Duration(index+2)*time.Minute))
		}
	})
	lease := b.id()
	for _, token := range []string{lease, lease, b.id()} {
		b.exec(`UPDATE zasp_code_cloud.fix_attempts SET delivery_lease=$5,delivery_deadline=clock_timestamp()+interval '30 seconds' WHERE (organization_id,workspace_id,environment_id,attempt_id)=($1,$2,$3,$4)`, b.o, b.w, b.e, queuedAttempt, token)
	}
	if claims := b.text(`SELECT count(*)::text FROM zasp_code_cloud.fix_delivery_claim_history WHERE attempt_id=$1`, queuedAttempt); claims != "2" {
		t.Fatalf("delivery claim history duplicates a reused lease: %s", claims)
	}
	parseID := func(value string) domain.ProductID {
		id, err := domain.ParseProductID(value)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	store, err := deploymentverification.NewStore(verificationOperator{b.login("zasp_operator")})
	if err != nil {
		t.Fatal(err)
	}
	base := deploymentverification.Target{Scope: b.scope, FindingID: parseID(finding), OccurrenceID: parseID(occurrence), WorkloadID: parseID(workload),
		DeploymentReaderID: parseID(b.id()), AssessmentReaderID: parseID(b.id()), DeploymentUID: "support-uid", ServiceUID: "service-uid", ContainerName: "api",
		AffectedDigest: "sha256:" + strings.Repeat("1", 64), ReplacementDigest: "sha256:" + strings.Repeat("2", 64), Ecosystem: "npm",
		Package: "fixture-dependency", Advisory: "TEST-RELIABILITY", AffectedVersion: "1.0.0", ReplacementVersion: "1.0.1", Freshness: 40 * time.Minute}
	other := base
	other.OccurrenceID, other.WorkloadID, other.DeploymentUID = parseID(deniedOccurrence), parseID(deniedWorkload), "denied-uid"
	for _, target := range []deploymentverification.Target{base, other} {
		if err := store.Register(b.ctx, target); err != nil {
			t.Fatal(err)
		}
		key := deploymentverification.Key{Scope: b.scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
		dated := func(cursor uint64, minute int, reader domain.ProductID) deploymentverification.Observation {
			at := start.Add(time.Duration(minute) * time.Minute)
			return deploymentverification.Observation{Scope: b.scope, ReaderID: reader, EvidenceID: parseID(b.id()), Cursor: cursor, ObservedAt: at, IngestedAt: at.Add(time.Minute)}
		}
		assessment := deploymentverification.Assessment{Observation: dated(1, 5, target.AssessmentReaderID), Digest: target.ReplacementDigest,
			Ecosystem: target.Ecosystem, Package: target.Package, Advisory: target.Advisory, Complete: true, Versions: []string{target.ReplacementVersion}}
		configured := []deploymentverification.Deployment{
			{Observation: dated(1, 10, target.DeploymentReaderID), Complete: true},
			{Observation: dated(2, 20, target.DeploymentReaderID), Complete: true},
			{Observation: dated(3, 25, target.DeploymentReaderID), Complete: false},
			{Observation: dated(4, 30, target.DeploymentReaderID), Complete: true},
		}
		for n := range configured {
			value := &configured[n]
			value.WorkloadID, value.DeploymentUID, value.ServiceUID, value.ContainerName, value.ExpectedReplicas = target.WorkloadID, target.DeploymentUID, target.ServiceUID, target.ContainerName, 3
			if value.Complete {
				for _, uid := range []string{"one", "two", "three"} {
					digest := target.ReplacementDigest
					if n != 1 && uid == "three" {
						digest = target.AffectedDigest
					}
					value.Instances = append(value.Instances, deploymentverification.Instance{UID: uid, Digest: digest, Eligible: true})
				}
			}
		}
		for pass := 0; pass < 2; pass++ {
			clock := func(at time.Time) time.Time {
				if pass == 0 {
					return at
				}
				return start.Add(32 * time.Minute)
			}
			if _, err := store.ApplyAssessment(b.ctx, key, assessment, clock(assessment.IngestedAt)); err != nil {
				t.Fatal(err)
			}
			for n, value := range configured {
				status, err := store.ApplyDeployment(b.ctx, key, value, clock(value.IngestedAt))
				if err != nil || status.CurrentlyVerified != (pass == 0 && n == 1) {
					t.Fatalf("unexpected closure state on pass %d and read %d: %+v / %v", pass, n, status, err)
				}
			}
		}
	}
	baseChecker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == deniedWorkload {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return baseChecker.Check(ctx, request)
	})
	read := func(end time.Time, key string) *httptest.ResponseRecorder {
		t.Helper()
		request := fmt.Sprintf(`{"period_start":%q,"period_end":%q}`, start.Format(time.RFC3339), end.Format(time.RFC3339))
		return b.serve(&discoveryWorkflowSurface{evidenceDB: b.product}, caller, "createCodeCloudPeriodExport", http.MethodPost,
			codeCloudPeriodExportsPath, nil, request, map[string]string{"Idempotency-Key": key})
	}
	var payload struct {
		Report map[string]json.RawMessage `json:"remediation_reliability"`
	}
	assert := func(response *httptest.ResponseRecorder, expected map[string]string) {
		t.Helper()
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &payload) != nil || strings.Contains(response.Body.String(), deniedOccurrence) {
			t.Fatalf("report failed or crossed tenant scope: %d %s", response.Code, response.Body)
		}
		for key, value := range expected {
			if actual := string(payload.Report[key]); actual != value {
				t.Errorf("%s = %s, want %s", key, actual, value)
			}
		}
	}
	const mixedKey = "p08-fixture-mixed-rollout"
	mixedCutoff := start.Add(35 * time.Minute)
	mixed := read(mixedCutoff, mixedKey)
	assert(mixed, map[string]string{
		"draft_links": "1", "draft_link_latency_seconds_p95": "120", "delivery_claims": "2", "delivery_reclaims": "1", "attempts_with_delivery_claim": "1",
		"deployment_observations": "4", "mixed_rollout_observations": "2", "verified_occurrences": "1", "reopened_occurrences": "1",
		"time_to_verify_seconds_p95": "4860", "time_to_verify_samples": "1", "deployment_targets_with_evidence": "1",
		"stale_deployment_targets": "0", "fresh_mixed_deployment_targets": "1", "mixed_observation_age_seconds_p95": "300",
		"completed_github_assessments": "2", "unattributed_github_assessments": "0", "github_assessment_turnaround_seconds_p95": "180", "assessed_applications": "1",
		"check_publication_samples": "1", "check_publication_latency_seconds_p95": "60", "required_failure_checks": "0",
	})
	var weeks []struct {
		Active   int `json:"active_routing_owners"`
		Verified int `json:"verified_with_owner"`
	}
	var missing map[string]string
	if json.Unmarshal(payload.Report["weekly_rollout_activity"], &weeks) != nil || len(weeks) != 1 || weeks[0].Active != 1 || weeks[0].Verified != 1 ||
		json.Unmarshal(payload.Report["unmeasured"], &missing) != nil || missing["cost_per_assessed_application"] != "attributed_cost_unavailable" || missing["check_latency_p95"] != "" {
		t.Fatalf("weekly denominator or missing spend came from the wrong evidence: %s", mixed.Body)
	}
	assert(read(start.Add(2*time.Hour), "p08-fixture-stale-rollout"), map[string]string{
		"stale_deployment_targets": "1", "stale_deployment_age_seconds_p95": "3000", "fresh_mixed_deployment_targets": "0", "mixed_observation_age_seconds_p95": "null",
	})
	if repeated := read(mixedCutoff, mixedKey); !bytes.Equal(mixed.Body.Bytes(), repeated.Body.Bytes()) {
		t.Fatal("report replay did not reuse the same immutable snapshot")
	}
}

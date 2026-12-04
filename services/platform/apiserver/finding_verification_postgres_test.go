package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type verificationOperator struct{ connection *pgx.Conn }

func (operator verificationOperator) QueryJSON(ctx context.Context, statement string, args ...any) (json.RawMessage, error) {
	var result json.RawMessage
	err := operator.connection.QueryRow(ctx, statement, args...).Scan(&result)
	if err == nil && result == nil {
		result = json.RawMessage(`null`)
	}
	return result, err
}

// T-G09, T-G10 and T-F13 on the sealed database and production risk detail
// handler. The independently scoped provider evidence is a test fixture.
func TestProductionFindingVerificationOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if b.text(`SELECT (to_regclass('zasp_code_cloud.rollout_targets') IS NOT NULL)::text`) != "true" {
		t.Fatal("the installed baseline does not include v8 verification")
	}
	principal := b.member("read_only_viewer", "view")
	finding, occurrence, workload, hiddenOccurrence, hiddenWorkload := b.id(), b.id(), b.id(), b.id(), b.id()
	visibleEvidence, hiddenEvidence := b.id(), b.id()
	b.seed(func() {
		b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind)
 VALUES($1,$2,$3,$4,'kubernetes_workload','Support workload','active',now(),now(),'asset'),($1,$2,$3,$5,'kubernetes_workload','Restricted workload','active',now(),now(),'asset')`, b.o, b.w, b.e, workload, hiddenWorkload)
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
 VALUES($1,$2,$3,$4,'code_cloud','ZADV-026','Scoped dependency finding','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_risk_finding_evidence(organization_id,workspace_id,environment_id,finding_id,position,evidence_id)
 VALUES($1,$2,$3,$4,1,$5)`, b.o, b.w, b.e, finding, visibleEvidence)
		b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,first_seen)
 VALUES($1,$2,$3,$4,'rollout-fixture','dependencies','environment',$3,now())`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,evidence_id,first_seen,last_seen,sla_due)
 VALUES($1,$2,$3,$5,$4,'rollout-fixture-public','asset',$6,'high','high','runtime','Support workload',$9,now(),now(),now()+interval '1 day'),
 ($1,$2,$3,$7,$4,'rollout-fixture-restricted','asset',$8,'high','high','runtime','Restricted workload',$10,now(),now(),now()+interval '1 day')`, b.o, b.w, b.e, finding, occurrence, workload, hiddenOccurrence, hiddenWorkload, visibleEvidence, hiddenEvidence)
	})
	parseID := func(value string) domain.ProductID {
		id, err := domain.ParseProductID(value)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	operator := verificationOperator{b.login("zasp_operator")}
	store, err := deploymentverification.NewStore(operator)
	if err != nil {
		t.Fatal(err)
	}
	affected := "sha256:" + strings.Repeat("1", 64)
	replacement := "sha256:" + strings.Repeat("2", 64)
	target := deploymentverification.Target{Scope: b.scope, FindingID: parseID(finding), OccurrenceID: parseID(occurrence), WorkloadID: parseID(workload),
		DeploymentReaderID: parseID(b.id()), AssessmentReaderID: parseID(b.id()), DeploymentUID: "support-uid", ServiceUID: "service-uid", ContainerName: "api",
		AffectedDigest: affected, ReplacementDigest: replacement, Ecosystem: "npm", Package: "@northstar/request-kit", Advisory: "ZADV-026",
		AffectedVersion: "2.4.1", ReplacementVersion: "2.4.2", Freshness: time.Hour}
	if err := store.Register(b.ctx, target); err != nil {
		t.Fatal(err)
	}
	secretTarget := target
	secretTarget.OccurrenceID, secretTarget.WorkloadID = parseID(hiddenOccurrence), parseID(hiddenWorkload)
	secretTarget.DeploymentUID = "restricted-uid"
	if err := store.Register(b.ctx, secretTarget); err != nil {
		t.Fatal(err)
	}
	contextNow := time.Now().UTC().Truncate(time.Microsecond)
	key := deploymentverification.Key{Scope: b.scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
	assessment := deploymentverification.Assessment{Observation: deploymentverification.Observation{Scope: b.scope, ReaderID: target.AssessmentReaderID, EvidenceID: parseID(b.id()), Cursor: 1, ObservedAt: contextNow.Add(-time.Minute), IngestedAt: contextNow},
		Digest: replacement, Ecosystem: "npm", Package: target.Package, Advisory: target.Advisory, Complete: true, Versions: []string{"2.4.2"}}
	if _, err := store.ApplyAssessment(b.ctx, key, assessment, contextNow); err != nil {
		t.Fatal(err)
	}
	oldChecker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == hiddenWorkload {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return oldChecker.Check(ctx, request)
	})
	handler, err := newRiskHTTPHandler(&PostgresRepository{database: b.product}, []byte(strings.Repeat("v", 32)), time.Now, FindingTicketCreatorFunc(func(context.Context, FindingTicketCommand) (FindingTicket, error) {
		return FindingTicket{}, ErrRepositoryUnavailable
	}))
	if err != nil {
		t.Fatal(err)
	}
	read := func() findingVerification {
		t.Helper()
		response := b.serve(handler, principal, "getFinding", http.MethodGet, "/api/v1/findings/"+finding, map[string]string{"id": finding}, "", nil)
		var value RiskFinding
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &value) != nil || len(value.ProductionVerification) != 1 || value.ProductionVerification[0].OccurrenceID != occurrence || strings.Contains(response.Body.String(), hiddenOccurrence) || strings.Contains(response.Body.String(), "Restricted workload") {
			t.Fatalf("scoped finding read: %d %s", response.Code, response.Body.String())
		}
		return value.ProductionVerification[0]
	}
	apply := func(cursor uint64, observed time.Time, replacementCount int, complete bool) {
		t.Helper()
		value := deploymentverification.Deployment{Observation: deploymentverification.Observation{Scope: b.scope, ReaderID: target.DeploymentReaderID, EvidenceID: parseID(b.id()), Cursor: cursor, ObservedAt: observed, IngestedAt: contextNow},
			WorkloadID: target.WorkloadID, DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName, ExpectedReplicas: 3, Complete: complete}
		if complete {
			for index, uid := range []string{"pod-a", "pod-b", "pod-c"} {
				digest := affected
				if index < replacementCount {
					digest = replacement
				}
				value.Instances = append(value.Instances, deploymentverification.Instance{UID: uid, Digest: digest, Eligible: true})
			}
		}
		if _, err := store.ApplyDeployment(b.ctx, key, value, contextNow); err != nil {
			t.Fatal(err)
		}
	}
	apply(1, contextNow.Add(-5*time.Second), 2, true)
	if value := read(); value.Status.CurrentlyVerified || value.Status.OnReplacement != 2 || value.Status.OnAffected != 1 || value.Status.Eligible != 3 || len(value.History) != 0 {
		t.Fatalf("mixed rollout: %+v", value)
	}
	store, _ = deploymentverification.NewStore(operator)
	apply(2, contextNow.Add(-4*time.Second), 3, true)
	value := read()
	if !value.Status.CurrentlyVerified || len(value.History) != 1 || value.Status.LastVerification.ID != value.History[0].ID {
		t.Fatalf("complete rollout: %+v", value)
	}
	verifiedID := value.History[0].ID
	apply(3, contextNow.Add(-6*time.Second), 0, true)
	if value := read(); !value.Status.CurrentlyVerified || len(value.History) != 1 {
		t.Fatalf("late observation: %+v", value)
	}
	apply(3, contextNow.Add(-3*time.Second), 0, false)
	if value := read(); value.Status.CurrentlyVerified || value.Status.Coverage != deploymentverification.CoverageUnknown || value.Status.LastVerification.ID != verifiedID {
		t.Fatalf("lost reader: %+v", value)
	}
	apply(4, contextNow.Add(-2*time.Second), 1, true)
	apply(4, contextNow.Add(-2*time.Second), 1, true)
	if value := read(); value.Status.Disposition != deploymentverification.DispositionReopened || len(value.History) != 2 || value.History[1].ID != verifiedID {
		t.Fatalf("rollback: %+v", value)
	}
	var raw json.RawMessage
	if err := b.login("zasp_svc_api").QueryRow(b.ctx, `SELECT zasp_code_cloud.load_rollout($1,$2,$3,$4,$5)`, b.o, b.w, b.e, finding, occurrence).Scan(&raw); err == nil {
		t.Fatal("API role loaded raw writer state")
	}
}

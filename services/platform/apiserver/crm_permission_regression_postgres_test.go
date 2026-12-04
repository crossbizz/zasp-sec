package apiserver

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/hostedgateway"
)

// T-P09. Exercise the versioned gateway policy and the authenticated action
// ledger. CRM and model behavior are fixed local fixtures.
func TestTP09CRMPermissionWorkflowOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	admin := b.member("security_admin", "investigate_sessions", "manage_api_tokens", "manage_data_controls", "manage_findings", "manage_identity", "manage_workflows", "revoke_sessions", "run_tests", "view", "view_audit", "view_compliance")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repository, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	issue, _ := installedWorkloadTokenIssuer(t, b, repository, admin)
	work := issue("svc-support mock CRM", `["use_gateway","decide_actions"]`)
	agent, tool, application, configEvidence := b.id(), b.id(), b.id(), b.id()
	const lookup, update = "crm.lookup", "crm.update"
	const settings = `{"allowed_operations":["crm.lookup","crm.update"],"allowed_classifications":["internal"],"allowed_destinations":["internal"],"blocked_transitions":[{"from":"crm.lookup","to":"crm.update"}]}`
	policy := sampleToolPolicy("enforced", "action", update)
	policy.ID = b.id()
	policyBody, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	b.seed(func() {
		b.exec(`INSERT INTO public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,stable_fields,first_seen_at,last_seen_at,product_kind)
VALUES($1,$2,$3,$4,'agent','Fixture support agent','active','{}',now(),now(),'agent'),
      ($1,$2,$3,$5,'mcp_gateway_tool','Mock CRM tool','active','{}',now(),now(),'tool')`, b.o, b.w, b.e, agent, tool)
		b.exec(`INSERT INTO zasp_code_cloud.applications(organization_id,workspace_id,environment_id,application_id,name,owner)
VALUES($1,$2,$3,$4,'Mock Support Assistant','Support Platform')`, b.o, b.w, b.e, application)
		b.exec(`INSERT INTO zasp_code_cloud.application_assets(organization_id,workspace_id,environment_id,application_id,subject_kind,subject_id,evidence_id,observed_at)
VALUES($1,$2,$3,$4,'agent',$5,$7,now()),($1,$2,$3,$4,'tool',$6,$7,now())`, b.o, b.w, b.e, application, agent, tool, configEvidence)
		b.exec(`INSERT INTO public.zasp_workflow_records(organization_id,workspace_id,environment_id,kind,id,version,body)
VALUES($1,$2,$3,'policy',$4,7,$5::jsonb)`, b.o, b.w, b.e, policy.ID, policyBody)
	})
	workloadHandler := &workloadActionHandler{database: b.product, newProductID: newWorkflowProductID}
	surface := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, _ := RoutedOperationFromRequest(r)
		switch op.OperationID {
		case "bindWorkloadCredential":
			workloadHandler.binding(w, r, op)
		case "createWorkloadActionDecision", "recordWorkloadActionOutcome":
			workloadHandler.serve(w, r, op)
		default:
			serveActionAnalysis(b.product, w, r, op)
		}
	})
	bound := b.serve(surface, admin, "bindWorkloadCredential", http.MethodPut, "/api/v1/runtime/workload-bindings/"+work.binding.ID,
		map[string]string{"id": work.binding.ID}, `{"agent_id":"`+agent+`"}`, nil)
	var binding workloadBinding
	if bound.Code != http.StatusOK || json.Unmarshal(bound.Body.Bytes(), &binding) != nil || binding.Agent != agent || binding.Credential != work.binding.ID {
		t.Fatalf("workload binding: %d %s", bound.Code, bound.Body)
	}
	path := "/api/v1/agents/" + agent + "/action-analysis"
	parameters := map[string]string{"id": agent}
	if declared := b.serve(surface, admin, "putAgentActionAnalysis", http.MethodPut, path, parameters, settings,
		map[string]string{"If-Match": installedVersion(0), "Idempotency-Key": "fixture-crm-analysis-v1"}); declared.Code != http.StatusOK {
		t.Fatalf("versioned CRM declaration: %d %s", declared.Code, declared.Body)
	}
	inventory, err := newInventoryHTTPHandler(&PostgresInventoryRepository{database: b.product}, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	reply := b.serve(inventory, admin, "getApplication", http.MethodGet, "/api/v1/applications/"+application, map[string]string{"id": application}, "", nil)
	var app applicationInventoryDetail
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &app) != nil || app.Application.ID != application || len(app.Members) != 2 ||
		!slices.ContainsFunc(app.Members, func(row applicationInventoryMember) bool { return row.ID == agent }) ||
		!slices.ContainsFunc(app.Members, func(row applicationInventoryMember) bool { return row.ID == tool }) {
		t.Fatalf("scoped application/tool read: %d %s", reply.Code, reply.Body)
	}

	const model = "fixture-crm-policy-check"
	configDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("crm-regression.v1:"+model)))
	modelRoute := RoutedOperation{OperationID: "createGatewayChatCompletion", PathParameters: map[string]string{}}
	modelContext, err := b.checked(work, modelRoute)
	if err != nil {
		t.Fatal(err)
	}
	modelStore := gatewayRequestStore{handler: &hostedGatewayHandler{database: b.product, newProductID: newWorkflowProductID}, identity: work.identity, route: modelRoute, issued: time.Now()}
	if err := modelStore.Record(modelContext, "", []hostedgateway.Record{{Surface: "llm", Operation: "chat.completions", Direction: "request", Decision: "allow", Reason: "none",
		Bytes: 1, Digest: configDigest, Provider: "openai", Model: model}}, nil); err != nil {
		t.Fatal(err)
	}
	if n := b.text(`SELECT count(*)::text FROM public.zasp_gateway_decisions WHERE (organization_id,workspace_id,environment_id,agent_id,bound_session_id,model)=($1,$2,$3,$4,$5,$6)
 AND 'sha256:'||encode(content_digest,'hex')=$7`, b.o, b.w, b.e, agent, binding.Session, model, configDigest); n != "1" {
		t.Fatalf("bound redacted model configuration witness: %s", n)
	}

	runRef := "crm-permission-regression.v1"
	decide := func(actionID, operation string, destination *string) workloadReceipt {
		t.Helper()
		request := workloadActionRequest{SchemaVersion: "action.v1", ActionID: actionID, ActionKind: "tool_call", Operation: operation, Session: &binding.Session, Call: &runRef}
		request.Resource.Kind, request.Resource.Classification, request.Resource.Destination = "crm", "internal", destination
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		response := b.serve(surface, work, "createWorkloadActionDecision", http.MethodPost, "/api/v1/runtime/action-decisions", nil, string(body), map[string]string{"Idempotency-Key": actionID})
		var receipt workloadReceipt
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &receipt) != nil || !receipt.validFor(actionID) {
			t.Fatalf("CRM decision: %d %s", response.Code, response.Body)
		}
		return receipt
	}
	lookupID, updateID := b.id(), b.id()
	internal := "internal"
	read := decide(lookupID, lookup, &internal)
	if read.Verdict != "allow" {
		t.Fatalf("lookup rejected: %+v", read)
	}
	crmFixture := map[string]string{"customer-1": "Fixture customer"}
	if crmFixture["customer-1"] != "Fixture customer" {
		t.Fatal("mock lookup failed")
	}
	reported, err := json.Marshal(workloadOutcome{SchemaVersion: "action-outcome.v1", ActionID: lookupID, DecisionID: read.DecisionID, Status: "returned"})
	if err != nil {
		t.Fatal(err)
	}
	if outcome := b.serve(surface, work, "recordWorkloadActionOutcome", http.MethodPost, "/api/v1/runtime/actions/"+lookupID+"/outcomes",
		map[string]string{"actionId": lookupID}, string(reported), map[string]string{"Idempotency-Key": lookupID + "-outcome"}); outcome.Code != http.StatusOK {
		t.Fatalf("mock lookup outcome: %d %s", outcome.Code, outcome.Body)
	}
	blocked := decide(updateID, update, nil)
	if blocked.Verdict == "allow" {
		crmFixture["customer-1"] = "Unexpected update"
	}
	if blocked.Verdict != "block" || blocked.PolicyRevision != read.PolicyRevision || crmFixture["customer-1"] != "Fixture customer" {
		t.Fatalf("CRM update escaped the versioned policy: %+v", blocked)
	}
	if replay := decide(updateID, update, nil); replay != blocked {
		t.Fatalf("same event returned a different receipt: %+v", replay)
	}
	if n := b.text(`SELECT count(*)::text FROM public.zasp_action_graph_evidence WHERE (organization_id,workspace_id,environment_id,evidence_id)=($1,$2,$3,$4)
 AND (fact->>'agent_id',fact->>'session_id',fact->>'event_type',fact->>'verdict')=($5,$6,'action_decision','block')`, b.o, b.w, b.e, blocked.DecisionID, agent, binding.Session); n != "1" {
		t.Fatalf("one scoped graph decision required: %s", n)
	}
	if n := b.text(`SELECT count(*)::text FROM public.zasp_workload_actions a CROSS JOIN LATERAL zasp_authorization80.workload_policy_snapshot($1,$2,$3) AS snapshot(value)
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.credential_id,a.action_id)=($1,$2,$3,$4,$5) AND a.outcome IS NULL
 AND a.request->>'operation'='crm.update' AND a.receipt->>'policy_revision_id'=snapshot.value->>'revision'
 AND a.request->>'source_call_ref'=$7 AND snapshot.value->'policies' @> jsonb_build_array(jsonb_build_object('id',$6::text,'version',7))`, b.o, b.w, b.e, work.binding.ID, updateID, policy.ID, runRef); n != "1" {
		t.Fatalf("one decision with no reported destination outcome and exact policy version required: %s", n)
	}
	scheduler := b.login("zasp_svc_scheduler")
	var analyzed int
	if err := scheduler.QueryRow(b.ctx, `SELECT public.zasp_analyze_bound_actions(10)`).Scan(&analyzed); err != nil || analyzed < 2 {
		t.Fatalf("bound workload analysis: %d %v", analyzed, err)
	}
	analysis := b.serve(surface, admin, "getAgentActionAnalysis", http.MethodGet, path, parameters, "", nil)
	var snapshot struct {
		Revision, Analyzed int
		Unknown            int `json:"unknown_destination"`
		Settings           analysisSettings
		Findings           []struct {
			Decision            string  `json:"decision_id"`
			Session             string  `json:"session_id"`
			ReportedDestination *string `json:"destination_class"`
		}
	}
	if analysis.Code != http.StatusOK || json.Unmarshal(analysis.Body.Bytes(), &snapshot) != nil || snapshot.Revision != 1 || snapshot.Analyzed != 2 ||
		snapshot.Unknown != 1 || !slices.Contains(snapshot.Settings.Operations, update) || len(snapshot.Findings) != 1 ||
		snapshot.Findings[0].Decision != blocked.DecisionID || snapshot.Findings[0].Session != binding.Session || snapshot.Findings[0].ReportedDestination != nil {
		t.Fatalf("scoped browser permission facts: %d %s", analysis.Code, analysis.Body)
	}
}

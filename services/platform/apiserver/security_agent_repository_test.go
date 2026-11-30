package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSecurityAgentPostgresRepositorySimulatesWithCanonicalPlanAuthority(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	definitionID := "pid_78000001-0000-4000-8000-000000000001"
	runID := "pid_78000006-0000-4000-8000-000000000006"
	evidenceID := "pid_78000005-0000-4000-8000-000000000005"
	auditID := "pid_78000002-0000-4000-8000-000000000002"
	correlationID := "pid_78000003-0000-4000-8000-000000000003"
	receiptID := "pid_78000004-0000-4000-8000-000000000004"
	expiresAt := time.Now().UTC().Truncate(time.Second).Add(15 * time.Minute)
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAutonomousReadySQL:      json.RawMessage(`{"release":true,"principal":true}`),
		postgresIdentityAdminSecurityAgentReadySQL:   json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAuthorityReadySQL:       json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentSimulateSQL:             json.RawMessage(`{"run_id":"` + runID + `","definition_id":"` + definitionID + `","definition_version":2,"plan_hash":"sha256:` + strings.Repeat("a", 64) + `","catalog_version":"security-agent-actions-v1","expires_at":"` + expiresAt.Format(time.RFC3339) + `","matched_evidence_ids":["` + evidenceID + `"],"summary":"Review exposed credential","steps":[{"index":0,"action":"create_temporary_policy","authorization":"approval_required","approval_required":true}],"side_effects":0,"version":1,"audit_id":"` + auditID + `","correlation_id":"` + correlationID + `","receipt_id":"` + receiptID + `","replayed":false}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	input := SecurityAgentSimulationRequest{DefinitionID: definitionID, IdempotencyKey: "simulate-agent-idem-0001", ExpectedVersion: 2, RunID: runID, Goal: "Review exposed credential", EvidenceIDs: []string{evidenceID}, ExpiresAt: expiresAt, AuditID: auditID, CorrelationID: correlationID, ReceiptID: receiptID}
	result, err := repository.SimulateSecurityAgent(context.Background(), identity, input)
	if err != nil || result.PlanHash != "sha256:"+strings.Repeat("a", 64) || result.SideEffects != 0 || result.Replayed {
		t.Fatalf("simulation=%#v err=%v", result, err)
	}
	want := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), definitionID, identity.PrincipalID.String(), input.IdempotencyKey, int64(2), runID, input.Goal, json.RawMessage(`["` + evidenceID + `"]`), expiresAt, auditID, correlationID, receiptID}
	if database.statements[6] != postgresSecurityAgentSimulateSQL || !reflect.DeepEqual(database.arguments[6], want) {
		t.Fatalf("statement=%q args=%#v", database.statements[6], database.arguments[6])
	}
}

func TestSecurityAgentPostgresRepositoryPrefersV27RecoveryAuthority(t *testing.T) {
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresRecoverySecurityAgentReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil || repository.schema != ProductionRecoverySchemaVersion || !repository.SecurityAgentSessionIsolationAvailable() || !repository.SecurityAgentConnectorRevocationAvailable() {
		t.Fatalf("repository=%#v err=%v", repository, err)
	}
	if len(database.statements) != 1 || database.statements[0] != postgresRecoverySecurityAgentReadySQL {
		t.Fatalf("statements=%#v", database.statements)
	}
}

type securityAgentRepositoryDatabase struct {
	responses  map[string]json.RawMessage
	statements []string
	arguments  [][]any
}

func TestSecurityAgentPostgresRepositoryPrefersV26AttackLabAuthority(t *testing.T) {
	const attackLabReadySQL = `SELECT jsonb_build_object('release',zasp_attack_lab_execution_readiness($1,$2),'principal',zasp_security_agent_principal_ready('zasp_security_agent_api'))`
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		attackLabReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil || repository.schema != AttackLabExecutionSchemaVersion || !repository.SecurityAgentSessionIsolationAvailable() || !repository.SecurityAgentConnectorRevocationAvailable() {
		t.Fatalf("repository=%#v err=%v", repository, err)
	}
	if len(database.statements) != 2 || database.statements[0] != postgresRecoverySecurityAgentReadySQL || database.statements[1] != attackLabReadySQL {
		t.Fatalf("statements=%#v", database.statements)
	}
}

func TestSecurityAgentPostgresRepositoryPrefersV23ScopedAuthority(t *testing.T) {
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentConnectorRevocationReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil || repository.schema != SecurityAgentConnectorRevocationSchemaVersion {
		t.Fatalf("repository=%#v err=%v", repository, err)
	}
	if len(database.statements) != 5 || database.statements[0] != postgresRecoverySecurityAgentReadySQL || database.statements[1] != postgresAttackLabExecutionSecurityAgentReadySQL || database.statements[2] != postgresRedTeamExecutionSecurityAgentReadySQL || database.statements[3] != postgresSecurityAgentSessionIsolationReadySQL || database.statements[4] != postgresSecurityAgentConnectorRevocationReadySQL {
		t.Fatalf("statements=%#v", database.statements)
	}
}

func TestSecurityAgentPostgresRepositoryPrefersV24SessionIsolationAuthority(t *testing.T) {
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentSessionIsolationReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil || repository.schema != SecurityAgentSessionIsolationSchemaVersion || !repository.SecurityAgentSessionIsolationAvailable() || !repository.SecurityAgentConnectorRevocationAvailable() {
		t.Fatalf("repository=%#v err=%v", repository, err)
	}
	if len(database.statements) != 4 || database.statements[0] != postgresRecoverySecurityAgentReadySQL || database.statements[1] != postgresAttackLabExecutionSecurityAgentReadySQL || database.statements[2] != postgresRedTeamExecutionSecurityAgentReadySQL || database.statements[3] != postgresSecurityAgentSessionIsolationReadySQL {
		t.Fatalf("statements=%#v", database.statements)
	}
}

func TestSecurityAgentPostgresRepositoryRunsExactV24SessionTrigger(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	definitionID := "pid_78000001-0000-4000-8000-000000000001"
	runID := "pid_78000002-0000-4000-8000-000000000002"
	sessionID := "pid_78000003-0000-4000-8000-000000000003"
	auditID := "pid_78000004-0000-4000-8000-000000000004"
	correlationID := "pid_78000005-0000-4000-8000-000000000005"
	receiptID := "pid_78000006-0000-4000-8000-000000000006"
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentSessionIsolationReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentRunV24SQL:                json.RawMessage(`{"id":"` + runID + `","agent_id":"` + definitionID + `","state":"queued","evidence_ids":["` + sessionID + `"],"definition_version":1,"version":1,"audit_id":"` + auditID + `","correlation_id":"` + correlationID + `","receipt_id":"` + receiptID + `","replayed":false}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	input := SecurityAgentRunRequest{DefinitionID: definitionID, IdempotencyKey: "session-isolation-run-0001", ExpectedVersion: 1, RunID: runID, TriggerKind: "session", TriggerID: sessionID, AuditID: auditID, CorrelationID: correlationID, ReceiptID: receiptID}
	result, err := repository.RunSecurityAgent(context.Background(), identity, input)
	if err != nil || result.ID != runID || result.AgentID != definitionID || result.State != "queued" || !reflect.DeepEqual(result.EvidenceIDs, []string{sessionID}) {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if len(database.statements) != 5 || database.statements[4] != postgresSecurityAgentRunV24SQL {
		t.Fatalf("statements=%#v", database.statements)
	}
}

func TestSecurityAgentPostgresRepositoryReadsAndMutatesExactTenantControls(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	identity.FreshAuthenticated = true
	identity.FreshAuthExpiresAt = time.Date(2026, 8, 21, 12, 4, 0, 0, time.UTC)
	auditID := "pid_78000002-0000-4000-8000-000000000002"
	correlationID := "pid_78000003-0000-4000-8000-000000000003"
	receiptID := "pid_78000004-0000-4000-8000-000000000004"
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentExecutionControlsSQL:    json.RawMessage(`{"global":{"target":"global","action_key":"*","enabled":true,"version":1},"environment":{"target":"environment","action_key":"*","enabled":false,"version":0},"actions":[{"target":"action","action_key":"create_temporary_policy","enabled":false,"version":0},{"target":"action","action_key":"update_finding_response","enabled":false,"version":0}]}`),
		postgresSecurityAgentSetExecutionControlSQL:  json.RawMessage(`{"target":"environment","action_key":"*","enabled":true,"version":1,"audit_id":"` + auditID + `","correlation_id":"` + correlationID + `","receipt_id":"` + receiptID + `","replayed":false}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	controls, err := repository.GetSecurityAgentExecutionControls(context.Background(), identity)
	if err != nil || !controls.Global.Enabled || controls.Environment.Enabled || len(controls.Actions) != 2 || controls.Actions[0].ActionKey != "create_temporary_policy" || controls.Actions[1].ActionKey != "update_finding_response" {
		t.Fatalf("controls=%#v err=%v", controls, err)
	}
	input := SecurityAgentExecutionControlMutation{Target: "environment", ActionKey: "*", Enabled: true, IdempotencyKey: "set-agent-control-idem-0001", ExpectedVersion: 0, FreshAuthExpiresAt: identity.FreshAuthExpiresAt, AuditID: auditID, CorrelationID: correlationID, ReceiptID: receiptID}
	result, err := repository.SetSecurityAgentExecutionControl(context.Background(), identity, input)
	if err != nil || result.Target != "environment" || !result.Enabled || result.Version != 1 || result.Replayed {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	wantScope := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String()}
	wantMutation := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), identity.PrincipalID.String(), input.IdempotencyKey, input.Target, input.ActionKey, true, int64(0), identity.FreshAuthExpiresAt, auditID, correlationID, receiptID}
	if !reflect.DeepEqual(database.arguments[6], wantScope) || !reflect.DeepEqual(database.arguments[7], wantMutation) {
		t.Fatalf("arguments=%#v", database.arguments)
	}
	input.Target = "global"
	if _, err := repository.SetSecurityAgentExecutionControl(context.Background(), identity, input); !errors.Is(err, ErrRepositoryOperation) || len(database.statements) != 8 {
		t.Fatalf("global mutation err=%v statements=%#v", err, database.statements)
	}
}

func TestSecurityAgentPostgresRepositoryReadsExactActivationState(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	definitionID := "pid_78000001-0000-4000-8000-000000000001"
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAutonomousReadySQL:      json.RawMessage(`{"release":true,"principal":true}`),
		postgresIdentityAdminSecurityAgentReadySQL:   json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAuthorityReadySQL:       json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentDefinitionActivationSQL: json.RawMessage(`{"organization_id":"` + identity.Scope.OrganizationID().String() + `","workspace_id":"` + identity.Scope.WorkspaceID().String() + `","environment_id":"` + identity.Scope.EnvironmentID().String() + `","definition_id":"` + definitionID + `","activation":"validated","version":2,"definition_version":1,"body":{"id":"` + definitionID + `","name":"Review exposed credential","trigger_kind":"finding","trigger_source":"credential","environment_ids":["` + identity.Scope.EnvironmentID().String() + `"],"autonomy":"supervised","max_steps":1,"max_duration_seconds":300,"temporary_policy_seconds":600,"ai_token_budget":1000,"concurrency_limit":1,"allowed_actions":["update_finding_response"],"verification_kind":"finding_state","definition_version":1,"enabled":false},"updated_at":"2026-08-21T12:00:00Z"}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.GetSecurityAgentActivation(context.Background(), identity, definitionID)
	if err != nil || result.ID != definitionID || result.Activation != "validated" || result.Enabled || result.Version != 2 {
		t.Fatalf("activation=%#v err=%v", result, err)
	}
	want := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), definitionID}
	if database.statements[6] != postgresSecurityAgentDefinitionActivationSQL || !reflect.DeepEqual(database.arguments[6], want) {
		t.Fatalf("statement=%q args=%#v", database.statements[6], database.arguments[6])
	}
	legacy := database.responses[postgresSecurityAgentDefinitionActivationSQL]
	const testReference = `{"definition_id":"pid_89000012-0000-4000-8000-000000000002","definition_version":7}`
	for _, tc := range []struct {
		name, actions, verification, reference, activation string
		enabled, valid                                     bool
	}{
		{"existing_run_draft", `["run_test"]`, "test_run", testReference, "draft", false, true},
		{"existing_rerun_validated", `["rerun_test"]`, "test_run", testReference, "validated", false, true},
		{"existing_missing", `["run_test"]`, "test_run", "", "draft", false, false},
		{"existing_null", `["run_test"]`, "test_run", "null", "draft", false, false},
		{"existing_zero_version", `["run_test"]`, "test_run", strings.Replace(testReference, ":7", ":0", 1), "draft", false, false},
		{"existing_extra_prompt", `["run_test"]`, "test_run", strings.TrimSuffix(testReference, "}") + `,"prompt":"override"}`, "draft", false, false},
		{"existing_duplicate", `["run_test"]`, "test_run", strings.TrimSuffix(testReference, "}") + `,"definition_version":7}`, "draft", false, false},
		{"existing_wrong_action", `["update_finding_response"]`, "finding_state", testReference, "draft", false, false},
		{"existing_mixed_actions", `["run_test","rerun_test"]`, "test_run", testReference, "draft", false, false},
		{"existing_wrong_verification", `["run_test"]`, "finding_state", testReference, "draft", false, false},
		{"existing_execution_unavailable", `["run_test"]`, "test_run", testReference, "supervised", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := strings.Replace(string(legacy), `"allowed_actions":["update_finding_response"]`, `"allowed_actions":`+tc.actions, 1)
			payload = strings.Replace(payload, `"verification_kind":"finding_state"`, `"verification_kind":"`+tc.verification+`"`, 1)
			payload = strings.Replace(payload, `"activation":"validated"`, `"activation":"`+tc.activation+`"`, 1)
			if tc.enabled {
				payload = strings.Replace(payload, `"enabled":false`, `"enabled":true`, 1)
			}
			if tc.reference != "" {
				payload = strings.Replace(payload, `"body":{`, `"body":{"existing_test":`+tc.reference+`,`, 1)
			}
			database.responses[postgresSecurityAgentDefinitionActivationSQL] = json.RawMessage(payload)
			got, err := repository.GetSecurityAgentActivation(context.Background(), identity, definitionID)
			if tc.valid {
				if err != nil || got.ID != definitionID || got.Activation != tc.activation || got.Enabled || got.Version != 2 {
					t.Fatalf("existing-test read=%#v err=%v", got, err)
				}
			} else if !errors.Is(err, ErrRepositoryUnavailable) {
				t.Fatalf("invalid existing-test read=%#v err=%v", got, err)
			}
		})
	}
	for _, tc := range []struct {
		name, cost string
		valid      bool
	}{
		{"minimum", "1", true}, {"maximum", "1000000000000", true},
		{"zero", "0", false}, {"negative", "-1", false},
		{"excess", "1000000000001", false}, {"null", "null", false},
		{"fraction", "1.5", false}, {"string", `"1"`, false},
		{"overflow", "9223372036854775808", false},
		{"extra_field", "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var envelope map[string]json.RawMessage
			if err := json.Unmarshal(legacy, &envelope); err != nil {
				t.Fatal(err)
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(envelope["body"], &body); err != nil {
				t.Fatal(err)
			}
			body["max_ai_cost_nano_credits"] = json.RawMessage(tc.cost)
			if tc.name == "extra_field" {
				body["unexpected_authority"] = json.RawMessage("true")
			}
			envelope["body"], _ = json.Marshal(body)
			database.responses[postgresSecurityAgentDefinitionActivationSQL], _ = json.Marshal(envelope)
			got, err := repository.GetSecurityAgentActivation(context.Background(), identity, definitionID)
			if tc.valid {
				if err != nil || got != result {
					t.Fatalf("activation=%#v err=%v", got, err)
				}
			} else if err == nil {
				t.Fatalf("malformed cost accepted: %#v", got)
			}
		})
	}
}

func TestSecurityAgentPostgresRepositoryActivatesWithExactScopeAndReceiptAuthority(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	identity.FreshAuthenticated = true
	identity.FreshAuthExpiresAt = time.Date(2026, 8, 21, 12, 4, 0, 0, time.UTC)
	definitionID := "pid_78000001-0000-4000-8000-000000000001"
	auditID := "pid_78000002-0000-4000-8000-000000000002"
	correlationID := "pid_78000003-0000-4000-8000-000000000003"
	receiptID := "pid_78000004-0000-4000-8000-000000000004"
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAutonomousReadySQL:      json.RawMessage(`{"release":true,"principal":true}`),
		postgresIdentityAdminSecurityAgentReadySQL:   json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAuthorityReadySQL:       json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentActivateSQL:             json.RawMessage(`{"id":"` + definitionID + `","activation":"validated","enabled":false,"version":2,"audit_id":"` + auditID + `","correlation_id":"` + correlationID + `","receipt_id":"` + receiptID + `","replayed":false}`),
		postgresSecurityAgentDefinitionValueSQL:      json.RawMessage(`{"body":{"id":"` + definitionID + `"},"version":1,"secret_generation":0}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	input := SecurityAgentActivation{DefinitionID: definitionID, IdempotencyKey: "activate-agent-idem-0001", ExpectedVersion: 1, TargetActivation: "validated", FreshAuthExpiresAt: identity.FreshAuthExpiresAt, AuditID: auditID, CorrelationID: correlationID, ReceiptID: receiptID}
	result, err := repository.ActivateSecurityAgent(context.Background(), identity, input)
	if err != nil || result.Version != 2 || result.Replayed {
		t.Fatalf("activation=%#v err=%v", result, err)
	}
	want := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), definitionID, identity.PrincipalID.String(), input.IdempotencyKey, int64(1), "validated", identity.FreshAuthExpiresAt, auditID, correlationID, receiptID}
	last := len(database.statements) - 1
	if database.statements[last] != postgresSecurityAgentActivateSQL || !reflect.DeepEqual(database.arguments[last], want) {
		t.Fatalf("statement=%q args=%#v", database.statements[last], database.arguments[last])
	}
}

func TestSecurityAgentPostgresRepositoryRunsAndApprovesWithExactScopedAuthority(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	identity.FreshAuthenticated = true
	identity.FreshAuthExpiresAt = time.Date(2026, 8, 21, 12, 4, 0, 0, time.UTC)
	definitionID := "pid_78000001-0000-4000-8000-000000000001"
	evidenceID := "pid_78000005-0000-4000-8000-000000000005"
	runID := "pid_78000006-0000-4000-8000-000000000006"
	approvalID := "pid_78000007-0000-4000-8000-000000000007"
	stepID := "pid_78000008-0000-4000-8000-000000000008"
	auditID := "pid_78000002-0000-4000-8000-000000000002"
	correlationID := "pid_78000003-0000-4000-8000-000000000003"
	receiptID := "pid_78000004-0000-4000-8000-000000000004"
	freshAuthAt := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	expiresAt := freshAuthAt.Add(15 * time.Minute)
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAutonomousReadySQL:      json.RawMessage(`{"release":true,"principal":true}`),
		postgresIdentityAdminSecurityAgentReadySQL:   json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAuthorityReadySQL:       json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentRunSQL:                  json.RawMessage(`{"id":"` + runID + `","agent_id":"` + definitionID + `","state":"queued","evidence_ids":["` + evidenceID + `"],"definition_version":3,"version":1,"audit_id":"` + auditID + `","correlation_id":"` + correlationID + `","receipt_id":"` + receiptID + `","replayed":false}`),
		postgresSecurityAgentDecideApprovalV22SQL:    json.RawMessage(`{"id":"` + approvalID + `","run_id":"` + runID + `","step_id":"` + stepID + `","state":"approved","expires_at":"` + expiresAt.Format(time.RFC3339) + `","version":2,"expected_effect":"Move finding to under review","reversible":true,"ttl_seconds":0,"evidence_summary":["` + evidenceID + `"],"audit_id":"` + auditID + `","correlation_id":"` + correlationID + `","receipt_id":"` + receiptID + `","replayed":false}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	runInput := SecurityAgentRunRequest{DefinitionID: definitionID, IdempotencyKey: "run-security-agent-0001", ExpectedVersion: 3, RunID: runID, TriggerKind: "finding", TriggerID: evidenceID, AuditID: auditID, CorrelationID: correlationID, ReceiptID: receiptID}
	if result, err := repository.RunSecurityAgent(context.Background(), identity, runInput); err != nil || result.ID != runID || result.State != "queued" {
		t.Fatalf("run=%#v err=%v", result, err)
	}
	decisionInput := SecurityAgentApprovalDecisionRequest{ApprovalID: approvalID, IdempotencyKey: "approve-security-agent-0001", ExpectedVersion: 1, Decision: "approved", FreshAuthAt: freshAuthAt, AuditID: auditID, CorrelationID: correlationID, ReceiptID: receiptID}
	if result, err := repository.DecideSecurityAgentApproval(context.Background(), identity, decisionInput); err != nil || result.ID != approvalID || result.State != "approved" {
		t.Fatalf("approval=%#v err=%v", result, err)
	}
	wantRun := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), definitionID, identity.PrincipalID.String(), runInput.IdempotencyKey, int64(3), runID, "finding", evidenceID, auditID, correlationID, receiptID}
	wantDecision := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), approvalID, identity.PrincipalID.String(), decisionInput.IdempotencyKey, int64(1), "approved", freshAuthAt, auditID, correlationID, receiptID}
	if database.statements[6] != postgresSecurityAgentRunSQL || !reflect.DeepEqual(database.arguments[6], wantRun) || database.statements[7] != postgresSecurityAgentDecideApprovalV22SQL || !reflect.DeepEqual(database.arguments[7], wantDecision) {
		t.Fatalf("statements=%#v args=%#v", database.statements, database.arguments)
	}
}

func TestSecurityAgentPostgresRepositoryReadsExactScopedRunsAndApprovals(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	definitionID := "pid_78000001-0000-4000-8000-000000000001"
	evidenceID := "pid_78000005-0000-4000-8000-000000000005"
	runID := "pid_78000006-0000-4000-8000-000000000006"
	approvalID := "pid_78000007-0000-4000-8000-000000000007"
	stepID := "pid_78000008-0000-4000-8000-000000000008"
	createdAt := time.Date(2026, 8, 21, 11, 59, 0, 123000, time.UTC)
	expiresAt := time.Date(2026, 8, 21, 12, 15, 0, 0, time.UTC)
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAutonomousReadySQL:      json.RawMessage(`{"release":true,"principal":true}`),
		postgresIdentityAdminSecurityAgentReadySQL:   json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAuthorityReadySQL:       json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentRunPageSQL:              json.RawMessage(`{"items":[{"id":"` + runID + `","agent_id":"` + definitionID + `","state":"waiting_approval","evidence_ids":["` + evidenceID + `"],"definition_version":3,"version":4}],"next_created_at":"` + createdAt.Format("2006-01-02T15:04:05.000000Z") + `","next_id":"` + runID + `"}`),
		postgresSecurityAgentRunDetailV22SQL:         json.RawMessage(`{"run":{"id":"` + runID + `","agent_id":"` + definitionID + `","state":"waiting_approval","evidence_ids":["` + evidenceID + `"],"definition_version":3,"version":4},"evidence_ids":["` + evidenceID + `"],"plan":{"plan_hash":"sha256:` + strings.Repeat("a", 64) + `","catalog_version":"security-agent-actions-v1","expires_at":"` + expiresAt.Format(time.RFC3339) + `","steps":[{"id":"` + stepID + `","index":0,"action":"update_finding_response","authorization":"approval_required","state":"waiting_approval","version":1}]},"authorization":"approval_required","approvals":[{"id":"` + approvalID + `","run_id":"` + runID + `","step_id":"` + stepID + `","state":"pending","expires_at":"` + expiresAt.Format(time.RFC3339) + `","version":1,"expected_effect":"Move finding to under review","reversible":true,"ttl_seconds":0,"evidence_summary":["` + evidenceID + `"]}],"execution":[{"step_id":"` + stepID + `","action":"update_finding_response","state":"waiting_approval","version":1}],"verification":"not_started"}`),
		postgresSecurityAgentApprovalPageV22SQL:      json.RawMessage(`{"items":[{"id":"` + approvalID + `","run_id":"` + runID + `","step_id":"` + stepID + `","state":"pending","expires_at":"` + expiresAt.Format(time.RFC3339) + `","version":1,"expected_effect":"Move finding to under review","reversible":true,"ttl_seconds":0,"evidence_summary":["` + evidenceID + `"]}],"next_created_at":null,"next_id":null}`),
		postgresSecurityAgentApprovalDetailV22SQL:    json.RawMessage(`{"id":"` + approvalID + `","run_id":"` + runID + `","step_id":"` + stepID + `","state":"pending","expires_at":"` + expiresAt.Format(time.RFC3339) + `","version":1,"expected_effect":"Move finding to under review","reversible":true,"ttl_seconds":0,"evidence_summary":["` + evidenceID + `"]}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	runPage, err := repository.ListSecurityAgentRuns(context.Background(), identity, SecurityAgentRunPageRequest{DefinitionID: definitionID, State: "waiting_approval", BeforeCreatedAt: createdAt.Add(time.Minute), BeforeID: "pid_78000009-0000-4000-8000-000000000009", Limit: 25})
	if err != nil || len(runPage.Items) != 1 || runPage.Items[0].ID != runID || runPage.NextCreatedAt == nil || !runPage.NextCreatedAt.Equal(createdAt) || runPage.NextID != runID {
		t.Fatalf("run page=%#v err=%v", runPage, err)
	}
	detail, err := repository.GetSecurityAgentRun(context.Background(), identity, runID)
	if err != nil || detail.Run.ID != runID || detail.Plan == nil || len(detail.Plan.Steps) != 1 || detail.Authorization != "approval_required" || detail.Verification != "not_started" {
		t.Fatalf("run detail=%#v err=%v", detail, err)
	}
	approvalPage, err := repository.ListSecurityAgentApprovals(context.Background(), identity, SecurityAgentApprovalPageRequest{State: "pending", RunID: runID, Limit: 25})
	if err != nil || len(approvalPage.Items) != 1 || approvalPage.Items[0].ID != approvalID || approvalPage.NextCreatedAt != nil || approvalPage.NextID != "" {
		t.Fatalf("approval page=%#v err=%v", approvalPage, err)
	}
	approval, err := repository.GetSecurityAgentApproval(context.Background(), identity, approvalID)
	if err != nil || approval.ID != approvalID || approval.ExpectedEffect != "Move finding to under review" || !approval.Reversible {
		t.Fatalf("approval=%#v err=%v", approval, err)
	}
	wantRunPage := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), definitionID, "waiting_approval", createdAt.Add(time.Minute), "pid_78000009-0000-4000-8000-000000000009", 25}
	wantApprovalPage := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), "pending", runID, nil, "", 25}
	if !reflect.DeepEqual(database.arguments[6], wantRunPage) || !reflect.DeepEqual(database.arguments[7], []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), runID}) || !reflect.DeepEqual(database.arguments[8], wantApprovalPage) || !reflect.DeepEqual(database.arguments[9], []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), approvalID}) {
		t.Fatalf("arguments=%#v", database.arguments)
	}
}

func TestSecurityAgentApprovalValidationBindsEffectAndTTL(t *testing.T) {
	base := SecurityAgentApproval{
		ID: "pid_78000007-0000-4000-8000-000000000007", RunID: "pid_78000006-0000-4000-8000-000000000006", StepID: "pid_78000008-0000-4000-8000-000000000008",
		State: "pending", ExpiresAt: time.Date(2026, 8, 21, 12, 15, 0, 0, time.UTC), Version: 1, ExpectedEffect: "Apply temporary containment policy", Reversible: true, TTLSeconds: 300,
		EvidenceSummary: []string{"pid_78000005-0000-4000-8000-000000000005"},
	}
	if !validSecurityAgentApproval(base) {
		t.Fatal("exact temporary policy approval rejected")
	}
	for _, change := range []struct {
		effect string
		ttl    int
	}{{"Move finding to under review", 300}, {"Apply temporary containment policy", 0}, {"Apply temporary containment policy", 3601}, {"unknown", 300}} {
		candidate := base
		candidate.ExpectedEffect = change.effect
		candidate.TTLSeconds = change.ttl
		if validSecurityAgentApproval(candidate) {
			t.Fatalf("accepted effect=%q ttl=%d", change.effect, change.ttl)
		}
	}
}

func TestSecurityAgentPostgresRepositoryReadsAutonomousRunWithoutApproval(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	runID := "pid_78000006-0000-4000-8000-000000000006"
	definitionID := "pid_78000001-0000-4000-8000-000000000001"
	evidenceID := "pid_78000005-0000-4000-8000-000000000005"
	stepID := "pid_78000008-0000-4000-8000-000000000008"
	outcomeID := "pid_78000009-0000-4000-8000-000000000009"
	expiresAt := time.Date(2026, 8, 21, 12, 15, 0, 0, time.UTC)
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAutonomousReadySQL:      json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentRunDetailV22SQL:         json.RawMessage(`{"run":{"id":"` + runID + `","agent_id":"` + definitionID + `","state":"remediated","evidence_ids":["` + evidenceID + `"],"definition_version":3,"version":4},"evidence_ids":["` + evidenceID + `"],"plan":{"plan_hash":"sha256:` + strings.Repeat("a", 64) + `","catalog_version":"security-agent-actions-v1","expires_at":"` + expiresAt.Format(time.RFC3339) + `","steps":[{"id":"` + stepID + `","index":0,"action":"update_finding_response","authorization":"autonomous","state":"succeeded","version":2}]},"authorization":"authorized","approvals":[],"execution":[{"step_id":"` + stepID + `","action":"update_finding_response","state":"succeeded","outcome_id":"` + outcomeID + `","result_digest":"sha256:` + strings.Repeat("b", 64) + `","version":2}],"verification":"verified"}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := repository.GetSecurityAgentRun(context.Background(), identity, runID)
	if err != nil || detail.Plan == nil || detail.Plan.Steps[0].Authorization != "autonomous" || detail.Authorization != "authorized" || len(detail.Approvals) != 0 || detail.Verification != "verified" {
		t.Fatalf("detail=%#v err=%v", detail, err)
	}
}

func TestSecurityAgentPostgresRepositoryPreservesEmptyRunAndApprovalCollections(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAutonomousReadySQL:      json.RawMessage(`{"release":true,"principal":true}`),
		postgresIdentityAdminSecurityAgentReadySQL:   json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAuthorityReadySQL:       json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentRunPageSQL:              json.RawMessage(`{"items":[],"next_created_at":null,"next_id":null}`),
		postgresSecurityAgentApprovalPageV22SQL:      json.RawMessage(`{"items":[],"next_created_at":null,"next_id":null}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := repository.ListSecurityAgentRuns(context.Background(), identity, SecurityAgentRunPageRequest{Limit: 100})
	if err != nil || runs.Items == nil || len(runs.Items) != 0 {
		t.Fatalf("runs=%#v err=%v", runs, err)
	}
	approvals, err := repository.ListSecurityAgentApprovals(context.Background(), identity, SecurityAgentApprovalPageRequest{Limit: 100})
	if err != nil || approvals.Items == nil || len(approvals.Items) != 0 {
		t.Fatalf("approvals=%#v err=%v", approvals, err)
	}
}

func TestSecurityAgentPostgresRepositoryCancelsWithoutExposingMutationAuthority(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	definitionID := "pid_78000001-0000-4000-8000-000000000001"
	runID := "pid_78000006-0000-4000-8000-000000000006"
	evidenceID := "pid_78000005-0000-4000-8000-000000000005"
	auditID := "pid_78000002-0000-4000-8000-000000000002"
	correlationID := "pid_78000003-0000-4000-8000-000000000003"
	receiptID := "pid_78000004-0000-4000-8000-000000000004"
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentTemporaryPolicyReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAutonomousReadySQL:      json.RawMessage(`{"release":true,"principal":true}`),
		postgresIdentityAdminSecurityAgentReadySQL:   json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentAuthorityReadySQL:       json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentCancelRunSQL:            json.RawMessage(`{"id":"` + runID + `","agent_id":"` + definitionID + `","state":"cancelled","evidence_ids":["` + evidenceID + `"],"definition_version":3,"version":5,"audit_id":"` + auditID + `","correlation_id":"` + correlationID + `","receipt_id":"` + receiptID + `","replayed":false}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	input := SecurityAgentCancelRequest{RunID: runID, IdempotencyKey: "cancel-agent-run-0001", ExpectedVersion: 4, AuditID: auditID, CorrelationID: correlationID, ReceiptID: receiptID}
	result, err := repository.CancelSecurityAgentRun(context.Background(), identity, input)
	if err != nil || result.ID != runID || result.State != "cancelled" || result.Version != 5 || result.Replayed {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	want := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), runID, identity.PrincipalID.String(), input.IdempotencyKey, int64(4), auditID, correlationID, receiptID}
	if database.statements[6] != postgresSecurityAgentCancelRunSQL || !reflect.DeepEqual(database.arguments[6], want) {
		t.Fatalf("statement=%q args=%#v", database.statements[6], database.arguments[6])
	}
}

func (*securityAgentRepositoryDatabase) SchemaVersion(context.Context) (string, error) {
	return "", errors.New("security agent authority must not read schema metadata")
}
func (database *securityAgentRepositoryDatabase) QueryJSON(_ context.Context, statement string, arguments ...any) (json.RawMessage, error) {
	// These historical fixtures predate both of the optional run readers.
	// The scoped domain calls below are counted separately from catalog probes.
	if statement == `SELECT to_jsonb(to_regnamespace('zasp_temporal78') IS NOT NULL)` || statement == securityAgentLegacy62RunProfileSQL {
		if value, exists := database.responses[statement]; exists {
			return append(json.RawMessage(nil), value...), nil
		}
		return json.RawMessage(`false`), nil
	}
	database.statements = append(database.statements, statement)
	database.arguments = append(database.arguments, append([]any(nil), arguments...))
	value, ok := database.responses[statement]
	if !ok {
		return nil, ErrRepositoryUnavailable
	}
	return append(json.RawMessage(nil), value...), nil
}
func (*securityAgentRepositoryDatabase) Exec(context.Context, string, ...any) error { return nil }

func TestSecurityAgentPostgresRepositoryUsesOnlyV18ScopedAuthority(t *testing.T) {
	database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentAuthorityReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentDefinitionPageSQL: json.RawMessage(`{"items":[{"id":"pid_78000001-0000-4000-8000-000000000001","enabled":false}],"next_id":null}`),
	}}
	repository, err := NewSecurityAgentPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	scope := fixtureRequestIdentity(t).Scope
	page, err := repository.ListWorkflowPage(context.Background(), scope, "security_agent", "", 10)
	if err != nil || len(page.Items) != 1 || page.NextID != "" {
		t.Fatalf("page=%#v err=%v", page, err)
	}
	if len(database.statements) != 11 || database.statements[0] != postgresRecoverySecurityAgentReadySQL || database.statements[1] != postgresAttackLabExecutionSecurityAgentReadySQL || database.statements[2] != postgresRedTeamExecutionSecurityAgentReadySQL || database.statements[3] != postgresSecurityAgentSessionIsolationReadySQL || database.statements[4] != postgresSecurityAgentConnectorRevocationReadySQL || database.statements[5] != postgresSecurityAgentTemporaryPolicyReadySQL || database.statements[6] != postgresSecurityAgentAutonomousReadySQL || database.statements[7] != postgresSecurityAgentControlsReadySQL || database.statements[8] != postgresIdentityAdminSecurityAgentReadySQL || database.statements[9] != postgresSecurityAgentAuthorityReadySQL || database.statements[10] != postgresSecurityAgentDefinitionPageSQL {
		t.Fatalf("statements=%#v", database.statements)
	}
	if _, err := repository.ListWorkflowPage(context.Background(), scope, "policy", "", 10); !errors.Is(err, ErrRepositoryOperation) {
		t.Fatalf("foreign kind error=%v", err)
	}
}

func TestSecurityAgentPostgresRepositoryRejectsUnreadyOrMalformedAuthority(t *testing.T) {
	for _, payload := range []string{`{"release":false,"principal":true}`, `{"release":true,"principal":false}`, `{"release":true,"principal":true,"extra":true}`, `null`} {
		database := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{postgresSecurityAgentAuthorityReadySQL: json.RawMessage(payload)}}
		if _, err := NewSecurityAgentPostgresRepository(database); !errors.Is(err, ErrRepositoryConfiguration) {
			t.Fatalf("payload=%s error=%v", payload, err)
		}
	}
}

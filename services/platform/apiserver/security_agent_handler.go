package apiserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var securityAgentPlanHashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

const (
	securityAgentFreshAuthenticationTTL       = 5 * time.Minute
	securityAgentFreshAuthenticationClockSkew = 5 * time.Second
)

func validSecurityAgentFreshAuthentication(now, expiresAt time.Time) bool {
	return !expiresAt.IsZero() && expiresAt.After(now) && !expiresAt.Add(-securityAgentFreshAuthenticationTTL).After(now.Add(securityAgentFreshAuthenticationClockSkew))
}

type SecurityAgentExecutionControl struct {
	Target    string `json:"target"`
	ActionKey string `json:"action_key"`
	Enabled   bool   `json:"enabled"`
	Version   int64  `json:"version"`
}

type SecurityAgentExecutionControls struct {
	Global      SecurityAgentExecutionControl   `json:"global"`
	Environment SecurityAgentExecutionControl   `json:"environment"`
	Actions     []SecurityAgentExecutionControl `json:"actions"`
}

type SecurityAgentExecutionControlMutation struct {
	Target, ActionKey, IdempotencyKey string
	Enabled                           bool
	ExpectedVersion                   int64
	FreshAuthExpiresAt                time.Time
	AuditID, CorrelationID, ReceiptID string
}

type SecurityAgentExecutionControlResult struct {
	Target        string `json:"target"`
	ActionKey     string `json:"action_key"`
	Enabled       bool   `json:"enabled"`
	Version       int64  `json:"version"`
	AuditID       string `json:"audit_id"`
	CorrelationID string `json:"correlation_id"`
	ReceiptID     string `json:"receipt_id"`
	Replayed      bool   `json:"replayed"`
}

type SecurityAgentActivation struct {
	DefinitionID       string
	IdempotencyKey     string
	ExpectedVersion    int64
	TargetActivation   string
	FreshAuthExpiresAt time.Time
	AuditID            string
	CorrelationID      string
	ReceiptID          string
}

type SecurityAgentActivationResult struct {
	ID            string `json:"id"`
	Activation    string `json:"activation"`
	Enabled       bool   `json:"enabled"`
	Version       int64  `json:"version"`
	AuditID       string `json:"audit_id"`
	CorrelationID string `json:"correlation_id"`
	ReceiptID     string `json:"receipt_id"`
	Replayed      bool   `json:"replayed"`
}

type SecurityAgentActivationState struct {
	ID         string `json:"id"`
	Activation string `json:"activation"`
	Enabled    bool   `json:"enabled"`
	Version    int64  `json:"version"`
}

type SecurityAgentSimulationRequest struct {
	DefinitionID, IdempotencyKey, RunID, Goal string
	ExpectedVersion                           int64
	EvidenceIDs                               []string
	ExpiresAt                                 time.Time
	AuditID, CorrelationID, ReceiptID         string
}

type SecurityAgentSimulationStep struct {
	Index            int    `json:"index"`
	Action           string `json:"action"`
	Authorization    string `json:"authorization"`
	ApprovalRequired bool   `json:"approval_required"`
}

type SecurityAgentSimulationResult struct {
	RunID, DefinitionID, PlanHash, CatalogVersion string
	DefinitionVersion, Version                    int64
	ExpiresAt                                     time.Time
	MatchedEvidenceIDs                            []string
	Summary                                       string
	Steps                                         []SecurityAgentSimulationStep
	SideEffects                                   int
	AuditID, CorrelationID, ReceiptID             string
	Replayed                                      bool
}

type SecurityAgentRunRequest struct {
	DefinitionID, IdempotencyKey, RunID, TriggerKind, TriggerID string
	ExpectedVersion                                             int64
	AuditID, CorrelationID, ReceiptID                           string
	TriggerVersion                                              *int64
	TriggerSource                                               *string
	// Remediation is set for a provider remediation run.
	Remediation *SecurityAgentRunRemediation
}

type SecurityAgentRunResult struct {
	ManualTrigger     *SecurityAgentManualTrigger `json:"manual_trigger,omitempty"`
	ID                string                      `json:"id"`
	AgentID           string                      `json:"agent_id"`
	State             string                      `json:"state"`
	EvidenceIDs       []string                    `json:"evidence_ids"`
	DefinitionVersion int64                       `json:"definition_version"`
	Version           int64                       `json:"version"`
	AuditID           string                      `json:"audit_id"`
	CorrelationID     string                      `json:"correlation_id"`
	ReceiptID         string                      `json:"receipt_id"`
	Replayed          bool                        `json:"replayed"`
	// Ordered is set only for a run of the ordered release.
	Ordered *SecurityAgentOrderedCancellation `json:"ordered,omitempty"`
}

type SecurityAgentRun struct {
	ManualTrigger     *SecurityAgentManualTrigger `json:"manual_trigger,omitempty"`
	ID                string                      `json:"id"`
	AgentID           string                      `json:"agent_id"`
	State             string                      `json:"state"`
	EvidenceIDs       []string                    `json:"evidence_ids"`
	DefinitionVersion int64                       `json:"definition_version"`
	Version           int64                       `json:"version"`
}

type SecurityAgentRunPageRequest struct {
	DefinitionID    string
	State           string
	BeforeCreatedAt time.Time
	BeforeID        string
	Limit           int
}

type SecurityAgentRunPage struct {
	Items         []SecurityAgentRun
	NextCreatedAt *time.Time
	NextID        string
}

type SecurityAgentPlanStep struct {
	ID            string `json:"id"`
	Index         int    `json:"index"`
	Action        string `json:"action"`
	Authorization string `json:"authorization"`
	State         string `json:"state"`
	Version       int64  `json:"version"`
}

type SecurityAgentPlanSummary struct {
	PlanHash       string                  `json:"plan_hash"`
	CatalogVersion string                  `json:"catalog_version"`
	ExpiresAt      time.Time               `json:"expires_at"`
	Steps          []SecurityAgentPlanStep `json:"steps"`
}

type SecurityAgentExecutionStep struct {
	StepID       string `json:"step_id"`
	Action       string `json:"action"`
	State        string `json:"state"`
	OutcomeID    string `json:"outcome_id,omitempty"`
	ResultDigest string `json:"result_digest,omitempty"`
	Version      int64  `json:"version"`
}

type SecurityAgentApproval struct {
	ManualTrigger   *SecurityAgentManualTrigger   `json:"manual_trigger,omitempty"`
	AttackLab       json.RawMessage               `json:"attack_lab,omitempty"`
	Context         *SecurityAgentApprovalContext `json:"approval_context,omitempty"`
	ID              string                        `json:"id"`
	RunID           string                        `json:"run_id"`
	StepID          string                        `json:"step_id"`
	State           string                        `json:"state"`
	ExpiresAt       time.Time                     `json:"expires_at"`
	Version         int64                         `json:"version"`
	ExpectedEffect  string                        `json:"expected_effect"`
	Reversible      bool                          `json:"reversible"`
	TTLSeconds      int                           `json:"ttl_seconds"`
	EvidenceSummary []string                      `json:"evidence_summary"`
	// ordered marks an approval the ordered release projected and verified.
	ordered bool
}

type SecurityAgentRunDetail struct {
	ActionDetails    []SecurityAgentActionDetail `json:"action_details,omitempty"`
	RunContext       *SecurityAgentRunContext    `json:"run_context,omitempty"`
	BudgetStopReason string                      `json:"budget_stop_reason,omitempty"`
	// StopReason is the recorded code of why the run stopped; Closure is set
	// once a human closed a run that needed one. Neither carries provider text.
	StopReason    string                       `json:"stop_reason,omitempty"`
	Closure       *SecurityAgentRunClosure     `json:"closure,omitempty"`
	Run           SecurityAgentRun             `json:"run"`
	EvidenceIDs   []string                     `json:"evidence_ids"`
	Plan          *SecurityAgentPlanSummary    `json:"plan"`
	Authorization string                       `json:"authorization"`
	Approvals     []SecurityAgentApproval      `json:"approvals"`
	Execution     []SecurityAgentExecutionStep `json:"execution"`
	Verification  string                       `json:"verification"`
	// Ordered is set only for a run of the ordered release, whose projection
	// is verified by that release's own rules.
	Ordered *SecurityAgentOrderedDetail `json:"ordered,omitempty"`
}

type SecurityAgentApprovalPageRequest struct {
	State           string
	RunID           string
	BeforeCreatedAt time.Time
	BeforeID        string
	Limit           int
}

type SecurityAgentApprovalPage struct {
	Items         []SecurityAgentApproval
	NextCreatedAt *time.Time
	NextID        string
}

type SecurityAgentCancelRequest struct {
	RunID, IdempotencyKey             string
	ExpectedVersion                   int64
	AuditID, CorrelationID, ReceiptID string
}

type SecurityAgentApprovalDecisionRequest struct {
	ApprovalID, IdempotencyKey, Decision string
	ExpectedVersion                      int64
	FreshAuthAt                          time.Time
	AuditID, CorrelationID, ReceiptID    string
}

type SecurityAgentApprovalResult struct {
	Context         *SecurityAgentApprovalContext `json:"approval_context,omitempty"`
	ManualTrigger   *SecurityAgentManualTrigger   `json:"manual_trigger,omitempty"`
	AttackLab       json.RawMessage               `json:"attack_lab,omitempty"`
	ID              string                        `json:"id"`
	RunID           string                        `json:"run_id"`
	StepID          string                        `json:"step_id"`
	State           string                        `json:"state"`
	ExpiresAt       time.Time                     `json:"expires_at"`
	Version         int64                         `json:"version"`
	ExpectedEffect  string                        `json:"expected_effect"`
	Reversible      bool                          `json:"reversible"`
	TTLSeconds      int                           `json:"ttl_seconds"`
	EvidenceSummary []string                      `json:"evidence_summary"`
	AuditID         string                        `json:"audit_id"`
	CorrelationID   string                        `json:"correlation_id"`
	ReceiptID       string                        `json:"receipt_id"`
	Replayed        bool                          `json:"replayed"`
}

func (result *SecurityAgentSimulationResult) UnmarshalJSON(value []byte) error {
	type simulationWire struct {
		RunID              string                        `json:"run_id"`
		DefinitionID       string                        `json:"definition_id"`
		DefinitionVersion  int64                         `json:"definition_version"`
		PlanHash           string                        `json:"plan_hash"`
		CatalogVersion     string                        `json:"catalog_version"`
		ExpiresAt          time.Time                     `json:"expires_at"`
		MatchedEvidenceIDs []string                      `json:"matched_evidence_ids"`
		Summary            string                        `json:"summary"`
		Steps              []SecurityAgentSimulationStep `json:"steps"`
		SideEffects        int                           `json:"side_effects"`
		Version            int64                         `json:"version"`
		AuditID            string                        `json:"audit_id"`
		CorrelationID      string                        `json:"correlation_id"`
		ReceiptID          string                        `json:"receipt_id"`
		Replayed           bool                          `json:"replayed"`
	}
	var decoded simulationWire
	if decodeStrictDiscovery(value, &decoded) != nil {
		return ErrRepositoryUnavailable
	}
	*result = SecurityAgentSimulationResult{RunID: decoded.RunID, DefinitionID: decoded.DefinitionID, DefinitionVersion: decoded.DefinitionVersion, PlanHash: decoded.PlanHash, CatalogVersion: decoded.CatalogVersion, ExpiresAt: decoded.ExpiresAt, MatchedEvidenceIDs: decoded.MatchedEvidenceIDs, Summary: decoded.Summary, Steps: decoded.Steps, SideEffects: decoded.SideEffects, Version: decoded.Version, AuditID: decoded.AuditID, CorrelationID: decoded.CorrelationID, ReceiptID: decoded.ReceiptID, Replayed: decoded.Replayed}
	return nil
}

type SecurityAgentPublicAuthority interface {
	GetSecurityAgentExecutionControls(context.Context, RequestIdentity) (SecurityAgentExecutionControls, error)
	SetSecurityAgentExecutionControl(context.Context, RequestIdentity, SecurityAgentExecutionControlMutation) (SecurityAgentExecutionControlResult, error)
	GetSecurityAgentActivation(context.Context, RequestIdentity, string) (SecurityAgentActivationState, error)
	ActivateSecurityAgent(context.Context, RequestIdentity, SecurityAgentActivation) (SecurityAgentActivationResult, error)
	SimulateSecurityAgent(context.Context, RequestIdentity, SecurityAgentSimulationRequest) (SecurityAgentSimulationResult, error)
	RunSecurityAgent(context.Context, RequestIdentity, SecurityAgentRunRequest) (SecurityAgentRunResult, error)
	ListSecurityAgentRuns(context.Context, RequestIdentity, SecurityAgentRunPageRequest) (SecurityAgentRunPage, error)
	GetSecurityAgentRun(context.Context, RequestIdentity, string) (SecurityAgentRunDetail, error)
	CancelSecurityAgentRun(context.Context, RequestIdentity, SecurityAgentCancelRequest) (SecurityAgentRunResult, error)
	ListSecurityAgentApprovals(context.Context, RequestIdentity, SecurityAgentApprovalPageRequest) (SecurityAgentApprovalPage, error)
	GetSecurityAgentApproval(context.Context, RequestIdentity, string) (SecurityAgentApproval, error)
	DecideSecurityAgentApproval(context.Context, RequestIdentity, SecurityAgentApprovalDecisionRequest) (SecurityAgentApprovalResult, error)
}

type SecurityAgentPublicHandlerConfig struct {
	Clock        func() time.Time
	NewProductID func() (string, error)
	SigningKey   []byte
}

type securityAgentPublicHTTPHandler struct {
	repository  SecurityAgentPublicAuthority
	definitions http.Handler
	config      SecurityAgentPublicHandlerConfig
}

func NewSecurityAgentPublicHTTPHandler(repository SecurityAgentPublicAuthority, definitions http.Handler, config SecurityAgentPublicHandlerConfig) (http.Handler, error) {
	if nilInterface(repository) || nilInterface(definitions) || config.Clock == nil || config.NewProductID == nil || config.Clock().IsZero() || len(config.SigningKey) < 32 || len(config.SigningKey) > 4096 {
		return nil, ErrRepositoryConfiguration
	}
	config.SigningKey = append([]byte(nil), config.SigningKey...)
	return &securityAgentPublicHTTPHandler{repository: repository, definitions: definitions, config: config}, nil
}

func (handler *securityAgentPublicHTTPHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	routed, ok := RoutedOperationFromRequest(request)
	if !ok {
		writeProductionError(writer, request, ErrRepositoryAuthentication)
		return
	}
	if !stringIn(routed.OperationID, "listSecurityAgentRunActivity", "listSecurityAgentActivityRuns", "getSecurityAgentAuditEvent", "getSecurityAgentExecutionControls", "setSecurityAgentExecutionControl", "getSecurityAgentActivation", "activateSecurityAgent", "simulateSecurityAgent", "runSecurityAgent", "listSecurityAgentRuns", "getSecurityAgentRun", "cancelSecurityAgentRun", "closeSecurityAgentRun", "listSecurityAgentApprovals", "getSecurityAgentApproval", "decideSecurityAgentApproval") {
		handler.definitions.ServeHTTP(writer, request)
		return
	}
	switch routed.OperationID {
	case "listSecurityAgentRunActivity":
		handler.listRunActivity(writer, request, routed)
	case "listSecurityAgentActivityRuns":
		handler.listActivityRuns(writer, request, routed)
	case "getSecurityAgentAuditEvent":
		handler.getAuditEvent(writer, request, routed)
	case "getSecurityAgentExecutionControls":
		handler.getExecutionControls(writer, request)
	case "setSecurityAgentExecutionControl":
		handler.setExecutionControl(writer, request)
	case "getSecurityAgentActivation":
		handler.getActivation(writer, request, routed)
	case "activateSecurityAgent":
		handler.activate(writer, request, routed)
	case "simulateSecurityAgent":
		handler.simulate(writer, request, routed)
	case "runSecurityAgent":
		handler.run(writer, request, routed)
	case "listSecurityAgentRuns":
		handler.listRuns(writer, request, routed)
	case "getSecurityAgentRun":
		handler.getRun(writer, request, routed)
	case "cancelSecurityAgentRun":
		handler.cancelRun(writer, request, routed)
	case "closeSecurityAgentRun":
		handler.closeRun(writer, request, routed)
	case "listSecurityAgentApprovals":
		handler.listApprovals(writer, request, routed)
	case "getSecurityAgentApproval":
		handler.getApproval(writer, request, routed)
	case "decideSecurityAgentApproval":
		handler.decideApproval(writer, request, routed)
	}
}

func validSecurityAgentExecutionControl(value SecurityAgentExecutionControl, target, actionKey string, allowZero bool) bool {
	minimum := int64(1)
	if allowZero {
		minimum = 0
	}
	return value.Target == target && value.ActionKey == actionKey && value.Version >= minimum && value.Version <= 1000000
}

func validSecurityAgentExecutionControls(value SecurityAgentExecutionControls) bool {
	if !validSecurityAgentExecutionControl(value.Global, "global", "*", false) || !validSecurityAgentExecutionControl(value.Environment, "environment", "*", true) {
		return false
	}
	if len(value.Actions) == 2 {
		return validSecurityAgentExecutionControl(value.Actions[0], "action", "create_temporary_policy", true) && validSecurityAgentExecutionControl(value.Actions[1], "action", "update_finding_response", true)
	}
	if len(value.Actions) == 3 {
		return validSecurityAgentExecutionControl(value.Actions[0], "action", "create_temporary_policy", true) && validSecurityAgentExecutionControl(value.Actions[1], "action", "revoke_integration_connection", true) && validSecurityAgentExecutionControl(value.Actions[2], "action", "update_finding_response", true)
	}
	if len(value.Actions) == len(securityAgentExecutionControlActions) {
		for index, action := range securityAgentExecutionControlActions {
			if !validSecurityAgentExecutionControl(value.Actions[index], "action", action, true) {
				return false
			}
			if action == "create_evidence_export" && value.Actions[index].Version == 0 && value.Actions[index].Enabled {
				return false
			}
		}
		return true
	}
	if len(value.Actions) == 6 || len(value.Actions) == 7 || len(value.Actions) == 8 {
		keys := []string{"create_temporary_policy", "isolate_session", "rerun_test", "revoke_integration_connection", "run_test"}
		if len(value.Actions) >= 7 {
			keys = append(keys, "start_attack_lab")
		}
		keys = append(keys, "update_finding_response")
		if len(value.Actions) == 8 {
			keys = append([]string{"create_evidence_export"}, keys...)
			if value.Actions[0].Version == 0 && value.Actions[0].Enabled {
				return false
			}
		}
		for index, action := range keys {
			if !validSecurityAgentExecutionControl(value.Actions[index], "action", action, true) {
				return false
			}
		}
		return true
	}
	return len(value.Actions) == 4 && validSecurityAgentExecutionControl(value.Actions[0], "action", "create_temporary_policy", true) && validSecurityAgentExecutionControl(value.Actions[1], "action", "isolate_session", true) && validSecurityAgentExecutionControl(value.Actions[2], "action", "revoke_integration_connection", true) && validSecurityAgentExecutionControl(value.Actions[3], "action", "update_finding_response", true)
}

func (handler *securityAgentPublicHTTPHandler) getExecutionControls(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	if !ok || request.Method != http.MethodGet || request.URL.RawQuery != "" || identity.CredentialKind != CredentialBrowserSession || requireZeroByteInput(request) != nil {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	result, err := handler.repository.GetSecurityAgentExecutionControls(request.Context(), identity)
	if err != nil {
		writeSecurityAgentDefinitionError(writer, request, err)
		return
	}
	if !validSecurityAgentExecutionControls(result) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writeJSONValue(writer, request, http.StatusOK, result, nil)
}

func (handler *securityAgentPublicHTTPHandler) setExecutionControl(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	idempotencyKey, expectedVersion, headersOK := discoveryMutationHeaders(request, true)
	var input struct {
		Target    string `json:"target"`
		ActionKey string `json:"action_key"`
		Enabled   bool   `json:"enabled"`
	}
	now := handler.config.Clock().UTC()
	validTarget := func() bool {
		return input.Target == "environment" && input.ActionKey == "*" || input.Target == "action" && stringIn(input.ActionKey, securityAgentExecutionControlActions...)
	}
	if !ok || request.Method != http.MethodPut || request.URL.RawQuery != "" || identity.CredentialKind != CredentialBrowserSession || !identity.FreshAuthenticated || !validSecurityAgentFreshAuthentication(now, identity.FreshAuthExpiresAt) || !exactHeaderValue(request.Header.Values("X-Zasp-Fresh-Auth"), "confirmed") || !headersOK || decodeProductionJSON(request, &input) != nil || !validTarget() {
		if ok && (identity.CredentialKind != CredentialBrowserSession || !identity.FreshAuthenticated || identity.FreshAuthExpiresAt.IsZero() || !identity.FreshAuthExpiresAt.After(now)) {
			writeProductionError(writer, request, ErrRepositoryAuthentication)
			return
		}
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	ids, valid := handler.newDistinctIDs(2, correlationIDFromContext(request.Context()))
	if !valid {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	result, err := handler.repository.SetSecurityAgentExecutionControl(request.Context(), identity, SecurityAgentExecutionControlMutation{Target: input.Target, ActionKey: input.ActionKey, Enabled: input.Enabled, IdempotencyKey: idempotencyKey, ExpectedVersion: expectedVersion, FreshAuthExpiresAt: identity.FreshAuthExpiresAt.UTC(), AuditID: ids[0], CorrelationID: correlationIDFromContext(request.Context()), ReceiptID: ids[1]})
	if err != nil {
		writeSecurityAgentDefinitionError(writer, request, err)
		return
	}
	if result.Target != input.Target || result.ActionKey != input.ActionKey || result.Enabled != input.Enabled || result.Version != expectedVersion+1 || !validProductID(result.AuditID) || !validProductID(result.CorrelationID) || !validProductID(result.ReceiptID) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writer.Header().Set("ETag", `"`+strconv.FormatInt(result.Version, 10)+`"`)
	writer.Header().Set("X-Audit-ID", result.AuditID)
	writer.Header().Set("X-Mutation-Receipt-ID", result.ReceiptID)
	writeJSONValue(writer, request, http.StatusOK, result, nil)
}

func (handler *securityAgentPublicHTTPHandler) getActivation(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	definitionID := routed.PathParameters["id"]
	if !ok || request.Method != http.MethodGet || request.URL.RawQuery != "" || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !validProductID(definitionID) {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	result, err := handler.repository.GetSecurityAgentActivation(request.Context(), identity, definitionID)
	if err != nil {
		writeSecurityAgentDefinitionError(writer, request, err)
		return
	}
	if result.ID != definitionID || !stringIn(result.Activation, "draft", "validated", "supervised", "autonomous") || result.Enabled != (result.Activation == "supervised" || result.Activation == "autonomous") || result.Version < 1 || result.Version > 1000000 {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writeJSONValue(writer, request, http.StatusOK, result, nil)
}

type securityAgentCursorPayload struct {
	Version         int    `json:"v"`
	OrganizationID  string `json:"o"`
	WorkspaceID     string `json:"w"`
	EnvironmentID   string `json:"e"`
	Operation       string `json:"p"`
	Limit           int    `json:"l"`
	DefinitionID    string `json:"a"`
	State           string `json:"s"`
	RunID           string `json:"r"`
	BeforeCreatedAt string `json:"t"`
	BeforeID        string `json:"i"`
}

func (handler *securityAgentPublicHTTPHandler) listRuns(writer http.ResponseWriter, request *http.Request, _ RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	query, queryOK := exactWorkflowQuery(request.URL.RawQuery, map[string]int{"agent_id": 128, "status": 64, "environment_id": 128, "cursor": 512, "limit": 3})
	limit, limitOK := workflowPageLimit(query)
	definitionID, state := query.Get("agent_id"), query.Get("status")
	if !ok || request.Method != http.MethodGet || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !queryOK || !limitOK || definitionID != "" && !validProductID(definitionID) || state != "" && !validSecurityAgentRunState(state) || query.Has("environment_id") && query.Get("environment_id") != identity.Scope.EnvironmentID().String() {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	input := SecurityAgentRunPageRequest{DefinitionID: definitionID, State: state, Limit: limit}
	if cursor := query.Get("cursor"); cursor != "" {
		createdAt, beforeID, valid := handler.decodePageCursor(cursor, identity, "listSecurityAgentRuns", limit, definitionID, state, "")
		if !valid {
			writeProductionError(writer, request, ErrRepositoryOperation)
			return
		}
		input.BeforeCreatedAt, input.BeforeID = createdAt, beforeID
	} else if query.Has("cursor") {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	page, err := handler.repository.ListSecurityAgentRuns(request.Context(), identity, input)
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	value := map[string]any{"items": append([]SecurityAgentRun{}, page.Items...)}
	if page.NextCreatedAt != nil {
		value["next_cursor"] = handler.encodePageCursor(identity, "listSecurityAgentRuns", limit, definitionID, state, "", *page.NextCreatedAt, page.NextID)
	}
	writeJSONValue(writer, request, http.StatusOK, value, nil)
}

func (handler *securityAgentPublicHTTPHandler) getRun(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	runID := routed.PathParameters["id"]
	if !ok || request.Method != http.MethodGet || request.URL.RawQuery != "" || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !validProductID(runID) {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	result, err := handler.repository.GetSecurityAgentRun(request.Context(), identity, runID)
	if err != nil {
		if errors.Is(err, ErrRepositoryAuthorization) {
			writeProductionStatusError(writer, request, http.StatusForbidden, "authorization_rejected", "Authorization rejected", false)
			return
		}
		writeProductionError(writer, request, err)
		return
	}
	if result.Ordered != nil && result.Run.ID != runID || result.Ordered == nil && !validSecurityAgentRunDetail(result, runID) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	// Strict older clients require the original seven-field response shape.
	if versions := request.Header.Values("X-Zasp-Budget-Details"); len(versions) != 1 || versions[0] != "v1" {
		result.BudgetStopReason = ""
	}
	if versions := request.Header.Values("X-Zasp-Run-Context"); len(versions) != 1 || versions[0] != "v1" {
		result.RunContext = nil
	}
	if versions := request.Header.Values("X-Zasp-Action-Details"); len(versions) != 1 || versions[0] != "v1" {
		result.ActionDetails = nil
	}
	if versions := request.Header.Values("X-Zasp-Run-Lifecycle"); len(versions) != 1 || versions[0] != "v1" {
		result.StopReason, result.Closure = "", nil
	}
	writeJSONValue(writer, request, http.StatusOK, result, nil)
}

func (handler *securityAgentPublicHTTPHandler) cancelRun(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	idempotencyKey, expectedVersion, headersOK := discoveryMutationHeaders(request, false)
	runID := routed.PathParameters["id"]
	if !ok || request.Method != http.MethodPost || request.URL.RawQuery != "" || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !headersOK || !validProductID(runID) || requireZeroByteInput(request) != nil {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	ids, valid := handler.newDistinctIDs(2, correlationIDFromContext(request.Context()))
	if !valid {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	input := SecurityAgentCancelRequest{RunID: runID, IdempotencyKey: idempotencyKey, ExpectedVersion: expectedVersion, AuditID: ids[0], CorrelationID: correlationIDFromContext(request.Context()), ReceiptID: ids[1]}
	result, err := handler.repository.CancelSecurityAgentRun(request.Context(), identity, input)
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	read := SecurityAgentRun{ManualTrigger: result.ManualTrigger, ID: result.ID, AgentID: result.AgentID, State: result.State, EvidenceIDs: result.EvidenceIDs, DefinitionVersion: result.DefinitionVersion, Version: result.Version}
	// An ordered cancellation before admission may leave the run for a human.
	cancelled := result.State == "cancelled" || result.Ordered != nil && result.State == "needs_human"
	if result.ID != runID || !cancelled || result.Version != expectedVersion+1 || !validSecurityAgentRun(read) || !validProductID(result.AuditID) || !validProductID(result.ReceiptID) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writer.Header().Set("ETag", `"`+strconv.FormatInt(result.Version, 10)+`"`)
	writer.Header().Set("X-Audit-ID", result.AuditID)
	if identity.CredentialKind == CredentialBrowserSession {
		writer.Header().Set("X-Mutation-Receipt-ID", result.ReceiptID)
	}
	if result.Ordered != nil {
		writeJSONValue(writer, request, http.StatusOK, struct {
			SecurityAgentRun
			Ordered *SecurityAgentOrderedCancellation `json:"ordered"`
		}{read, result.Ordered}, nil)
		return
	}
	writeJSONValue(writer, request, http.StatusOK, read, nil)
}

// closeRun records that a human closed a run that needs a human. The run
// keeps its state and version; the answer names the closure.
func (handler *securityAgentPublicHTTPHandler) closeRun(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	idempotencyKey, expectedVersion, headersOK := discoveryMutationHeaders(request, false)
	runID := routed.PathParameters["id"]
	closer, supported := handler.repository.(interface {
		CloseSecurityAgentRun(context.Context, RequestIdentity, SecurityAgentRunCloseRequest) (SecurityAgentRunCloseResult, error)
	})
	if !ok || request.Method != http.MethodPost || request.URL.RawQuery != "" || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !headersOK || !validProductID(runID) {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	if !supported {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	var body struct {
		Reason string  `json:"reason"`
		Note   *string `json:"note"`
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 4097))
	if err != nil || len(raw) > 4096 || !exactJSONFields(raw, "reason") && !exactJSONFields(raw, "reason", "note") || decodeStrictDiscovery(raw, &body) != nil || !validSecurityAgentCloseReason(body.Reason) || body.Note != nil && !validSecurityAgentCloseNote(*body.Note) {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	ids, valid := handler.newDistinctIDs(2, correlationIDFromContext(request.Context()))
	if !valid {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	input := SecurityAgentRunCloseRequest{RunID: runID, IdempotencyKey: idempotencyKey, ExpectedVersion: expectedVersion, Reason: body.Reason, AuditID: ids[0], CorrelationID: correlationIDFromContext(request.Context()), ReceiptID: ids[1]}
	if body.Note != nil {
		input.Note = *body.Note
	}
	result, err := closer.CloseSecurityAgentRun(request.Context(), identity, input)
	if err != nil {
		if errors.Is(err, ErrRepositoryAuthorization) {
			writeProductionStatusError(writer, request, http.StatusForbidden, "authorization_rejected", "Authorization rejected", false)
			return
		}
		writeProductionError(writer, request, err)
		return
	}
	if result.ID != runID || result.State != "needs_human" || result.Version != expectedVersion || !validSecurityAgentRunClosure(result.Closure) || !validProductID(result.AuditID) || !validProductID(result.ReceiptID) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writer.Header().Set("ETag", `"`+strconv.FormatInt(result.Version, 10)+`"`)
	writer.Header().Set("X-Audit-ID", result.AuditID)
	if identity.CredentialKind == CredentialBrowserSession {
		writer.Header().Set("X-Mutation-Receipt-ID", result.ReceiptID)
	}
	writeJSONValue(writer, request, http.StatusOK, struct {
		ID                string                  `json:"id"`
		AgentID           string                  `json:"agent_id"`
		State             string                  `json:"state"`
		DefinitionVersion int64                   `json:"definition_version"`
		Version           int64                   `json:"version"`
		Closure           SecurityAgentRunClosure `json:"closure"`
	}{result.ID, result.AgentID, result.State, result.DefinitionVersion, result.Version, result.Closure}, nil)
}

func (handler *securityAgentPublicHTTPHandler) listApprovals(writer http.ResponseWriter, request *http.Request, _ RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	query, queryOK := exactWorkflowQuery(request.URL.RawQuery, map[string]int{"state": 64, "run_id": 128, "cursor": 512, "limit": 3})
	limit, limitOK := workflowPageLimit(query)
	state, runID := query.Get("state"), query.Get("run_id")
	if !ok || request.Method != http.MethodGet || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !queryOK || !limitOK || state != "" && !validSecurityAgentApprovalState(state) || runID != "" && !validProductID(runID) {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	input := SecurityAgentApprovalPageRequest{State: state, RunID: runID, Limit: limit}
	if cursor := query.Get("cursor"); cursor != "" {
		createdAt, beforeID, valid := handler.decodePageCursor(cursor, identity, "listSecurityAgentApprovals", limit, "", state, runID)
		if !valid {
			writeProductionError(writer, request, ErrRepositoryOperation)
			return
		}
		input.BeforeCreatedAt, input.BeforeID = createdAt, beforeID
	} else if query.Has("cursor") {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	page, err := handler.repository.ListSecurityAgentApprovals(request.Context(), identity, input)
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	if !validSecurityAgentApprovalPage(page, input) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	items := append([]SecurityAgentApproval{}, page.Items...)
	if versions := request.Header.Values("X-Zasp-Approval-Context"); len(versions) != 1 || versions[0] != "v1" {
		for index := range items {
			if !requiredFindingApprovalContext(items[index]) {
				items[index].Context = nil
			}
		}
	}
	value := map[string]any{"items": items}
	if page.NextCreatedAt != nil {
		value["next_cursor"] = handler.encodePageCursor(identity, "listSecurityAgentApprovals", limit, "", state, runID, *page.NextCreatedAt, page.NextID)
	}
	writeJSONValue(writer, request, http.StatusOK, value, nil)
}

func (handler *securityAgentPublicHTTPHandler) getApproval(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	approvalID := routed.PathParameters["id"]
	if !ok || request.Method != http.MethodGet || request.URL.RawQuery != "" || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !validProductID(approvalID) {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	result, err := handler.repository.GetSecurityAgentApproval(request.Context(), identity, approvalID)
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	if result.ID != approvalID || !result.ordered && !validSecurityAgentApproval(result) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	if versions := request.Header.Values("X-Zasp-Approval-Context"); len(versions) != 1 || versions[0] != "v1" {
		if !requiredFindingApprovalContext(result) {
			result.Context = nil
		}
	}
	writeJSONValue(writer, request, http.StatusOK, result, nil)
}

func (handler *securityAgentPublicHTTPHandler) encodePageCursor(identity RequestIdentity, operation string, limit int, definitionID, state, runID string, beforeCreatedAt time.Time, beforeID string) string {
	payload, _ := json.Marshal(securityAgentCursorPayload{Version: 1, OrganizationID: identity.Scope.OrganizationID().String(), WorkspaceID: identity.Scope.WorkspaceID().String(), EnvironmentID: identity.Scope.EnvironmentID().String(), Operation: operation, Limit: limit, DefinitionID: definitionID, State: state, RunID: runID, BeforeCreatedAt: beforeCreatedAt.UTC().Format("2006-01-02T15:04:05.000000Z"), BeforeID: beforeID})
	mac := hmac.New(sha256.New, handler.config.SigningKey)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(append(payload, mac.Sum(nil)...))
}

func (handler *securityAgentPublicHTTPHandler) decodePageCursor(value string, identity RequestIdentity, operation string, limit int, definitionID, state, runID string) (time.Time, string, bool) {
	if len(value) < 2 || len(value) > 512 {
		return time.Time{}, "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != value || len(decoded) <= sha256.Size {
		return time.Time{}, "", false
	}
	payload, signature := decoded[:len(decoded)-sha256.Size], decoded[len(decoded)-sha256.Size:]
	mac := hmac.New(sha256.New, handler.config.SigningKey)
	_, _ = mac.Write(payload)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return time.Time{}, "", false
	}
	var raw map[string]json.RawMessage
	var cursor securityAgentCursorPayload
	if json.Unmarshal(payload, &raw) != nil || len(raw) != 11 || decodeStrictDiscovery(payload, &cursor) != nil || cursor.Version != 1 || cursor.OrganizationID != identity.Scope.OrganizationID().String() || cursor.WorkspaceID != identity.Scope.WorkspaceID().String() || cursor.EnvironmentID != identity.Scope.EnvironmentID().String() || cursor.Operation != operation || cursor.Limit != limit || cursor.DefinitionID != definitionID || cursor.State != state || cursor.RunID != runID || !validProductID(cursor.BeforeID) {
		return time.Time{}, "", false
	}
	createdAt, err := time.Parse("2006-01-02T15:04:05.000000Z", cursor.BeforeCreatedAt)
	if err != nil || createdAt.Location() != time.UTC {
		return time.Time{}, "", false
	}
	return createdAt, cursor.BeforeID, true
}

func (handler *securityAgentPublicHTTPHandler) run(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	idempotencyKey, expectedVersion, headersOK := discoveryMutationHeaders(request, false)
	definitionID := routed.PathParameters["id"]
	var input securityAgentRunInput
	if !ok || request.Method != http.MethodPost || request.URL.RawQuery != "" || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !headersOK || !validProductID(definitionID) || decodeProductionJSON(request, &input) != nil || input.EnvironmentID != identity.Scope.EnvironmentID().String() {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	// A remediation also names the approval its admission creates.
	idCount := 3
	if input.Remediation != nil {
		idCount = 4
	}
	ids, valid := handler.newDistinctIDs(idCount, correlationIDFromContext(request.Context()))
	if !valid {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	runRequest := SecurityAgentRunRequest{DefinitionID: definitionID, IdempotencyKey: idempotencyKey, ExpectedVersion: expectedVersion, RunID: ids[0], TriggerKind: input.TriggerKind, TriggerID: input.TriggerID, TriggerVersion: input.TriggerVersion, TriggerSource: input.TriggerSource, AuditID: ids[1], CorrelationID: correlationIDFromContext(request.Context()), ReceiptID: ids[2]}
	if input.Remediation != nil {
		runRequest.Remediation = &SecurityAgentRunRemediation{Action: input.Remediation.Action, Parameters: input.Remediation.Parameters, ApprovalID: ids[3]}
	}
	result, err := handler.repository.RunSecurityAgent(request.Context(), identity, runRequest)
	if err != nil {
		if status, code, message, named := securityAgentRemediationErrorResponse(err); named {
			writeProductionStatusError(writer, request, status, code, message, false)
			return
		}
		if errors.Is(err, ErrRepositoryAuthorization) {
			writeProductionStatusError(writer, request, http.StatusForbidden, "authorization_rejected", "Authorization rejected", false)
			return
		}
		writeProductionError(writer, request, err)
		return
	}
	if !validSecurityAgentRunResult(result, SecurityAgentRunRequest{DefinitionID: definitionID, ExpectedVersion: expectedVersion, TriggerKind: input.TriggerKind, TriggerID: input.TriggerID}) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writer.Header().Set("ETag", `"`+strconv.FormatInt(result.Version, 10)+`"`)
	writer.Header().Set("X-Audit-ID", result.AuditID)
	if identity.CredentialKind == CredentialBrowserSession {
		writer.Header().Set("X-Mutation-Receipt-ID", result.ReceiptID)
	}
	writeJSONValue(writer, request, http.StatusAccepted, SecurityAgentRun{ID: result.ID, AgentID: result.AgentID, State: result.State, EvidenceIDs: result.EvidenceIDs, DefinitionVersion: result.DefinitionVersion, Version: result.Version, ManualTrigger: result.ManualTrigger}, nil)
}

func (handler *securityAgentPublicHTTPHandler) decideApproval(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	idempotencyKey, expectedVersion, headersOK := discoveryMutationHeaders(request, false)
	approvalID := routed.PathParameters["id"]
	now := handler.config.Clock().UTC()
	var input struct {
		Decision string `json:"decision"`
	}
	if !ok || request.Method != http.MethodPost || request.URL.RawQuery != "" || identity.CredentialKind != CredentialBrowserSession || !identity.FreshAuthenticated || !validSecurityAgentFreshAuthentication(now, identity.FreshAuthExpiresAt) || !exactHeaderValue(request.Header.Values("X-Zasp-Fresh-Auth"), "confirmed") || !headersOK || !validProductID(approvalID) || decodeProductionJSON(request, &input) != nil || !stringIn(input.Decision, "approved", "rejected", "cancelled") {
		if ok && (identity.CredentialKind != CredentialBrowserSession || !identity.FreshAuthenticated || identity.FreshAuthExpiresAt.IsZero() || !identity.FreshAuthExpiresAt.After(now)) {
			writeProductionError(writer, request, ErrRepositoryAuthentication)
			return
		}
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	if input.Decision == "approved" {
		approval, err := handler.repository.GetSecurityAgentApproval(request.Context(), identity, approvalID)
		if err != nil {
			writeProductionError(writer, request, err)
			return
		}
		if approval.ID != approvalID || !validSecurityAgentApproval(approval) {
			writeProductionError(writer, request, ErrRepositoryUnavailable)
			return
		}
		// A destructive change to a provider needs an identity administrator;
		// PostgreSQL enforces the same rule on the decision itself.
		if stringIn(approval.ExpectedEffect, "Revoke integration connection", "Detach administrator policy from agent role") && !stringIn("manage_identity", identity.Permissions...) {
			writeWorkflowMutationError(writer, request, ErrRepositoryAuthorization)
			return
		}
	}
	ids, valid := handler.newDistinctIDs(2, correlationIDFromContext(request.Context()))
	if !valid {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	result, err := handler.repository.DecideSecurityAgentApproval(request.Context(), identity, SecurityAgentApprovalDecisionRequest{ApprovalID: approvalID, IdempotencyKey: idempotencyKey, ExpectedVersion: expectedVersion, Decision: input.Decision, FreshAuthAt: identity.FreshAuthExpiresAt.Add(-securityAgentFreshAuthenticationTTL).UTC(), AuditID: ids[0], CorrelationID: correlationIDFromContext(request.Context()), ReceiptID: ids[1]})
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	if !validSecurityAgentApprovalResult(result, SecurityAgentApprovalDecisionRequest{ApprovalID: approvalID, ExpectedVersion: expectedVersion, Decision: input.Decision}) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writer.Header().Set("ETag", `"`+strconv.FormatInt(result.Version, 10)+`"`)
	writer.Header().Set("X-Audit-ID", result.AuditID)
	writer.Header().Set("X-Mutation-Receipt-ID", result.ReceiptID)
	writeJSONValue(writer, request, http.StatusOK, SecurityAgentApproval{Context: result.Context, ManualTrigger: result.ManualTrigger, ID: result.ID, RunID: result.RunID, StepID: result.StepID, State: result.State, ExpiresAt: result.ExpiresAt, Version: result.Version, ExpectedEffect: result.ExpectedEffect, Reversible: result.Reversible, TTLSeconds: result.TTLSeconds, EvidenceSummary: result.EvidenceSummary, AttackLab: result.AttackLab}, nil)
}

func (handler *securityAgentPublicHTTPHandler) newDistinctIDs(count int, correlationID string) ([]string, bool) {
	if count < 1 || count > 4 || !validProductID(correlationID) {
		return nil, false
	}
	values := make([]string, count)
	seen := map[string]struct{}{correlationID: {}}
	for index := range values {
		value, err := handler.config.NewProductID()
		if err != nil || !validProductID(value) {
			return nil, false
		}
		if _, duplicate := seen[value]; duplicate {
			return nil, false
		}
		seen[value] = struct{}{}
		values[index] = value
	}
	return values, true
}

func validSecurityAgentRunResult(result SecurityAgentRunResult, input SecurityAgentRunRequest) bool {
	validEvidence := result.ManualTrigger == nil && len(result.EvidenceIDs) == 1 && result.EvidenceIDs[0] == input.TriggerID
	if input.TriggerKind == "manual" {
		validEvidence = input.TriggerID == "" && validSecurityAgentManualEvidence(result.ManualTrigger, result.EvidenceIDs, 1) && result.ManualTrigger != nil && result.ManualTrigger.Version == 1
	}
	return validProductID(result.ID) && result.AgentID == input.DefinitionID && stringIn(result.State, "queued", "planning", "waiting_approval", "running", "verifying", "contained", "remediated", "needs_human", "failed", "inconclusive", "cancelled") && validEvidence && result.DefinitionVersion == input.ExpectedVersion && result.Version > 0 && result.Version <= 1000000 && validProductID(result.AuditID) && validProductID(result.CorrelationID) && validProductID(result.ReceiptID)
}

func validSecurityAgentApprovalResult(result SecurityAgentApprovalResult, input SecurityAgentApprovalDecisionRequest) bool {
	approval := SecurityAgentApproval{Context: result.Context, ManualTrigger: result.ManualTrigger, AttackLab: result.AttackLab, ID: result.ID, RunID: result.RunID, StepID: result.StepID, State: result.State, ExpiresAt: result.ExpiresAt, Version: result.Version, ExpectedEffect: result.ExpectedEffect, Reversible: result.Reversible, TTLSeconds: result.TTLSeconds, EvidenceSummary: result.EvidenceSummary}
	return result.ID == input.ApprovalID && result.State == input.Decision && result.Version == input.ExpectedVersion+1 && validSecurityAgentApproval(approval) && validProductID(result.AuditID) && validProductID(result.CorrelationID) && validProductID(result.ReceiptID)
}

func (handler *securityAgentPublicHTTPHandler) simulate(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	idempotencyKey, expectedVersion, headersOK := discoveryMutationHeaders(request, false)
	definitionID := routed.PathParameters["id"]
	var input struct {
		Goal          string   `json:"goal"`
		EnvironmentID string   `json:"environment_id"`
		EvidenceIDs   []string `json:"evidence_ids"`
	}
	if !ok || request.Method != http.MethodPost || request.URL.RawQuery != "" || !stringIn(string(identity.CredentialKind), string(CredentialBrowserSession), string(CredentialBearerToken)) || !headersOK || !validProductID(definitionID) || decodeProductionJSON(request, &input) != nil || input.EnvironmentID != identity.Scope.EnvironmentID().String() || !validSecurityAgentText(input.Goal, 1024) || len(input.EvidenceIDs) < 1 || len(input.EvidenceIDs) > 100 || !validUniqueProductIDs(input.EvidenceIDs) {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	evidenceIDs := append([]string(nil), input.EvidenceIDs...)
	sort.Strings(evidenceIDs)
	ids := make([]string, 3)
	for index := range ids {
		value, err := handler.config.NewProductID()
		if err != nil || !validProductID(value) {
			writeProductionError(writer, request, ErrRepositoryUnavailable)
			return
		}
		ids[index] = value
	}
	if ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	correlationID := correlationIDFromContext(request.Context())
	if !validProductID(correlationID) || correlationID == ids[0] || correlationID == ids[1] || correlationID == ids[2] {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	expiresAt := handler.config.Clock().UTC().Add(15 * time.Minute).Truncate(time.Microsecond)
	result, err := handler.repository.SimulateSecurityAgent(request.Context(), identity, SecurityAgentSimulationRequest{DefinitionID: definitionID, IdempotencyKey: idempotencyKey, ExpectedVersion: expectedVersion, RunID: ids[0], Goal: input.Goal, EvidenceIDs: evidenceIDs, ExpiresAt: expiresAt, AuditID: ids[1], CorrelationID: correlationID, ReceiptID: ids[2]})
	if err != nil {
		if errors.Is(err, ErrRepositoryAuthorization) {
			// The evidence named in the body is not readable by the requester.
			writeProductionStatusError(writer, request, http.StatusForbidden, "authorization_rejected", "Authorization rejected", false)
			return
		}
		writeProductionError(writer, request, err)
		return
	}
	if !validSecurityAgentSimulation(result, definitionID, expectedVersion, evidenceIDs, expiresAt) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writer.Header().Set("ETag", `"`+strconv.FormatInt(result.Version, 10)+`"`)
	writer.Header().Set("X-Audit-ID", result.AuditID)
	if identity.CredentialKind == CredentialBrowserSession {
		writer.Header().Set("X-Mutation-Receipt-ID", result.ReceiptID)
	}
	writeJSONValue(writer, request, http.StatusOK, map[string]any{"run_id": result.RunID, "definition_id": result.DefinitionID, "definition_version": result.DefinitionVersion, "plan_hash": result.PlanHash, "catalog_version": result.CatalogVersion, "expires_at": result.ExpiresAt, "matched_evidence_ids": result.MatchedEvidenceIDs, "summary": result.Summary, "steps": result.Steps, "side_effects": result.SideEffects, "version": result.Version}, nil)
}

func validSecurityAgentText(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validSecurityAgentSimulation(result SecurityAgentSimulationResult, definitionID string, expectedVersion int64, evidenceIDs []string, expiresAt time.Time) bool {
	// A replay retains its original, still-live expiry. The handler generates a
	// new candidate expiry on every HTTP request; it must never extend the receipt.
	validExpiry := result.ExpiresAt.Equal(expiresAt)
	if result.Replayed {
		validExpiry = result.ExpiresAt.After(time.Now().UTC()) && !result.ExpiresAt.After(expiresAt)
	}
	if !validProductID(result.RunID) || result.DefinitionID != definitionID || result.DefinitionVersion != expectedVersion || !securityAgentPlanHashPattern.MatchString(result.PlanHash) || result.CatalogVersion != "security-agent-actions-v1" || !validExpiry || result.ExpiresAt.Location() != time.UTC || !reflectStringSlices(result.MatchedEvidenceIDs, evidenceIDs) || !validSecurityAgentText(result.Summary, 500) || len(result.Steps) < 1 || len(result.Steps) > 100 || result.SideEffects != 0 || result.Version != 1 || !validProductID(result.AuditID) || !validProductID(result.CorrelationID) || !validProductID(result.ReceiptID) {
		return false
	}
	for index, step := range result.Steps {
		if step.Index != index || !validSecurityAgentText(step.Action, 128) || !stringIn(step.Authorization, "allow", "approval_required", "deny") || step.ApprovalRequired != (step.Authorization == "approval_required") {
			return false
		}
	}
	return true
}

func reflectStringSlices(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}

func (handler *securityAgentPublicHTTPHandler) activate(writer http.ResponseWriter, request *http.Request, routed RoutedOperation) {
	writer.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(request)
	idempotencyKey, expectedVersion, headersOK := discoveryMutationHeaders(request, false)
	definitionID := routed.PathParameters["id"]
	var input struct {
		Activation string `json:"activation"`
	}
	now := handler.config.Clock().UTC()
	if !ok || request.Method != http.MethodPost || request.URL.RawQuery != "" || identity.CredentialKind != CredentialBrowserSession || !identity.FreshAuthenticated || !validSecurityAgentFreshAuthentication(now, identity.FreshAuthExpiresAt) || !exactHeaderValue(request.Header.Values("X-Zasp-Fresh-Auth"), "confirmed") || !headersOK || !validProductID(definitionID) || decodeProductionJSON(request, &input) != nil || !stringIn(input.Activation, "validated", "supervised", "autonomous") {
		if ok && (!identity.FreshAuthenticated || identity.CredentialKind != CredentialBrowserSession || identity.FreshAuthExpiresAt.IsZero() || !identity.FreshAuthExpiresAt.After(now)) {
			writeProductionError(writer, request, ErrRepositoryAuthentication)
			return
		}
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	auditID, auditErr := handler.config.NewProductID()
	receiptID, receiptErr := handler.config.NewProductID()
	correlationID := correlationIDFromContext(request.Context())
	if auditErr != nil || receiptErr != nil || !validProductID(auditID) || !validProductID(receiptID) || auditID == receiptID || !validProductID(correlationID) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	result, err := handler.repository.ActivateSecurityAgent(request.Context(), identity, SecurityAgentActivation{
		DefinitionID: definitionID, IdempotencyKey: idempotencyKey, ExpectedVersion: expectedVersion, TargetActivation: input.Activation,
		FreshAuthExpiresAt: identity.FreshAuthExpiresAt.UTC(), AuditID: auditID, CorrelationID: correlationID, ReceiptID: receiptID,
	})
	if err != nil {
		writeSecurityAgentDefinitionError(writer, request, err)
		return
	}
	wantEnabled := input.Activation == "supervised" || input.Activation == "autonomous"
	if result.ID != definitionID || result.Activation != input.Activation || result.Enabled != wantEnabled || result.Version != expectedVersion+1 || !validProductID(result.AuditID) || !validProductID(result.CorrelationID) || !validProductID(result.ReceiptID) {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	writer.Header().Set("ETag", `"`+strconv.FormatInt(result.Version, 10)+`"`)
	writer.Header().Set("X-Audit-ID", result.AuditID)
	writer.Header().Set("X-Mutation-Receipt-ID", result.ReceiptID)
	writeJSONValue(writer, request, http.StatusOK, map[string]any{"id": result.ID, "activation": result.Activation, "enabled": result.Enabled, "version": result.Version}, nil)
}

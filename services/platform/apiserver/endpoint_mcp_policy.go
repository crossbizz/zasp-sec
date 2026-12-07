package apiserver

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

const (
	endpointMCPPolicyIntentSQL  = `SELECT zasp_authorization80.mcp_policy_intent($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)`
	endpointMCPPolicyMachineSQL = `SELECT zasp_authorization80.mcp_policy_machine($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`
)

type mcpPolicyIntent struct {
	Expected *int64          `json:"expected_revision"`
	Action   string          `json:"action"`
	Client   string          `json:"client"`
	Adapter  string          `json:"adapter"`
	Tool     string          `json:"tool"`
	Mode     json.RawMessage `json:"mode,omitempty"`
	Coverage string          `json:"coverage_digest"`
}

type verifiedMCPAck struct {
	Ack    endpointprotocol.MCPAck `json:"ack"`
	Signed endpointprotocol.Signed `json:"signed"`
}

func init() {
	productStatementRules[endpointMCPPolicyIntentSQL] = productStatementRule{
		operations: []string{"getEndpointMCPPolicyIntent", "updateEndpointMCPPolicyIntent"}, arguments: 10, scope: 1, actor: 4, browserOnly: true,
		check: func(g RequestAuthorization, a []any) bool {
			return a[4] == g.OperationID && a[5] == g.PathParameters["cohort"] &&
				(g.OperationID != "updateEndpointMCPPolicyIntent" || g.Identity.FreshAuthenticated) &&
				authorizationNativeTargetAllowed(g, "environment", g.Identity.Scope.EnvironmentID().String())
		},
	}
	productStatementRules[endpointMCPPolicyMachineSQL] = productStatementRule{
		operations: []string{"fetchEndpointMCPPolicy", "recordEndpointMCPPolicyAck"}, arguments: 9, scope: 1, actor: 4,
		check: func(g RequestAuthorization, a []any) bool {
			return a[4] == g.OperationID && a[5] == g.PathParameters["id"] &&
				g.Identity.CredentialKind == CredentialBearerToken && len(g.Credential.PATCeiling) == 1 && g.Credential.PATCeiling[0] == endpointprotocol.Permission &&
				authorizationNativeTargetAllowed(g, "environment", g.Identity.Scope.EnvironmentID().String())
		},
	}
}

func (h *endpointFleetHandler) mcpPolicyIntent(r *http.Request, op RoutedOperation, user RequestIdentity) (json.RawMessage, error) {
	cohort := op.PathParameters["cohort"]
	if !cohortLabel.MatchString(cohort) || r.URL.RawQuery != "" {
		return nil, ErrRepositoryOperation
	}
	key, audit, correlation, body := "", "", "", "{}"
	if op.OperationID == "updateEndpointMCPPolicyIntent" {
		if !user.FreshAuthenticated {
			return nil, ErrRepositoryAuthorization
		}
		intent, idem, ok := decodeMCPPolicyIntent(r)
		if !ok {
			return nil, ErrRepositoryOperation
		}
		var err error
		audit, err = h.newID()
		if err != nil {
			return nil, ErrRepositoryUnavailable
		}
		correlation = correlationIDFromContext(r.Context())
		encoded, _ := json.Marshal(intent)
		key, body = idem, string(encoded)
	} else if r.Method != http.MethodGet || r.ContentLength > 0 {
		return nil, ErrRepositoryOperation
	}
	s := user.Scope
	return h.database.QueryJSON(r.Context(), endpointMCPPolicyIntentSQL, s.OrganizationID().String(), s.WorkspaceID().String(), s.EnvironmentID().String(), user.PrincipalID.String(), op.OperationID, cohort, key, audit, correlation, body)
}

func decodeMCPPolicyIntent(r *http.Request) (mcpPolicyIntent, string, bool) {
	var in mcpPolicyIntent
	key := r.Header.Get("Idempotency-Key")
	if r.Method != http.MethodPut || r.Body == nil || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Idempotency-Key")) != 1 || !validPublicIdempotency(key) {
		return in, "", false
	}
	const limit = 1024
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(raw) > limit || !endpointprotocol.StrictPolicyJSON(raw, &in) || in.Expected == nil || *in.Expected < 0 || *in.Expected >= 1000000 ||
		!endpointprotocol.ValidMCPAdapter(in.Client, in.Adapter) || !endpointprotocol.ValidMCPTool(in.Tool) || !endpointprotocol.Digest.MatchString(in.Coverage) {
		return in, "", false
	}
	var mode string
	validMode := json.Unmarshal(in.Mode, &mode) == nil && (mode == "monitor" || mode == "enforce")
	return in, key, in.Action == "block" && validMode || in.Action == "remove_block" && len(in.Mode) == 0
}

func parseMCPPolicyMachineInput(op string, body []byte, key []byte, binding endpointprotocol.Binding, now time.Time) (any, bool) {
	switch op {
	case "fetchEndpointMCPPolicy":
		return struct{}{}, len(body) == 0
	case "recordEndpointMCPPolicyAck":
		var wire struct {
			Ack endpointprotocol.Signed `json:"ack"`
		}
		if len(body) > 2048 || !endpointprotocol.StrictPolicyJSON(body, &wire) {
			return nil, false
		}
		ack, ok := wire.Ack.AuthenticatedMCPAckFor(key, binding, now)
		return verifiedMCPAck{Ack: ack, Signed: wire.Ack}, ok
	default:
		return nil, false
	}
}

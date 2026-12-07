package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

const endpointMCPUsageSQL = `SELECT zasp_authorization80.endpoint_mcp_usage($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`

var endpointMCPUsageCursor = regexp.MustCompile(`^[0-9a-f]{64}:[0-9a-f]{64}$`)
var endpointMCPDeviceCursor = regexp.MustCompile(`^[0-9a-f]{64}:[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z:[0-9a-f]{64}:[1-9][0-9]{0,15}$`)

type endpointMCPEventInput struct {
	Event  endpointprotocol.MCPEvent `json:"event"`
	Digest string                    `json:"digest"`
	Size   int                       `json:"size"`
}

func parseMCPEvents(body, key []byte, binding endpointprotocol.Binding, now time.Time) ([]endpointMCPEventInput, bool) {
	var request struct {
		Events []endpointprotocol.Signed `json:"events"`
	}
	if len(body) > endpointprotocol.MCPRequestMaxBytes || !endpointprotocol.StrictPolicyJSON(body, &request) || len(request.Events) == 0 || len(request.Events) > endpointprotocol.MCPBatchMaxEvents {
		return nil, false
	}
	events := make([]endpointMCPEventInput, 0, len(request.Events))
	for _, signed := range request.Events {
		event, ok := signed.AuthenticatedMCPEventFor(key, binding, now)
		if !ok {
			return nil, false
		}
		events = append(events, endpointMCPEventInput{Event: event, Digest: endpointprotocol.MCPPayloadDigest(signed.Payload), Size: len(signed.Payload)})
	}
	return events, true
}

func (h *endpointFleetHandler) mcpUsage(r *http.Request, op RoutedOperation, actor RequestIdentity) (json.RawMessage, error) {
	device := op.PathParameters["id"]
	maxDays, cursor := 90, endpointMCPUsageCursor
	allowed := map[string]int{"after": 176, "limit": 3, "days": 2}
	if op.OperationID == "getEndpointMCPDeviceUsage" {
		maxDays, cursor = 30, endpointMCPDeviceCursor
		if !validProductID(device) {
			return nil, ErrRepositoryOperation
		}
	} else {
		allowed["cohort"], allowed["adapter"] = 64, 32
	}
	query, ok := exactWorkflowQuery(r.URL.RawQuery, allowed)
	if !ok || r.Method != http.MethodGet || r.ContentLength > 0 {
		return nil, ErrRepositoryOperation
	}
	limit, ok := workflowPageLimit(query)
	if !ok {
		return nil, ErrRepositoryOperation
	}
	days := 30
	if query.Has("days") {
		var err error
		days, err = strconv.Atoi(query.Get("days"))
		if err != nil || days < 1 || days > maxDays {
			return nil, ErrRepositoryOperation
		}
	}
	after, cohort, adapter := query.Get("after"), query.Get("cohort"), query.Get("adapter")
	if (query.Has("after") && !cursor.MatchString(after)) ||
		(query.Has("cohort") && !cohortLabel.MatchString(cohort)) ||
		(query.Has("adapter") && !endpointprotocol.ValidMCPAdapter(endpointprotocol.MCPClientClaudeCode, adapter)) {
		return nil, ErrRepositoryOperation
	}
	scope := actor.Scope
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	return h.database.QueryJSON(ctx, endpointMCPUsageSQL, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), actor.PrincipalID.String(), op.OperationID, device, after, limit, days, cohort, adapter)
}

func init() {
	productStatementRules[endpointMCPUsageSQL] = productStatementRule{
		operations: []string{"listEndpointMCPUsage", "getEndpointMCPDeviceUsage"}, arguments: 11, scope: 1, actor: 4, browserOnly: true,
		check: func(g RequestAuthorization, args []any) bool {
			return args[4] == g.OperationID && args[5] == g.PathParameters["id"] &&
				authorizationNativeTargetAllowed(g, "environment", g.Identity.Scope.EnvironmentID().String())
		},
	}
}

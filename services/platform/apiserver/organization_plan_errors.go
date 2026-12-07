package apiserver

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgconn"
)

var errOrganizationPlanRequired = errors.New("organization plan required")

type organizationPlanLimitError struct {
	Resource string `json:"resource"`
	Limit    int64  `json:"limit"`
	Use      int64  `json:"use"`
}

func (*organizationPlanLimitError) Error() string { return "organization plan limit reached" }

func classifyOrganizationPlanError(provider *pgconn.PgError) error {
	switch provider.Code {
	case "ZP001":
		return errOrganizationPlanRequired
	case "ZP002":
		var detail organizationPlanLimitError
		if len(provider.Detail) > 512 || decodeStrictDiscovery([]byte(provider.Detail), &detail) != nil ||
			!stringIn(detail.Resource, "discovery_connections", "workspaces", "environments") || detail.Limit < 0 || detail.Use < detail.Limit {
			return ErrRepositoryUnavailable
		}
		return &detail
	default:
		return nil
	}
}

func writeOrganizationPlanProblem(writer http.ResponseWriter, request *http.Request, err error) bool {
	var limit *organizationPlanLimitError
	required := errors.Is(err, errOrganizationPlanRequired)
	if !required && !errors.As(err, &limit) {
		return false
	}
	status, code, message := http.StatusConflict, "plan_limit_reached", "Your organization has reached its plan limit"
	if required {
		status, code, message = http.StatusForbidden, "plan_required", "Your organization plan does not include this action"
	}
	correlationID := fallbackCorrelationID
	if request != nil {
		correlationID = correlationIDFromContext(request.Context())
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(struct {
		Code          string `json:"code"`
		Message       string `json:"message"`
		CorrelationID string `json:"correlation_id"`
		Retryable     bool   `json:"retryable"`
		*organizationPlanLimitError
	}{
		Code: code, Message: message, CorrelationID: correlationID, organizationPlanLimitError: limit,
	})
	return true
}

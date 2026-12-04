package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const findingOccurrenceActionSQL = `SELECT zasp_authorization80.finding_occurrence_action($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`

type findingOccurrenceAction struct {
	Action    string     `json:"action"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RequestID string     `json:"request_id,omitempty"`
	Owner     string     `json:"owner,omitempty"`
}

type findingExceptionRequest struct {
	ID           string    `json:"id"`
	State        string    `json:"state"`
	RequesterID  string    `json:"requester_id"`
	Reason       string    `json:"reason"`
	ExpiresAt    time.Time `json:"expires_at"`
	ReviewerID   string    `json:"reviewer_id,omitempty"`
	ReviewReason string    `json:"review_reason,omitempty"`
}

type findingOccurrenceActionReceipt struct {
	FindingID        string                   `json:"finding_id"`
	OccurrenceID     string                   `json:"occurrence_id"`
	Version          int64                    `json:"version"`
	Disposition      string                   `json:"disposition"`
	ReceiptID        string                   `json:"receipt_id"`
	ExceptionRequest *findingExceptionRequest `json:"exception_request,omitempty"`
}

type findingOccurrenceActionRepository interface {
	ApplyFindingOccurrenceAction(context.Context, RequestIdentity, string, string, string, string, int64, findingOccurrenceAction) (findingOccurrenceActionReceipt, error)
}

func (handler *riskHTTPHandler) occurrenceAction(writer http.ResponseWriter, request *http.Request, identity RequestIdentity, route RoutedOperation) {
	findingID, occurrenceID := route.PathParameters["id"], route.PathParameters["occurrenceId"]
	if request.Method != http.MethodPost || request.URL.RawQuery != "" || identity.CredentialKind != CredentialBrowserSession || !validProductID(findingID) || !validProductID(occurrenceID) {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	key, version, err := fixPreconditions(request)
	if err != nil {
		writeWorkflowMutationError(writer, request, err)
		return
	}
	input, err := readFindingOccurrenceAction(request, route.OperationID == "reviewFindingOccurrence")
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	repository, ok := handler.repository.(findingOccurrenceActionRepository)
	if !ok {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	result, err := repository.ApplyFindingOccurrenceAction(request.Context(), identity, route.OperationID, findingID, occurrenceID, key, version, input)
	if err != nil {
		writeWorkflowMutationError(writer, request, err)
		return
	}
	writer.Header().Set("ETag", quoteVersion(result.Version))
	writeJSONValue(writer, request, http.StatusOK, result, nil)
}

func readFindingOccurrenceAction(request *http.Request, review bool) (findingOccurrenceAction, error) {
	const maximumBody = 4096
	var body findingOccurrenceAction
	media, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return body, ErrRepositoryOperation
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximumBody+1))
	if err != nil || decodeStrictRisk(raw, &body) != nil || !validFixReason(body.Reason) {
		return body, ErrRepositoryOperation
	}
	fields := []string{"action", "reason"}
	switch body.Action {
	case "restore":
		if review {
			return body, ErrRepositoryOperation
		}
	case "request_exception":
		if review || body.ExpiresAt == nil || body.ExpiresAt.IsZero() {
			return body, ErrRepositoryOperation
		}
		fields = append(fields, "expires_at")
	case "assign_owner":
		if review || body.Owner != "" && !validProductID(body.Owner) {
			return body, ErrRepositoryOperation
		}
		if body.Owner != "" {
			fields = append(fields, "owner")
		}
	case "approve_exception", "decline_exception":
		if !review || !validProductID(body.RequestID) {
			return body, ErrRepositoryOperation
		}
		fields = append(fields, "request_id")
	default:
		return body, ErrRepositoryOperation
	}
	if _, err := auditExportClosedObject(raw, maximumBody, fields...); err != nil {
		return body, ErrRepositoryOperation
	}
	return body, nil
}

func (repository *PostgresRepository) ApplyFindingOccurrenceAction(ctx context.Context, identity RequestIdentity, operation, findingID, occurrenceID, key string, version int64, input findingOccurrenceAction) (findingOccurrenceActionReceipt, error) {
	var result findingOccurrenceActionReceipt
	if repository == nil || nilInterface(repository.database) || !validProductID(occurrenceID) || identity.CredentialKind != CredentialBrowserSession {
		return result, ErrRepositoryOperation
	}
	args, err := findingFixArgs(ctx, identity, findingID, operation)
	if err != nil {
		return result, err
	}
	intent, err := json.Marshal(input)
	if err != nil {
		return result, ErrRepositoryOperation
	}
	args = append(args, occurrenceID, version, key, json.RawMessage(intent))
	raw, err := repository.database.QueryJSON(ctx, findingOccurrenceActionSQL, args...)
	if err != nil {
		return result, findingOccurrenceDBError(err)
	}
	if string(raw) == `"conflict"` {
		return result, ErrRepositoryConflict
	}
	if decodeStrictRisk(raw, &result) != nil || result.FindingID != findingID || result.OccurrenceID != occurrenceID || result.Version != version+1 ||
		!validProductID(result.ReceiptID) || !stringIn(result.Disposition, "active", "auto_ignored", "accepted_exception", "verified") || !validFindingException(result.ExceptionRequest) {
		return findingOccurrenceActionReceipt{}, ErrRepositoryUnavailable
	}
	return result, nil
}

func findingOccurrenceDBError(err error) error {
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "42501" &&
		(strings.HasPrefix(failure.Message, "finding occurrence") || failure.Message == "independent exception reviewer required" || failure.Message == "finding owner unavailable") {
		return ErrRepositoryAuthorization
	}
	return err
}

func validFindingException(value *findingExceptionRequest) bool {
	if value == nil {
		return true
	}
	return validProductID(value.ID) && validProductID(value.RequesterID) && validFixReason(value.Reason) && !value.ExpiresAt.IsZero() &&
		stringIn(value.State, "pending", "approved", "declined", "expired") &&
		(value.ReviewerID == "" && value.ReviewReason == "" || validProductID(value.ReviewerID) && value.ReviewerID != value.RequesterID && validFixReason(value.ReviewReason))
}

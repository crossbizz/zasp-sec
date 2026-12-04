package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

const (
	currentFixWorkSQL   = `SELECT zasp_authorization80.finding_fix_work($1,$2,$3,$4,$5)`
	currentFixReplaySQL = `SELECT zasp_authorization80.finding_fix_replay($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)`
	currentFixSubmitSQL = `SELECT zasp_authorization80.finding_fix_submit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)`
	currentFixReviewSQL = `SELECT zasp_authorization80.finding_fix_review($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12)`
)

var findingFixRevisionPattern = regexp.MustCompile(`^([0-9a-f]{40}|sha256:[0-9a-f]{64})$`)

type findingFixRepository interface {
	ReadFindingFix(context.Context, RequestIdentity, string) (FindingFixWork, error)
	FindFindingFixReplay(context.Context, RequestIdentity, string, string, int64, findingFixSubmit) (*FindingFixAttempt, error)
	SubmitFindingFix(context.Context, RequestIdentity, string, string, fixplan.Preview) (FindingFixAttempt, error)
	ReviewFindingFix(context.Context, RequestIdentity, string, string, int64, FindingFixReview) (FindingFixAttempt, error)
}

type FindingFixWork struct {
	Items               []fixplan.Proposal  `json:"items"`
	Attempts            []FindingFixAttempt `json:"attempts"`
	WritableProposalIDs []string            `json:"writable_proposal_ids"`
}

type FindingFixAttempt struct {
	ID               string             `json:"id"`
	FindingID        string             `json:"finding_id"`
	ProposalID       string             `json:"proposal_id"`
	ProposalVersion  int64              `json:"proposal_version"`
	Version          int64              `json:"version"`
	ActorID          string             `json:"actor_id"`
	State            string             `json:"state"`
	Revision         string             `json:"revision"`
	Selection        fixplan.Selection  `json:"selection"`
	ExternalReceipt  *string            `json:"external_receipt"`
	CloudPlan        *fixplan.CloudPlan `json:"cloud_plan,omitempty"`
	ReviewFeedback   string             `json:"review_feedback,omitempty"`
	Verification     string             `json:"verification"`
	AvailableActions []string           `json:"available_actions"`
	CreatedAt        time.Time          `json:"created_at"`
	UpdatedAt        time.Time          `json:"updated_at"`
}

type FindingFixReview struct {
	AttemptID           string                  `json:"attempt_id"`
	Decision            string                  `json:"decision"`
	Reason              string                  `json:"reason"`
	Amendment           *fixplan.CloudAmendment `json:"amendment,omitempty"`
	ReviewedPlanVersion *int64                  `json:"reviewed_plan_version,omitempty"`
}

type findingFixSubmit struct {
	ProposalID string `json:"proposal_id"`
	Revision   string `json:"revision"`
	fixplan.Selection
}

func (h *riskHTTPHandler) findingFix(w http.ResponseWriter, r *http.Request, identity RequestIdentity, route RoutedOperation) {
	id := route.PathParameters["id"]
	fixes, ok := h.repository.(findingFixRepository)
	if !validProductID(id) || r.URL.RawQuery != "" || !ok {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	switch route.OperationID {
	case "getFindingFix":
		value, err := fixes.ReadFindingFix(r.Context(), identity, id)
		if err == nil && (h.fixReadOnly || nilInterface(h.fixWriter)) {
			value.WritableProposalIDs = cloudFixIDs(value)
		}
		writeFixResult(w, r, http.StatusOK, value, err)
	case "submitFindingFix":
		h.submitFindingFix(w, r, identity, id, fixes)
	case "reviewFindingFix":
		h.reviewFindingFix(w, r, identity, id, fixes)
	}
}

func (h *riskHTTPHandler) submitFindingFix(w http.ResponseWriter, r *http.Request, identity RequestIdentity, id string, fixes findingFixRepository) {
	key, version, err := fixPreconditions(r)
	var input findingFixSubmit
	if err == nil {
		err = readFixBody(r, &input)
	}
	if err != nil || !validProductID(input.ProposalID) || !findingFixRevisionPattern.MatchString(input.Revision) ||
		!validFixSelection(input.Selection) {
		writeFixResult(w, r, 0, nil, errors.Join(ErrRepositoryOperation, err))
		return
	}
	slices.Sort(input.OccurrenceIDs)
	prior, replayErr := fixes.FindFindingFixReplay(r.Context(), identity, id, key, version, input)
	if replayErr != nil {
		writeFixResult(w, r, 0, nil, replayErr)
		return
	}
	if prior != nil {
		h.writeFixSubmission(w, r, identity, id, fixes, *prior, nil)
		return
	}
	grant, err := secondaryRequestAuthorization(r.Context(), identity, RoutedOperation{OperationID: "getFindingFix", PathParameters: map[string]string{"id": id}})
	if err != nil {
		writeFixResult(w, r, 0, nil, secondaryAuthorizationError(err))
		return
	}
	readContext := context.WithValue(r.Context(), requestAuthorizationContextKey{}, grant)
	work, err := fixes.ReadFindingFix(readContext, identity, id)
	if err != nil {
		writeFixResult(w, r, 0, nil, err)
		return
	}
	for _, item := range work.Items {
		if item.ID != input.ProposalID || item.Version != version {
			continue
		}
		if item.Source != nil && (h.fixReadOnly || nilInterface(h.fixWriter)) {
			writeFixResult(w, r, 0, nil, ErrRepositoryAuthorization)
			return
		}
		// The database rechecks all targets, revision and grants under locks.
		// No edit content comes from the client.
		submitted := make(map[string]bool, len(input.OccurrenceIDs))
		for _, occurrence := range input.OccurrenceIDs {
			submitted[occurrence] = true
		}
		preview, selected := fixplan.Select(item, input.Selection, submitted)
		if selected != nil || preview.Revision != input.Revision {
			writeFixResult(w, r, 0, nil, ErrRepositoryConflict)
			return
		}
		value, resultErr := fixes.SubmitFindingFix(r.Context(), identity, id, key, preview)
		h.writeFixSubmission(w, r, identity, id, fixes, value, resultErr)
		return
	}
	writeFixResult(w, r, 0, nil, ErrRepositoryConflict)
}

func cloudFixIDs(work FindingFixWork) []string {
	ids := make([]string, 0, len(work.WritableProposalIDs))
	for _, proposal := range work.Items {
		if proposal.Category == fixplan.Cloud && proposal.Source == nil && slices.Contains(work.WritableProposalIDs, proposal.ID) {
			ids = append(ids, proposal.ID)
		}
	}
	return ids
}

func (h *riskHTTPHandler) writeFixSubmission(w http.ResponseWriter, r *http.Request, identity RequestIdentity, id string, fixes findingFixRepository, attempt FindingFixAttempt, err error) {
	if err == nil && attempt.State == "queued" && !nilInterface(h.fixWriter) {
		deliveries, ok := fixes.(fixDraftRepository)
		if !ok {
			err = ErrRepositoryUnavailable
		} else {
			attempt, err = deliverFindingFixDraft(r.Context(), deliveries, h.fixWriter, identity, id, attempt, h.fixReadOnly)
		}
	}
	writeFixResult(w, r, http.StatusAccepted, attempt, err)
}

func (h *riskHTTPHandler) reviewFindingFix(w http.ResponseWriter, r *http.Request, identity RequestIdentity, id string, fixes findingFixRepository) {
	key, version, err := fixPreconditions(r)
	var input FindingFixReview
	if err == nil {
		err = readFixBody(r, &input)
	}
	if err != nil || !validProductID(input.AttemptID) || !validFixReason(input.Reason) ||
		!stringIn(input.Decision, "request_changes", "resubmit", "approve") ||
		input.Amendment != nil && (input.Decision != "resubmit" || !input.Amendment.Valid()) ||
		input.ReviewedPlanVersion != nil && (input.Decision != "approve" || *input.ReviewedPlanVersion != version) {
		writeFixResult(w, r, 0, nil, errors.Join(ErrRepositoryOperation, err))
		return
	}
	value, resultErr := fixes.ReviewFindingFix(r.Context(), identity, id, key, version, input)
	writeFixResult(w, r, http.StatusOK, value, resultErr)
}

func validFixReason(value string) bool {
	return len(value) > 0 && len(value) <= 512 && utf8.ValidString(value) && strings.TrimSpace(value) == value && strings.IndexFunc(value, unicode.IsControl) < 0
}

func fixPreconditions(r *http.Request) (string, int64, error) {
	key := r.Header.Get("Idempotency-Key")
	if !validPublicIdempotency(key) {
		return "", 0, ErrRepositoryOperation
	}
	version, err := parseVersion(r.Header.Get("If-Match"))
	if err != nil {
		return "", 0, errPreconditionRequired
	}
	return key, version, nil
}

func readFixBody(r *http.Request, body any) error {
	const maximumBody = 4 << 10
	value, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || value != "application/json" {
		return ErrRepositoryOperation
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maximumBody+1))
	if err != nil {
		return ErrRepositoryOperation
	}
	switch body.(type) {
	case *findingFixSubmit:
		if _, err = auditExportClosedObject(raw, maximumBody, "proposal_id", "revision", "occurrence_ids"); err != nil {
			_, err = auditExportClosedObject(raw, maximumBody, "proposal_id", "revision", "occurrence_ids", "candidate_id")
		}
	case *FindingFixReview:
		if _, err = auditExportClosedObject(raw, maximumBody, "attempt_id", "decision", "reason"); err != nil {
			var fields map[string]json.RawMessage
			if fields, err = auditExportClosedObject(raw, maximumBody, "attempt_id", "decision", "reason", "amendment"); err == nil {
				_, err = auditExportClosedObject(fields["amendment"], maximumBody, "rollback", "read_back")
			} else {
				_, err = auditExportClosedObject(raw, maximumBody, "attempt_id", "decision", "reason", "reviewed_plan_version")
			}
		}
	default:
		return ErrRepositoryOperation
	}
	if err != nil || decodeStrictRisk(raw, body) != nil {
		return ErrRepositoryOperation
	}
	return nil
}

func writeFixResult(w http.ResponseWriter, r *http.Request, status int, value any, err error) {
	switch {
	case errors.Is(err, errPreconditionRequired):
		writeWorkflowMutationError(w, r, err)
	case errors.Is(err, ErrRepositoryAuthorization):
		writeProductionStatusError(w, r, http.StatusForbidden, "authorization_rejected", "Fix access or writer authorization is unavailable", false)
	case errors.Is(err, ErrRepositoryConflict):
		writeProductionStatusError(w, r, http.StatusConflict, "fix_authority_changed", "The proposal or its scope changed. Refresh Fix to review current work.", false)
	default:
		writeJSONValue(w, r, status, value, err)
	}
}

func findingFixArgs(ctx context.Context, identity RequestIdentity, id, operation string) ([]any, error) {
	if ctx == nil {
		return nil, ErrRepositoryAuthorization
	}
	grant, ok := requestAuthorizationFromContext(ctx)
	if !ok || grant.OperationID != operation || grant.Identity.Scope != identity.Scope || grant.Identity.PrincipalID != identity.PrincipalID ||
		grant.PathParameters["id"] != id || !validProductID(id) {
		return nil, ErrRepositoryAuthorization
	}
	scope := identity.Scope
	return []any{scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), identity.PrincipalID.String(), id}, nil
}

func (repository *PostgresRepository) ReadFindingFix(ctx context.Context, identity RequestIdentity, id string) (FindingFixWork, error) {
	args, err := findingFixArgs(ctx, identity, id, "getFindingFix")
	if err != nil {
		return FindingFixWork{}, err
	}
	raw, err := repository.database.QueryJSON(ctx, currentFixWorkSQL, args...)
	if err != nil {
		return FindingFixWork{}, findingFixDBError(err)
	}
	var work FindingFixWork
	if decodeStrictRisk(raw, &work) != nil || work.Items == nil || len(work.Items) > 32 || work.Attempts == nil || len(work.Attempts) > 64 ||
		work.WritableProposalIDs == nil || len(work.WritableProposalIDs) > len(work.Items) {
		return FindingFixWork{}, ErrRepositoryUnavailable
	}
	proposals := make(map[string]bool, len(work.Items))
	for _, proposal := range work.Items {
		if proposal.FindingID != id || proposal.Validate() != nil || proposals[proposal.ID] {
			return FindingFixWork{}, ErrRepositoryUnavailable
		}
		proposals[proposal.ID] = true
	}
	for _, writable := range work.WritableProposalIDs {
		if !proposals[writable] {
			return FindingFixWork{}, ErrRepositoryUnavailable
		}
		delete(proposals, writable)
	}
	for _, attempt := range work.Attempts {
		if !validFixAttempt(attempt, id) {
			return FindingFixWork{}, ErrRepositoryUnavailable
		}
	}
	return work, nil
}

func (repository *PostgresRepository) SubmitFindingFix(ctx context.Context, identity RequestIdentity, id, key string, preview fixplan.Preview) (FindingFixAttempt, error) {
	args, err := findingFixArgs(ctx, identity, id, "submitFindingFix")
	if err != nil {
		return FindingFixAttempt{}, err
	}
	rawPreview, err := json.Marshal(preview)
	if err != nil {
		return FindingFixAttempt{}, ErrRepositoryOperation
	}
	attemptID, err := newWorkflowProductID()
	if err != nil {
		return FindingFixAttempt{}, ErrRepositoryUnavailable
	}
	raw, err := repository.database.QueryJSON(ctx, currentFixSubmitSQL, append(args, preview.ProposalID, preview.Version, attemptID, key, json.RawMessage(rawPreview))...)
	return decodeFixAttempt(raw, err, id)
}

func (repository *PostgresRepository) FindFindingFixReplay(ctx context.Context, identity RequestIdentity, id, key string, version int64, input findingFixSubmit) (*FindingFixAttempt, error) {
	args, err := findingFixArgs(ctx, identity, id, "submitFindingFix")
	if err != nil {
		return nil, err
	}
	selection, err := json.Marshal(input.Selection)
	if err != nil {
		return nil, ErrRepositoryOperation
	}
	raw, err := repository.database.QueryJSON(ctx, currentFixReplaySQL, append(args, input.ProposalID, version, key, input.Revision, json.RawMessage(selection))...)
	if err == nil && string(raw) == "null" {
		return nil, nil
	}
	value, err := decodeFixAttempt(raw, err, id)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func (repository *PostgresRepository) ReviewFindingFix(ctx context.Context, identity RequestIdentity, id, key string, version int64, input FindingFixReview) (FindingFixAttempt, error) {
	args, err := findingFixArgs(ctx, identity, id, "reviewFindingFix")
	if err != nil {
		return FindingFixAttempt{}, err
	}
	var amendment any
	if input.Amendment != nil {
		raw, err := json.Marshal(input.Amendment)
		if err != nil {
			return FindingFixAttempt{}, ErrRepositoryOperation
		}
		amendment = json.RawMessage(raw)
	}
	var reviewedVersion any
	if input.ReviewedPlanVersion != nil {
		reviewedVersion = *input.ReviewedPlanVersion
	}
	raw, err := repository.database.QueryJSON(ctx, currentFixReviewSQL, append(args, input.AttemptID, version, key, input.Decision, input.Reason, amendment, reviewedVersion)...)
	return decodeFixAttempt(raw, err, id)
}

func decodeFixAttempt(raw json.RawMessage, err error, id string) (FindingFixAttempt, error) {
	if err != nil {
		return FindingFixAttempt{}, findingFixDBError(err)
	}
	var out FindingFixAttempt
	if decodeStrictRisk(raw, &out) != nil || !validFixAttempt(out, id) {
		return FindingFixAttempt{}, ErrRepositoryUnavailable
	}
	return out, nil
}

func findingFixDBError(err error) error {
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "42501" && strings.HasPrefix(failure.Message, "fix ") {
		return ErrRepositoryAuthorization
	}
	return err
}

func validFixAttempt(value FindingFixAttempt, id string) bool {
	return validProductID(value.ID) && value.FindingID == id && validProductID(value.ProposalID) &&
		validProductID(value.ActorID) && value.ProposalVersion > 0 && value.Version > 0 &&
		value.Verification == "pending" && stringIn(value.State, "queued", "awaiting_owner", "changes_requested", "approved", "draft_opened", "failed") &&
		findingFixRevisionPattern.MatchString(value.Revision) && validFixSelection(value.Selection) &&
		(value.CloudPlan == nil || value.CloudPlan.Valid() && value.CloudPlan.Revision == value.Revision && len(value.Selection.OccurrenceIDs) == 1 &&
			value.CloudPlan.OccurrenceID == value.Selection.OccurrenceIDs[0] && stringIn(value.State, "awaiting_owner", "changes_requested", "approved")) &&
		(value.ReviewFeedback == "" || value.State == "changes_requested" && validFixReason(value.ReviewFeedback)) &&
		validFixActions(value.AvailableActions, value.State) && !value.CreatedAt.IsZero() && !value.UpdatedAt.Before(value.CreatedAt) &&
		(value.ExternalReceipt == nil || len(*value.ExternalReceipt) <= 256 && strings.TrimSpace(*value.ExternalReceipt) == *value.ExternalReceipt)
}

func validFixSelection(selection fixplan.Selection) bool {
	if len(selection.OccurrenceIDs) < 1 || len(selection.OccurrenceIDs) > 32 || len(selection.CandidateID) > 64 {
		return false
	}
	seen := make(map[string]bool, len(selection.OccurrenceIDs))
	for _, occurrence := range selection.OccurrenceIDs {
		if !validProductID(occurrence) || seen[occurrence] {
			return false
		}
		seen[occurrence] = true
	}
	return true
}

func validFixActions(actions []string, state string) bool {
	if actions == nil {
		return false
	}
	if len(actions) == 0 {
		return true
	}
	return state == "awaiting_owner" && len(actions) == 2 && actions[0] == "request_changes" && actions[1] == "approve" ||
		state == "changes_requested" && len(actions) == 1 && actions[0] == "resubmit"
}

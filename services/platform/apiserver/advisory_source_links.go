package apiserver

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

const advisorySourceLinkReviewSQL = `SELECT zasp_authorization80.review_advisory_source_link($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`

type advisorySourceLink struct {
	Kind           string     `json:"kind"`
	WorkloadID     string     `json:"workload_id"`
	RepositoryID   string     `json:"repository_id"`
	RepositoryName string     `json:"repository_name"`
	Basis          string     `json:"basis"`
	BasisDigest    string     `json:"basis_digest"`
	Version        int64      `json:"version"`
	ReceiptID      string     `json:"receipt_id,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	ReviewerID     string     `json:"reviewer_id,omitempty"`
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty"`
}

func (link advisorySourceLink) valid(workload string) bool {
	if link.WorkloadID != workload || !validProductID(link.WorkloadID) || !validProductID(link.RepositoryID) ||
		!printableInventoryString(link.RepositoryName, 1, 256, false) ||
		link.Basis != "workload_repository_name_match" || !assessmentDigest.MatchString(link.BasisDigest) {
		return false
	}
	switch link.Kind {
	case "suggestion":
		return link.Version == 1 && link.ReceiptID == "" && link.Reason == "" && link.ReviewerID == "" && link.ReviewedAt == nil
	case "human_source_association":
		return link.Version == 2 && validProductID(link.ReceiptID) && validProductID(link.ReviewerID) &&
			validFixReason(link.Reason) && link.ReviewedAt != nil && !link.ReviewedAt.IsZero()
	default:
		return false
	}
}

type advisorySourceLinkReview struct {
	BasisDigest string `json:"basis_digest"`
	Reason      string `json:"reason"`
}

type advisorySourceLinkRepository interface {
	reviewAdvisorySourceLink(context.Context, RequestIdentity, string, string, string, int64, advisorySourceLinkReview) (advisorySourceLink, error)
}

func (h *riskHTTPHandler) reviewAdvisorySourceLink(w http.ResponseWriter, r *http.Request, identity RequestIdentity, route RoutedOperation) {
	workload, repository := route.PathParameters["workloadId"], route.PathParameters["repositoryId"]
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Body == nil || identity.CredentialKind != CredentialBrowserSession ||
		!validProductID(workload) || !validProductID(repository) {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	key, version, err := fixPreconditions(r)
	if err != nil {
		writeWorkflowMutationError(w, r, err)
		return
	}
	var input advisorySourceLinkReview
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	const maximumBody = 4096
	raw, readErr := io.ReadAll(io.LimitReader(r.Body, maximumBody+1))
	if _, fieldsErr := auditExportClosedObject(raw, maximumBody, "basis_digest", "reason"); err != nil || media != "application/json" ||
		readErr != nil || fieldsErr != nil || decodeStrictRisk(raw, &input) != nil || !validFixReason(input.Reason) ||
		!assessmentDigest.MatchString(input.BasisDigest) {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	store, ok := h.repository.(advisorySourceLinkRepository)
	if !ok {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	result, err := store.reviewAdvisorySourceLink(r.Context(), identity, workload, repository, key, version, input)
	if err != nil {
		writeWorkflowMutationError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", quoteVersion(result.Version))
	writeJSONValue(w, r, http.StatusOK, result, nil)
}

func (r *PostgresRepository) reviewAdvisorySourceLink(ctx context.Context, identity RequestIdentity, workload, repository, key string, version int64, input advisorySourceLinkReview) (advisorySourceLink, error) {
	var result advisorySourceLink
	if r == nil || nilInterface(r.database) || ctx == nil {
		return result, ErrRepositoryOperation
	}
	grant, ok := requestAuthorizationFromContext(ctx)
	if !ok || grant.Identity.Scope != identity.Scope || grant.Identity.PrincipalID != identity.PrincipalID ||
		identity.CredentialKind != CredentialBrowserSession {
		return result, ErrRepositoryAuthentication
	}
	scope := identity.Scope
	raw, err := r.database.QueryJSON(ctx, advisorySourceLinkReviewSQL, scope.OrganizationID().String(), scope.WorkspaceID().String(),
		scope.EnvironmentID().String(), identity.PrincipalID.String(), workload, repository, version, key, input.BasisDigest, input.Reason)
	if err != nil {
		var denied *pgconn.PgError
		if errors.As(err, &denied) && denied.Code == "42501" && denied.Message == "source link targets unavailable" {
			return result, ErrRepositoryAuthorization
		}
		return result, riskProviderError(err)
	}
	if string(raw) == `"conflict"` {
		return result, ErrRepositoryConflict
	}
	if decodeStrictRisk(raw, &result) != nil || !result.valid(workload) || result.Kind != "human_source_association" ||
		result.RepositoryID != repository || result.ReviewerID != identity.PrincipalID.String() ||
		result.BasisDigest != input.BasisDigest || result.Reason != input.Reason {
		return advisorySourceLink{}, ErrRepositoryUnavailable
	}
	return result, nil
}

func advisorySourceLinkStatementAllowed(g RequestAuthorization, args []any) bool {
	workload, workloadOK := args[4].(string)
	repository, repositoryOK := args[5].(string)
	return workloadOK && repositoryOK && validProductID(workload) && validProductID(repository) &&
		repository == g.PathParameters["repositoryId"] && authorizationNativeTargetAllowed(g, "tool", repository) &&
		(authorizationNativeTargetAllowed(g, "runtime", workload) || authorizationNativeTargetAllowed(g, "asset", workload))
}

func (r *PostgresAuthorizationResolver) advisorySourceLinkTargets(ctx context.Context, identity RequestIdentity, route RoutedOperation) (AuthorizationTargets, error) {
	workload, repository := route.PathParameters["workloadId"], route.PathParameters["repositoryId"]
	if !validProductID(workload) || !validProductID(repository) {
		return AuthorizationTargets{}, authorization.ErrInvalid
	}
	var targets []AuthorizationTarget
	for _, object := range []struct{ kind, id string }{{"runtime", workload}, {"asset", workload}, {"tool", repository}} {
		part, err := resolveAuthorizationDatabase(ctx, r.database, identity, route, authorizationOperationTarget{Mode: "object", Kind: object.kind}, object.id)
		if err != nil || !part.Complete {
			return AuthorizationTargets{}, authorization.ErrUnavailable
		}
		targets = append(targets, part.Targets...)
	}
	if len(targets) != 2 || targets[0].Kind == "tool" || targets[1].Kind != "tool" {
		return AuthorizationTargets{}, authorization.ErrInvalid
	}
	return AuthorizationTargets{Complete: true, Targets: targets}, nil
}

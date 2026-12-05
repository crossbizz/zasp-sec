package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/producttelemetry"
)

const currentGitHubRepositoriesSQL = `SELECT zasp_authorization80.github_repository_assessments($1,$2,$3,$4)`
const currentGitHubAssessmentRequestSQL = `SELECT zasp_authorization80.github_repository_request($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`

var githubAssessmentRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)

type GitHubRepositoryAssessmentRequest struct {
	Enabled      *bool   `json:"scan_enabled"`
	Revision     *string `json:"revision,omitempty"`
	LockfilePath *string `json:"lockfile_path,omitempty"`
	Owner        *string `json:"owner,omitempty"`
}

func (input GitHubRepositoryAssessmentRequest) valid() bool {
	if input.Enabled == nil {
		return false
	}
	if !*input.Enabled {
		return input.Revision == nil && input.LockfilePath == nil && input.Owner == nil
	}
	return input.Revision != nil && input.LockfilePath != nil && githubAssessmentRevision.MatchString(*input.Revision) &&
		validGitHubAssessmentLockfile(*input.LockfilePath) && (input.Owner == nil || validSecurityAgentText(*input.Owner, 128))
}

func validGitHubAssessmentLockfile(lockfile string) bool {
	return validSecurityAgentText(lockfile, 512) && !strings.Contains(lockfile, "\\") && !strings.HasPrefix(lockfile, "/") &&
		path.Clean(lockfile) == lockfile && !strings.HasPrefix(lockfile, "../") && path.Base(lockfile) == "package-lock.json"
}

func (resolver *PostgresAuthorizationResolver) githubRepositoryTargets(ctx context.Context, identity RequestIdentity, route RoutedOperation) (AuthorizationTargets, error) {
	integrationID := route.PathParameters["id"]
	if !validProductID(integrationID) {
		return AuthorizationTargets{}, authorization.ErrInvalid
	}
	integration, err := resolveAuthorizationDatabase(ctx, resolver.database, identity, route, authorizationOperationTarget{Mode: "object", Kind: "integration"}, integrationID)
	if err != nil || !integration.Complete || len(integration.Targets) != 1 {
		return AuthorizationTargets{}, authorization.ErrUnavailable
	}
	list := route.OperationID == "listGitHubRepositories"
	mode, id := "collection", ""
	if !list {
		mode, id = "object", route.PathParameters["repositoryId"]
		if !validProductID(id) {
			return AuthorizationTargets{}, authorization.ErrInvalid
		}
	}
	repositories, err := resolveAuthorizationDatabase(ctx, resolver.database, identity, route, authorizationOperationTarget{Mode: mode, Kind: "tool"}, id)
	if err != nil || !repositories.Complete {
		return AuthorizationTargets{}, authorization.ErrUnavailable
	}
	if !list && len(repositories.Targets) != 1 {
		return AuthorizationTargets{}, authorization.ErrInvalid
	}
	return AuthorizationTargets{Complete: true, Collection: list, Targets: append(integration.Targets, repositories.Targets...)}, nil
}

func (repository *DiscoveryRepository) ListGitHubRepositories(ctx context.Context, scope domain.Scope, integration string) (json.RawMessage, error) {
	if !validDiscoveryPublicRepository(repository, ctx) || scope.Validate() != nil || !validProductID(integration) {
		return nil, ErrRepositoryOperation
	}
	payload, err := repository.database.QueryJSON(ctx, currentGitHubRepositoriesSQL, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), integration)
	if err != nil {
		return nil, discoveryProviderError(err)
	}
	var source struct {
		Items      []map[string]json.RawMessage `json:"items"`
		Onboarding *struct {
			From        time.Time                             `json:"from"`
			Until       time.Time                             `json:"until"`
			Attempts    []producttelemetry.GitHubSetupAttempt `json:"attempts"`
			Assessments []producttelemetry.GitHubBaselineScan `json:"assessments"`
		} `json:"onboarding_sources"`
	}
	if decodeStrictDiscovery(payload, &source) != nil || source.Items == nil || len(source.Items) > 1000 {
		return nil, ErrRepositoryUnavailable
	}
	for _, item := range source.Items {
		if item == nil {
			return nil, ErrRepositoryUnavailable
		}
		// Retain the exact stored path only when the same selector is still valid for a new request.
		if stored, exists := item["lockfile_path"]; exists {
			var lockfile string
			if json.Unmarshal(stored, &lockfile) != nil || !validGitHubAssessmentLockfile(lockfile) {
				delete(item, "lockfile_path")
			}
		}
	}
	result := map[string]any{"items": source.Items}
	if cohort := source.Onboarding; cohort != nil && cohort.Attempts != nil && cohort.Assessments != nil {
		onboarding, err := producttelemetry.SummarizeGitHubOnboarding(cohort.From, cohort.Until, cohort.Attempts, cohort.Assessments)
		if err == nil {
			result["onboarding"] = onboarding
		}
	}
	return json.Marshal(result)
}

func (repository *DiscoveryRepository) RequestGitHubRepositoryAssessment(ctx context.Context, identity RequestIdentity, integration, repoID, idem string, input GitHubRepositoryAssessmentRequest) (json.RawMessage, error) {
	if !validDiscoveryPublicRepository(repository, ctx) || identity.Scope.Validate() != nil || identity.PrincipalID.IsZero() || !validProductID(integration) || !validProductID(repoID) || !validPublicIdempotency(idem) || !input.valid() {
		return nil, ErrRepositoryOperation
	}
	scope, actor := identity.Scope, identity.PrincipalID.String()
	job := connectorDeterministicID(scope, actor, integration, repoID, idem, "github-assessment")
	payload, err := repository.database.QueryJSON(ctx, currentGitHubAssessmentRequestSQL, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), actor, integration, repoID, job, *input.Enabled, input.Revision, input.LockfilePath, input.Owner)
	if err != nil {
		return nil, discoveryProviderError(err)
	}
	switch string(payload) {
	case "null":
		return nil, ErrRepositoryNotFound
	case `"conflict"`:
		return nil, ErrRepositoryConflict
	case `"unavailable"`:
		return nil, ErrRepositoryUnavailable
	}
	var result struct {
		ID           string `json:"id"`
		RepositoryID string `json:"repository_id"`
		Status       string `json:"status"`
		Revision     string `json:"revision"`
	}
	if decodeStrictDiscovery(payload, &result) != nil || result.RepositoryID != repoID || *input.Enabled && (result.ID != job || result.Revision != *input.Revision || !stringIn(result.Status, "queued", "running", "complete", "partial", "unknown")) ||
		!*input.Enabled && (result.ID != "" || result.Status != "disabled" || result.Revision != "") {
		return nil, ErrRepositoryUnavailable
	}
	return payload, nil
}

type gitHubAssessmentAuthority interface {
	ListGitHubRepositories(context.Context, domain.Scope, string) (json.RawMessage, error)
	RequestGitHubRepositoryAssessment(context.Context, RequestIdentity, string, string, string, GitHubRepositoryAssessmentRequest) (json.RawMessage, error)
}

func (handler *discoveryPublicHTTPHandler) serveGitHubAssessment(writer http.ResponseWriter, request *http.Request, identity RequestIdentity, routed RoutedOperation, integration string) {
	repository, ok := handler.repository.(gitHubAssessmentAuthority)
	if !ok {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	var body json.RawMessage
	var err error
	switch routed.OperationID {
	case "listGitHubRepositories":
		if request.Method != http.MethodGet || request.URL.RawQuery != "" {
			writeProductionError(writer, request, ErrRepositoryOperation)
			return
		}
		body, err = repository.ListGitHubRepositories(request.Context(), identity.Scope, integration)
	case "requestGitHubRepositoryAssessment":
		var input GitHubRepositoryAssessmentRequest
		repoID, idem := routed.PathParameters["repositoryId"], request.Header.Get("Idempotency-Key")
		if request.Method != http.MethodPost || request.URL.RawQuery != "" || !validProductID(repoID) || !validPublicIdempotency(idem) || decodeProductionJSON(request, &input) != nil || !input.valid() {
			writeProductionError(writer, request, ErrRepositoryOperation)
			return
		}
		body, err = repository.RequestGitHubRepositoryAssessment(request.Context(), identity, integration, repoID, idem, input)
	}
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	writeProductionResponse(writer, request, http.StatusOK, body, nil)
}

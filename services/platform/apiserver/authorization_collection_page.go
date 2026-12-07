package apiserver

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const postgresAgentPageTargetsSQL = `SELECT zasp_authorization80.agent_page_targets($1,$2,$3,NULLIF($4,''),$5)`
const postgresFindingPageTargetsSQL = `SELECT zasp_authorization80.finding_page_targets($1,$2,$3,NULLIF($4,''),$5)`

var errFindingPageNeedsFullProof = errors.New("finding page needs an occurrence proof")

type collectionPageAuthorizationKey struct{}

type collectionPageAuthorization struct {
	kind  string
	query func(context.Context, RequestAuthorization) (string, int, error)
}

type collectionPageResolver interface {
	resolveCollectionPage(context.Context, domain.Scope, string, string, int) ([]AuthorizationTarget, error)
}

func withCollectionPageAuthorization(ctx context.Context, request *http.Request, operation string, handler http.Handler) context.Context {
	var page collectionPageAuthorization
	switch handler := handler.(type) {
	case *inventoryHTTPHandler:
		if operation != "listAgents" {
			return ctx
		}
		page = collectionPageAuthorization{kind: "agent", query: func(ctx context.Context, grant RequestAuthorization) (string, int, error) {
			bound := *handler
			bound.signingKey = authorizationCursorKey(context.WithValue(ctx, requestAuthorizationContextKey{}, grant), handler.signingKey)
			after, limit, valid := bound.pageQuery(request, grant.Identity.Scope, operation, InventoryKindAgent, "")
			if !valid {
				if request.URL.Query().Get("cursor") != "" {
					return "", 0, ErrRepositoryNotFound
				}
				return "", 0, ErrRepositoryOperation
			}
			return after, limit, nil
		}}
	case *riskHTTPHandler:
		query := request.URL.Query()
		if operation != "listFindings" || query.Has("view") || query.Has("risk_exceptions") {
			return ctx
		}
		page = collectionPageAuthorization{kind: "finding", query: func(ctx context.Context, grant RequestAuthorization) (string, int, error) {
			bound := *handler
			bound.signingKey = authorizationCursorKey(context.WithValue(ctx, requestAuthorizationContextKey{}, grant), handler.signingKey)
			_, after, limit, valid := bound.riskPageQuery(request, grant.Identity.Scope, operation)
			if !valid {
				if query.Has("cursor") {
					return "", 0, ErrRepositoryNotFound
				}
				return "", 0, ErrRepositoryOperation
			}
			return after, limit, nil
		}}
	default:
		return ctx
	}
	return context.WithValue(ctx, collectionPageAuthorizationKey{}, page)
}

func (a *OpenFGAAuthorizer) authorizeCollectionPage(ctx context.Context, identity RequestIdentity, credential CredentialBinding, route RoutedOperation, permissions []string, page collectionPageAuthorization, resolver collectionPageResolver) (RequestAuthorization, error) {
	revision, err := authorization.CurrentRevision(ctx, a.Reader, identity.Scope.OrganizationID().String(), a.StoreID, a.ModelID)
	if err != nil {
		return RequestAuthorization{}, err
	}
	grant := RequestAuthorization{OperationID: route.OperationID, Identity: identity, Credential: credential, Revision: revision, Collection: true, PathParameters: map[string]string{}, boundedFindingPage: page.kind == "finding"}
	after, limit, err := page.query(ctx, grant)
	if err != nil {
		return RequestAuthorization{}, err
	}
	// A visible lookahead preserves the existing page contract. Continue across
	// denied candidates without placing their identifiers in the browser cursor.
	const maxCandidates = 10000
	for len(grant.Allowed) <= limit {
		batchSize := min(maxCandidates-len(grant.Targets)+1, max(32, limit+1))
		targets, err := resolver.resolveCollectionPage(ctx, identity.Scope, page.kind, after, batchSize)
		if err != nil {
			if len(grant.Targets) > 0 && errors.Is(err, errFindingPageNeedsFullProof) {
				return RequestAuthorization{}, authorization.ErrConflict
			}
			return RequestAuthorization{}, err
		}
		if len(targets) > batchSize || len(grant.Targets)+len(targets) > maxCandidates {
			return RequestAuthorization{}, authorization.ErrUnavailable
		}
		for _, target := range targets {
			if target.Scope != identity.Scope || target.Kind != page.kind || target.Auxiliary || target.ID <= after || target.SourceID != target.ID {
				return RequestAuthorization{}, authorization.ErrInvalid
			}
			after = target.ID
		}
		checks, usedBatch, err := batchCollectionTargets(ctx, a.Checker, grant, permissions, targets)
		if err != nil {
			return RequestAuthorization{}, err
		}
		for index, target := range targets {
			var decisions []authorization.CheckedDecision
			if usedBatch {
				decisions = checks[index].decisions
			} else {
				decisions, err = checkCollectionTarget(ctx, a.Checker, revision, targetCheckRequests(identity, target, permissions))
				if err != nil {
					return RequestAuthorization{}, err
				}
			}
			grant.Targets = append(grant.Targets, target)
			grant.Decisions = append(grant.Decisions, decisions...)
			allowed := true
			for _, decision := range decisions {
				allowed = allowed && decision.Decision.Allowed
			}
			if allowed {
				grant.Allowed = append(grant.Allowed, target)
				if len(grant.Allowed) > limit {
					break
				}
			}
		}
		if len(targets) < batchSize {
			break
		}
	}
	current, err := a.Reader.Revision(ctx, revision.OrganizationID)
	if err != nil || ctx.Err() != nil {
		return RequestAuthorization{}, authorization.ErrUnavailable
	}
	if current != revision {
		return RequestAuthorization{}, authorization.ErrConflict
	}
	return attestAuthorization(grant, a.AttestationKey, time.Now().UTC())
}

func (r *PostgresAuthorizationResolver) resolveCollectionPage(ctx context.Context, scope domain.Scope, kind, after string, limit int) ([]AuthorizationTarget, error) {
	if r == nil || r.database == nil {
		return nil, authorization.ErrUnavailable
	}
	database := r.database
	database.mu.RLock()
	defer database.mu.RUnlock()
	if database.closed || nilInterface(database.driver) {
		return nil, authorization.ErrUnavailable
	}
	statement := postgresAgentPageTargetsSQL
	if kind == "finding" {
		statement = postgresFindingPageTargetsSQL
	}
	var payload []byte
	if err := database.driver.QueryRow(ctx, statement, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), after, limit).Scan(&payload); err != nil {
		return nil, classifyPostgresError(err)
	}
	if kind == "finding" && string(payload) == "null" {
		return nil, errFindingPageNeedsFullProof
	}
	var rows []struct {
		Organization string `json:"organization_id"`
		Workspace    string `json:"workspace_id"`
		Environment  string `json:"environment_id"`
		Kind         string `json:"kind"`
		ID           string `json:"id"`
		Version      int64  `json:"version"`
		SourceID     string `json:"source_id"`
	}
	if decodeStrictInventory(payload, &rows) != nil || rows == nil || len(rows) > limit {
		return nil, authorization.ErrUnavailable
	}
	targets := make([]AuthorizationTarget, 0, len(rows))
	for _, row := range rows {
		if row.Organization != scope.OrganizationID().String() || row.Workspace != scope.WorkspaceID().String() || row.Environment != scope.EnvironmentID().String() || row.Kind != kind || !validProductID(row.ID) || row.Version < 0 {
			return nil, authorization.ErrInvalid
		}
		targets = append(targets, AuthorizationTarget{Scope: scope, Kind: row.Kind, ID: row.ID, Version: row.Version, SourceID: row.SourceID})
	}
	return targets, nil
}

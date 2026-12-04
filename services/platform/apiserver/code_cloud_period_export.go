package apiserver

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	codeCloudPeriodExportsPath = "/api/v1/code-cloud/evidence-exports"
	createCodeCloudPeriodSQL   = `SELECT zasp_authorization80.create_code_cloud_period_export($1,$2,$3,$4,$5,$6,$7,$8)`
	getCodeCloudPeriodSQL      = `SELECT zasp_authorization80.get_code_cloud_period_export($1,$2,$3,$4,$5)`
)

type codeCloudPeriodInput struct {
	Start time.Time `json:"period_start"`
	End   time.Time `json:"period_end"`
}

func serveCodeCloudPeriodExport(db JSONDatabase, w http.ResponseWriter, r *http.Request, route RoutedOperation) {
	w.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(r)
	if !ok {
		writeProductionError(w, r, ErrRepositoryAuthentication)
		return
	}
	if identity.CredentialKind != CredentialBrowserSession || r.URL.RawQuery != "" {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	scope := identity.Scope
	o, ws, e, actor := scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), identity.PrincipalID.String()
	var data json.RawMessage
	var err error
	switch route.OperationID {
	case "createCodeCloudPeriodExport":
		if r.Method != http.MethodPost || !identity.FreshAuthenticated {
			writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
			return
		}
		keys := r.Header.Values("Idempotency-Key")
		var input codeCloudPeriodInput
		if len(keys) != 1 || !complianceIdempotencyKey.MatchString(keys[0]) || len(keys[0]) < 16 ||
			decodeProductionJSON(r, &input) != nil || input.Start.IsZero() || input.End.IsZero() ||
			!input.End.After(input.Start) || input.End.Sub(input.Start) > 366*24*time.Hour || input.End.After(time.Now()) {
			writeProductionError(w, r, ErrRepositoryOperation)
			return
		}
		id, idErr := domain.NewProductID()
		if idErr != nil {
			writeProductionError(w, r, ErrRepositoryUnavailable)
			return
		}
		data, err = db.QueryJSON(r.Context(), createCodeCloudPeriodSQL, o, ws, e, actor, id.String(), keys[0], input.Start.UTC(), input.End.UTC())
	case "getCodeCloudPeriodExport":
		id := route.PathParameters["id"]
		if r.Method != http.MethodGet || !validProductID(id) {
			writeProductionError(w, r, ErrRepositoryOperation)
			return
		}
		data, err = db.QueryJSON(r.Context(), getCodeCloudPeriodSQL, o, ws, e, actor, id)
	default:
		err = ErrRepositoryNotFound
	}
	if err != nil {
		writeWorkflowMutationError(w, r, err)
		return
	}
	switch string(data) {
	case "null":
		err = ErrRepositoryNotFound
	case `"conflict"`:
		err = ErrRepositoryConflict
	case `"capacity"`:
		writeProductionStatusError(w, r, http.StatusUnprocessableEntity, "export_limit_exceeded", "The period evidence export exceeded its limits", false)
		return
	default:
		var receipt struct {
			Schema string `json:"schema"`
			ID     string `json:"id"`
			Org    string `json:"organization_id"`
			Work   string `json:"workspace_id"`
			Env    string `json:"environment_id"`
			Actor  string `json:"export_actor"`
		}
		if len(data) > 3<<20 || json.Unmarshal(data, &receipt) != nil || receipt.Schema != "code-cloud-period.v1" ||
			!validProductID(receipt.ID) || receipt.Org != o || receipt.Work != ws || receipt.Env != e || receipt.Actor != actor ||
			(route.OperationID == "getCodeCloudPeriodExport" && receipt.ID != route.PathParameters["id"]) {
			err = ErrRepositoryUnavailable
		}
	}
	writeProductionResponse(w, r, http.StatusOK, data, err)
}

func init() {
	scope := func(g RequestAuthorization, _ []any) bool {
		return authorizationNativeTargetAllowed(g, "environment", g.Identity.Scope.EnvironmentID().String())
	}
	productStatementRules[createCodeCloudPeriodSQL] = productStatementRule{
		operations: []string{"createCodeCloudPeriodExport"}, arguments: 8, scope: 1, actor: 4, collection: true, browserOnly: true, fresh: true, check: scope,
	}
	productStatementRules[getCodeCloudPeriodSQL] = productStatementRule{
		operations: []string{"getCodeCloudPeriodExport"}, arguments: 5, scope: 1, actor: 4, object: 5, collection: true, browserOnly: true, check: scope,
	}
}

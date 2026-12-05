package apiserver

import (
	"context"
	"net/http"
	"net/url"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const findingExceptionPageSQL = `SELECT zasp_authorization80.finding_exception_page($1,$2,$3,NULLIF($4,''),$5)`

type findingExceptionPageRepository interface {
	listRiskExceptionPage(context.Context, domain.Scope, string, int) (RiskFindingPage, error)
}

func (handler *riskHTTPHandler) findingExceptionPage(writer http.ResponseWriter, request *http.Request, scope domain.Scope, query url.Values) {
	const cursorBinding = "listFindings/risk_exceptions"
	filter, ok := exactWorkflowQuery(request.URL.RawQuery, map[string]int{"cursor": 512, "limit": 3, "risk_exceptions": 4})
	limit, validLimit := workflowPageLimit(filter)
	if !ok || !validLimit || query.Get("risk_exceptions") != "true" {
		writeRiskCursorError(writer, request)
		return
	}
	afterID := ""
	if filter.Has("cursor") {
		afterID, ok = handler.decodeRiskCursor(filter.Get("cursor"), scope, cursorBinding, limit)
		if !ok {
			writeRiskCursorError(writer, request)
			return
		}
	}
	repository, ok := handler.repository.(findingExceptionPageRepository)
	if !ok {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	page, err := repository.listRiskExceptionPage(request.Context(), scope, afterID, limit)
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	handler.writeRiskPage(writer, request, scope, cursorBinding, limit, page.Items, page.NextID)
}

func (repository *PostgresRepository) listRiskExceptionPage(ctx context.Context, scope domain.Scope, afterID string, limit int) (RiskFindingPage, error) {
	if !validRiskPage(repository, ctx, scope, afterID, limit) {
		return RiskFindingPage{}, ErrRepositoryOperation
	}
	raw, err := repository.database.QueryJSON(ctx, findingExceptionPageSQL,
		scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), afterID, limit)
	page, err := decodeRiskFindingPage(raw, err, limit)
	if err != nil {
		return RiskFindingPage{}, err
	}
	prior := afterID
	for _, finding := range page.Items {
		if finding.Source != "code_cloud" || finding.ID <= prior || len(finding.Occurrences) == 0 {
			return RiskFindingPage{}, ErrRepositoryUnavailable
		}
		prior = finding.ID
		for _, occurrence := range finding.Occurrences {
			if occurrence.ExceptionRequest == nil || !validFindingException(occurrence.ExceptionRequest) {
				return RiskFindingPage{}, ErrRepositoryUnavailable
			}
		}
	}
	return page, nil
}

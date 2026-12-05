package apiserver

import (
	"context"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const advisoryInventorySQL = `SELECT zasp_authorization80.advisory_inventory($1,$2,$3,$4,NULLIF($5,''),$6)`

type advisoryInventoryQuery struct {
	Advisory, After string
	Limit           int
}

func (q advisoryInventoryQuery) valid() bool {
	return findingAdvisoryPattern.MatchString(q.Advisory) && (q.After == "" || validProductID(q.After)) && q.Limit >= 1 && q.Limit <= 100
}

type advisoryInventoryRow struct {
	WorkloadID   string                     `json:"workload_id"`
	WorkloadName string                     `json:"workload_name"`
	WorkloadKind string                     `json:"workload_kind"`
	Impact       string                     `json:"impact"`
	SourceLink   *advisorySourceLink        `json:"source_link,omitempty"`
	Evidence     *advisoryInventoryEvidence `json:"evidence,omitempty"`
}

type advisoryInventoryEvidence struct {
	FindingID            string    `json:"finding_id"`
	OccurrenceID         string    `json:"occurrence_id"`
	ContainerName        string    `json:"container_name"`
	Digest               string    `json:"digest"`
	Impact               string    `json:"impact"`
	DeploymentObservedAt time.Time `json:"deployment_observed_at"`
	AssessmentObservedAt time.Time `json:"assessment_observed_at"`
	FreshUntil           time.Time `json:"fresh_until"`
}

type advisoryInventoryPage struct {
	Items  []advisoryInventoryRow `json:"items"`
	NextID *string                `json:"next_id"`
}

func (page advisoryInventoryPage) valid(q advisoryInventoryQuery) bool {
	if page.Items == nil || len(page.Items) > q.Limit {
		return false
	}
	prior := q.After
	for _, row := range page.Items {
		if !validProductID(row.WorkloadID) || row.WorkloadID <= prior || !printableInventoryString(row.WorkloadName, 1, 256, false) ||
			!stringIn(row.WorkloadKind, "runtime", "asset") || !stringIn(row.Impact, "affected", "unknown") ||
			row.Impact == "affected" && row.Evidence == nil || row.SourceLink != nil && !row.SourceLink.valid(row.WorkloadID) {
			return false
		}
		prior = row.WorkloadID
		if e := row.Evidence; e != nil {
			expectedImpact := "assessed_without_match"
			if row.Impact == "affected" {
				expectedImpact = "affected"
			}
			if !validProductID(e.FindingID) || !validProductID(e.OccurrenceID) || !deploymentverification.ValidContainerName(e.ContainerName) ||
				e.Impact != expectedImpact || !assessmentDigest.MatchString(e.Digest) || e.DeploymentObservedAt.IsZero() || e.AssessmentObservedAt.IsZero() ||
				!e.FreshUntil.After(e.DeploymentObservedAt) || !e.FreshUntil.After(e.AssessmentObservedAt) {
				return false
			}
		}
	}
	return page.NextID == nil || len(page.Items) == q.Limit && *page.NextID == prior
}

type advisoryInventoryRepository interface {
	readAdvisoryInventory(context.Context, domain.Scope, advisoryInventoryQuery) (advisoryInventoryPage, error)
}

func (r *PostgresRepository) readAdvisoryInventory(ctx context.Context, scope domain.Scope, q advisoryInventoryQuery) (advisoryInventoryPage, error) {
	if r == nil || nilInterface(r.database) || ctx == nil || scope.Validate() != nil || !q.valid() {
		return advisoryInventoryPage{}, ErrRepositoryOperation
	}
	grant, ok := requestAuthorizationFromContext(ctx)
	if !ok || !grant.Collection || grant.OperationID != "listAdvisoryImpact" || grant.Identity.Scope != scope {
		return advisoryInventoryPage{}, ErrRepositoryAuthentication
	}
	data, err := r.database.QueryJSON(ctx, advisoryInventorySQL, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), q.Advisory, q.After, q.Limit)
	if err != nil {
		return advisoryInventoryPage{}, riskProviderError(err)
	}
	var page advisoryInventoryPage
	if decodeStrictRisk(data, &page) != nil || !page.valid(q) {
		return advisoryInventoryPage{}, ErrRepositoryUnavailable
	}
	return page, nil
}

func (handler *riskHTTPHandler) advisoryInventory(writer http.ResponseWriter, request *http.Request, identity RequestIdentity) {
	query, ok := exactWorkflowQuery(request.URL.RawQuery, map[string]int{"advisory": 64, "cursor": 512, "limit": 3})
	limit, validLimit := workflowPageLimit(query)
	q := advisoryInventoryQuery{Advisory: query.Get("advisory"), Limit: limit}
	if request.Method != http.MethodGet || !ok || !validLimit || !q.valid() {
		writeProductionError(writer, request, ErrRepositoryOperation)
		return
	}
	binding := "listAdvisoryImpact/" + q.Advisory
	if query.Has("cursor") {
		q.After, ok = handler.decodeRiskCursor(query.Get("cursor"), identity.Scope, binding, q.Limit)
		if !ok {
			writeRiskCursorError(writer, request)
			return
		}
	}
	repository, ok := handler.repository.(advisoryInventoryRepository)
	if !ok {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	page, err := repository.readAdvisoryInventory(request.Context(), identity.Scope, q)
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	var cursor *string
	if page.NextID != nil {
		value := handler.encodeRiskCursor(identity.Scope, binding, q.Limit, *page.NextID)
		cursor = &value
	}
	writer.Header().Set("Cache-Control", "no-store")
	writeJSONValue(writer, request, http.StatusOK, map[string]any{
		"advisory": q.Advisory, "items": page.Items, "page_info": map[string]any{"next_cursor": cursor, "has_more": cursor != nil},
	}, nil)
}

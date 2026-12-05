package apiserver

import (
	"context"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const currentApplicationInventorySQL = `SELECT zasp_code_cloud.application_inventory($1,$2,$3,$4,$5,$6)`

type applicationInventorySummary struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Owner      string    `json:"owner"`
	Version    int64     `json:"version"`
	UpdatedAt  time.Time `json:"updated_at"`
	AssetCount int       `json:"asset_count"`
}

type applicationInventoryMember struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	EvidenceID string    `json:"evidence_id"`
	ObservedAt time.Time `json:"observed_at"`
}

type applicationBuildLink struct {
	RepositoryID string `json:"repository_id"`
	Commit       string `json:"commit"`
	ImageDigest  string `json:"image_digest"`
	WorkloadID   string `json:"workload_id"`
	Receipt      string `json:"receipt"`
}

type applicationBuildLineage struct {
	Items    []applicationBuildLink `json:"items"`
	Complete bool                   `json:"complete"`
}

type applicationInventoryDetail struct {
	Application  applicationInventorySummary  `json:"application"`
	Members      []applicationInventoryMember `json:"members"`
	Complete     bool                         `json:"complete"`
	BuildLineage *applicationBuildLineage     `json:"build_lineage,omitempty"`
}

type applicationInventoryPage struct {
	Items  []applicationInventorySummary `json:"items"`
	NextID *string                       `json:"next_id"`
	Detail *applicationInventoryDetail   `json:"detail"`
}

type applicationInventoryRepository interface {
	readApplicationInventory(context.Context, domain.Scope, string, string, int) (applicationInventoryPage, error)
}

func (repository *PostgresInventoryRepository) readApplicationInventory(ctx context.Context, scope domain.Scope, id, after string, limit int) (applicationInventoryPage, error) {
	if repository == nil || nilInterface(repository.database) || ctx == nil || ctx.Err() != nil || scope.Validate() != nil {
		return applicationInventoryPage{}, ErrRepositoryOperation
	}
	grant, ok := requestAuthorizationFromContext(ctx)
	if !ok || !grant.Collection || grant.Identity.Scope != scope {
		return applicationInventoryPage{}, ErrRepositoryAuthentication
	}
	if !validApplicationInventoryRequest(grant, id, after, limit) {
		return applicationInventoryPage{}, ErrRepositoryOperation
	}
	payload, err := repository.database.QueryJSON(ctx, currentApplicationInventorySQL, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), id, after, limit)
	if err != nil {
		return applicationInventoryPage{}, inventoryProviderError(err)
	}
	var result applicationInventoryPage
	if decodeStrictInventory(payload, &result) != nil || !validApplicationInventoryPage(result, id, after, limit) {
		return applicationInventoryPage{}, ErrRepositoryUnavailable
	}
	return result, nil
}

func validApplicationInventoryRequest(grant RequestAuthorization, id, after string, limit int) bool {
	if limit < 1 || limit > 100 {
		return false
	}
	if grant.OperationID == "getApplication" {
		return validProductID(id) && id == grant.PathParameters["id"] && after == "" && limit == 1
	}
	return grant.OperationID == "listApplications" && id == "" && (after == "" || validProductID(after))
}

func validApplicationInventoryPage(page applicationInventoryPage, id, after string, limit int) bool {
	validSummary := func(summary applicationInventorySummary) bool {
		return validProductID(summary.ID) && printableInventoryString(summary.Name, 1, 256, false) &&
			printableInventoryString(summary.Owner, 0, 256, true) && summary.Version > 0 && !summary.UpdatedAt.IsZero() && summary.AssetCount >= 0
	}
	if id != "" {
		if page.Items == nil || len(page.Items) != 0 || page.NextID != nil {
			return false
		}
		detail := page.Detail
		if detail == nil {
			return true
		}
		if detail.Application.ID != id || !validSummary(detail.Application) || detail.Members == nil ||
			len(detail.Members) > 200 || detail.Application.AssetCount < len(detail.Members) ||
			detail.Complete != (detail.Application.AssetCount == len(detail.Members)) {
			return false
		}
		memberKinds := make(map[string]string, len(detail.Members))
		for _, member := range detail.Members {
			key := member.ID
			if memberKinds[key] != "" || !validProductID(member.ID) || !validProductID(member.EvidenceID) || member.ObservedAt.IsZero() ||
				!printableInventoryString(member.Name, 1, 256, false) || !stringIn(member.Kind, "repository", "workload", "image", "agent", "asset", "tool") {
				return false
			}
			memberKinds[key] = member.Kind
		}
		return validApplicationBuildLineage(detail, memberKinds)
	}
	if page.Items == nil || page.Detail != nil || len(page.Items) > limit {
		return false
	}
	prior := after
	for _, row := range page.Items {
		if !validSummary(row) || row.ID <= prior {
			return false
		}
		prior = row.ID
	}
	return page.NextID == nil || len(page.Items) == limit && *page.NextID == prior
}

func validApplicationBuildLineage(detail *applicationInventoryDetail, memberKinds map[string]string) bool {
	lineage := detail.BuildLineage
	if lineage == nil {
		return true
	}
	if lineage.Items == nil || len(lineage.Items) > 200 || (lineage.Complete && !detail.Complete) ||
		(!lineage.Complete && detail.Complete && len(lineage.Items) < 200) {
		return false
	}
	previous := ""
	for _, link := range lineage.Items {
		key := link.RepositoryID + link.Commit + link.ImageDigest + link.WorkloadID
		if key <= previous || !stringIn(memberKinds[link.RepositoryID], "repository", "tool") ||
			!stringIn(memberKinds[link.WorkloadID], "workload", "asset") || len(link.Commit) != 40 ||
			!assessmentRevision.MatchString(link.Commit) || !assessmentDigest.MatchString(link.ImageDigest) ||
			!assessmentDigest.MatchString(link.Receipt) {
			return false
		}
		previous = key
	}
	return true
}

func (handler *inventoryHTTPHandler) applications(writer http.ResponseWriter, request *http.Request, identity RequestIdentity, routed RoutedOperation) {
	repository, ok := handler.repository.(applicationInventoryRepository)
	if !ok {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	if routed.OperationID == "getApplication" {
		id := routed.PathParameters["id"]
		if request.Method != http.MethodGet || request.URL.RawQuery != "" || !validProductID(id) {
			writeProductionError(writer, request, ErrRepositoryOperation)
			return
		}
		page, err := repository.readApplicationInventory(request.Context(), identity.Scope, id, "", 1)
		if err == nil && page.Detail == nil {
			err = ErrRepositoryNotFound
		}
		writeJSONValue(writer, request, http.StatusOK, page.Detail, err)
		return
	}
	after, limit, ok := handler.pageQuery(request, identity.Scope, routed.OperationID, "application", "")
	if !ok {
		handler.writePageQueryError(writer, request)
		return
	}
	page, err := repository.readApplicationInventory(request.Context(), identity.Scope, "", after, limit)
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	next := ""
	if page.NextID != nil {
		next = *page.NextID
	}
	handler.writePage(writer, request, identity.Scope, routed.OperationID, "application", "", limit, page.Items, next)
}

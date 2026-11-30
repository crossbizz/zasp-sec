package apiserver

import (
	"context"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const relationshipGraphSQL = `SELECT zasp_authorization80.relationship_graph($1,$2,$3,$4,$5,NULLIF($6,''),NULLIF($7,''),$8)`

func init() {
	productStatementRules[relationshipGraphSQL] = productStatementRule{operations: []string{"getRelationshipGraph"}, arguments: 8, scope: 1, collection: true}
}

type relationshipGraphQuery struct {
	Root, Direction, State, After string
	Limit                         int
}

func (q relationshipGraphQuery) valid() bool {
	return validProductID(q.Root) && stringIn(q.Direction, "both", "incoming", "outgoing") &&
		stringIn(q.State, "", "present", "removed", "unknown") && (q.After == "" || validProductID(q.After)) && q.Limit >= 1 && q.Limit <= 100
}

type relationshipGraphPage struct {
	Items    []relationshipGraphEdge     `json:"items"`
	Total    int64                       `json:"total_count"`
	Coverage []relationshipGraphCoverage `json:"coverage"`
	NextID   *string                     `json:"next_id"`
}

type relationshipGraphEdge struct {
	Capabilities  []string                       `json:"capabilities,omitempty"`
	ID            string                         `json:"id"`
	FromID        string                         `json:"from_id"`
	ToID          string                         `json:"to_id"`
	From          RelationshipEnd                `json:"from"`
	To            RelationshipEnd                `json:"to"`
	Type          string                         `json:"type"`
	Provider      string                         `json:"provider"`
	IntegrationID string                         `json:"integration_id,omitempty"`
	RecordID      string                         `json:"record_id"`
	Scope         string                         `json:"authority_scope"`
	EvidenceKind  string                         `json:"evidence_kind"`
	Operation     string                         `json:"operation"`
	State         string                         `json:"state"`
	ObservedAt    *time.Time                     `json:"observed_at,omitempty"`
	CheckedAt     time.Time                      `json:"checked_at"`
	FreshUntil    *time.Time                     `json:"fresh_until,omitempty"`
	Coverage      string                         `json:"coverage"`
	History       []relationshipGraphObservation `json:"history"`
}

type relationshipGraphObservation struct {
	PriorState    string    `json:"prior_state,omitempty"`
	PriorRecordID string    `json:"prior_record_id,omitempty"`
	EvidenceKind  string    `json:"evidence_kind,omitempty"`
	GrantRecordID string    `json:"grant_record_id,omitempty"`
	Scope         string    `json:"authority_scope,omitempty"`
	State         string    `json:"state"`
	Change        string    `json:"change"`
	Coverage      string    `json:"coverage"`
	ObservedAt    time.Time `json:"observed_at"`
	RecordID      string    `json:"record_id"`
	Source        string    `json:"source"`
	Origin        string    `json:"origin,omitempty"`
	Generation    *int64    `json:"generation,omitempty"`
	SnapshotID    string    `json:"snapshot_id,omitempty"`
	SyncID        string    `json:"sync_id,omitempty"`
	RunID         string    `json:"run_id,omitempty"`
	ApprovalID    string    `json:"approval_id,omitempty"`
	Actor         string    `json:"actor,omitempty"`
}

type relationshipGraphCoverage struct {
	Capability    string    `json:"capability,omitempty"`
	Provider      string    `json:"provider"`
	IntegrationID string    `json:"integration_id,omitempty"`
	EntityID      string    `json:"entity_id"`
	Scope         string    `json:"authority_scope"`
	Coverage      string    `json:"coverage"`
	RecordID      string    `json:"record_id"`
	CheckedAt     time.Time `json:"checked_at"`
	SyncID        string    `json:"sync_id,omitempty"`
}

func (h *riskHTTPHandler) relationshipGraph(w http.ResponseWriter, r *http.Request, identity RequestIdentity) {
	query, ok := exactWorkflowQuery(r.URL.RawQuery, map[string]int{"root_id": 40, "direction": 8, "state": 7, "cursor": 512, "limit": 3})
	limit, validLimit := workflowPageLimit(query)
	q := relationshipGraphQuery{Root: query.Get("root_id"), Direction: query.Get("direction"), State: query.Get("state"), Limit: limit}
	if !query.Has("direction") {
		q.Direction = "both"
	}
	if r.Method != http.MethodGet || !ok || !validLimit || !q.valid() || (query.Has("state") && q.State == "") {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	// Bind a page to its root and filters as well as to the principal, current
	// authorization revision and tenant scope bound by the risk handler.
	binding := "getRelationshipGraph/" + q.Root + "/" + q.Direction + "/" + q.State
	if query.Has("cursor") {
		q.After, ok = h.decodeRiskCursor(query.Get("cursor"), identity.Scope, binding, limit)
		if !ok {
			writeProductionError(w, r, ErrRepositoryNotFound)
			return
		}
	}
	page, err := h.repository.ReadRelationshipGraph(r.Context(), identity.Scope, q)
	if err != nil {
		writeProductionError(w, r, err)
		return
	}
	var cursor *string
	if page.NextID != nil {
		v := h.encodeRiskCursor(identity.Scope, binding, limit, *page.NextID)
		cursor = &v
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSONValue(w, r, http.StatusOK, map[string]any{"items": page.Items, "total_count": page.Total, "coverage": page.Coverage, "page_info": map[string]any{"next_cursor": cursor, "has_more": cursor != nil}}, nil)
}

func (r *PostgresRepository) ReadRelationshipGraph(ctx context.Context, scope domain.Scope, q relationshipGraphQuery) (relationshipGraphPage, error) {
	if !validRiskRead(r, ctx, scope, q.Root) || !q.valid() {
		return relationshipGraphPage{}, ErrRepositoryOperation
	}
	payload, err := r.database.QueryJSON(ctx, relationshipGraphSQL, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), q.Root, q.Direction, q.State, q.After, q.Limit)
	if err != nil {
		return relationshipGraphPage{}, riskProviderError(err)
	}
	if len(payload) == 0 || string(payload) == "null" {
		return relationshipGraphPage{}, ErrRepositoryNotFound
	}
	var page relationshipGraphPage
	if decodeStrictRisk(payload, &page) != nil || !page.valid(q) {
		return relationshipGraphPage{}, ErrRepositoryUnavailable
	}
	return page, nil
}

func validGraphEnd(end RelationshipEnd) bool {
	return end.Name != "" && end.SourceKind != "" && end.Provider != "" && stringIn(string(end.Kind), "asset", "agent", "tool", "identity", "runtime")
}

func (p relationshipGraphPage) valid(q relationshipGraphQuery) bool {
	if p.Items == nil || p.Coverage == nil || len(p.Items) > q.Limit || p.Total < int64(len(p.Items)) {
		return false
	}
	previous := q.After
	for _, v := range p.Items {
		incident := v.FromID == q.Root && q.Direction != "incoming" || v.ToID == q.Root && q.Direction != "outgoing"
		if !incident || !validProductID(v.ID) || v.ID <= previous || !validProductID(v.FromID) || !validProductID(v.ToID) ||
			!validGraphEnd(v.From) || !validGraphEnd(v.To) || v.Type == "" || v.Provider == "" || v.RecordID == "" || v.Scope == "" ||
			!stringIn(v.State, "present", "removed", "unknown") || q.State != "" && v.State != q.State || v.EvidenceKind == "" ||
			v.CheckedAt.IsZero() || v.History == nil || len(v.History) > 25 || v.Coverage == "" {
			return false
		}
		previous = v.ID
		for _, h := range v.History {
			if !stringIn(h.State, "present", "removed", "unknown") || h.Change == "" || h.Coverage == "" || h.ObservedAt.IsZero() || h.RecordID == "" || h.Source == "" {
				return false
			}
		}
	}
	for _, v := range p.Coverage {
		if v.EntityID != q.Root || v.Scope == "" || v.Coverage == "" || v.Provider == "" || v.RecordID == "" || v.CheckedAt.IsZero() {
			return false
		}
	}
	return p.NextID == nil || len(p.Items) == q.Limit && *p.NextID == previous
}

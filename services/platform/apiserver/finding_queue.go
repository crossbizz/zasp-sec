package apiserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// Use the existing authorized database reader for every group in a single
// statement snapshot. The authorization resolver bounds the collection to
// 10,000 candidates before a query can start. The final page probe rechecks
// the signed read after aggregation and detects a truncated result.
const currentFindingQueueSQL = `WITH RECURSIVE pages(depth, body) AS (
 SELECT 1, zasp_authorization80.risk_page('finding',$1,$2,$3,NULL,100)
 UNION ALL
 SELECT depth+1, zasp_authorization80.risk_page('finding',$1,$2,$3,body->>'next_id',100)
 FROM pages WHERE body->>'next_id' IS NOT NULL AND depth<100
), snapshot AS MATERIALIZED (
 SELECT coalesce(jsonb_agg(item ORDER BY (item->>'id') COLLATE "C"),'[]'::jsonb) AS items,
        max(item->>'id') AS last_id
 FROM pages CROSS JOIN LATERAL jsonb_array_elements(body->'items') AS entries(item)
) SELECT jsonb_build_object('items',items,'complete',
 NOT EXISTS(SELECT 1 FROM pages WHERE depth=100 AND body->>'next_id' IS NOT NULL)
 AND (zasp_authorization80.risk_page('finding',$1,$2,$3,coalesce(last_id,'pid_ffffffff-ffff-4fff-bfff-ffffffffffff'),1)->'items')='[]'::jsonb)
 FROM snapshot`

const (
	findingRuleVersion = "code-cloud-v1"
	findingPrioritized = "prioritized"
	findingContext     = "awaiting_context"
	findingSuppressed  = "fully_suppressed"
	findingVerified    = "verified"
)

type findingRefinement struct {
	Bucket      string `json:"bucket"`
	Reason      string `json:"reason"`
	RuleVersion string `json:"rule_version"`
	Confidence  string `json:"confidence"`
	Coverage    string `json:"coverage"`
}

type findingOccurrence struct {
	ID               string                   `json:"id"`
	Surface          string                   `json:"surface"`
	Location         string                   `json:"location"`
	FirstSeen        time.Time                `json:"first_seen"`
	LastSeen         time.Time                `json:"last_seen"`
	Severity         string                   `json:"severity"`
	OriginalSeverity string                   `json:"original_severity,omitempty"`
	Disposition      string                   `json:"disposition"`
	EvidenceIDs      []string                 `json:"evidence_ids"`
	Revision         string                   `json:"revision,omitempty"`
	RuleVersion      string                   `json:"rule_version,omitempty"`
	ExpiresAt        *time.Time               `json:"expires_at,omitempty"`
	VerifiedAt       *time.Time               `json:"verified_at,omitempty"`
	ExceptionRequest *findingExceptionRequest `json:"exception_request,omitempty"`
}

type findingQueueFilter struct {
	View, Queue, Search, Team, Application, Type, Surface, Priority string
	Advisory                                                        string `json:",omitempty"`
	Recent, VerifiedRecent                                          bool
}

var findingAdvisoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

type findingQueueSummary struct {
	TotalGroups         int       `json:"total_groups"`
	PrioritizedGroups   int       `json:"prioritized_groups"`
	AwaitingContext     int       `json:"awaiting_context_groups"`
	FullySuppressed     int       `json:"fully_suppressed_groups"`
	VerifiedGroups      int       `json:"verified_groups"`
	OpenGroups          int       `json:"open_groups"`
	AutoIgnoredGroups   int       `json:"auto_ignored_groups"`
	NewGroups           int       `json:"new_groups"`
	RecentlyVerified    int       `json:"recently_verified_groups"`
	FilteredGroups      int       `json:"filtered_groups"`
	FilteredOccurrences int       `json:"filtered_occurrences"`
	WindowStart         time.Time `json:"window_start"`
	WindowEnd           time.Time `json:"window_end"`
	Timezone            string    `json:"timezone"`
}

type findingQueueRepository interface {
	ReadFindingQueue(context.Context, domain.Scope) ([]RiskFinding, error)
}

func (repository *PostgresRepository) ReadFindingQueue(ctx context.Context, scope domain.Scope) ([]RiskFinding, error) {
	if ctx == nil {
		return nil, ErrRepositoryOperation
	}
	grant, ok := requestAuthorizationFromContext(ctx)
	if repository == nil || nilInterface(repository.database) || !ok || !grant.Collection || grant.OperationID != "listFindings" || grant.Identity.Scope != scope || scope.Validate() != nil {
		return nil, ErrRepositoryAuthentication
	}
	payload, err := repository.database.QueryJSON(ctx, currentFindingQueueSQL, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String())
	if err != nil {
		return nil, riskProviderError(err)
	}
	var snapshot struct {
		Items    []RiskFinding `json:"items"`
		Complete bool          `json:"complete"`
	}
	if decodeStrictRisk(payload, &snapshot) != nil || snapshot.Items == nil || !snapshot.Complete || len(snapshot.Items) > 10000 {
		return nil, ErrRepositoryUnavailable
	}
	lastID := ""
	for i := range snapshot.Items {
		finding := &snapshot.Items[i]
		if finding.ID <= lastID || !validRiskFinding(*finding) {
			return nil, ErrRepositoryUnavailable
		}
		lastID = finding.ID
		normalizeRiskFinding(finding)
	}
	return snapshot.Items, nil
}

func (handler *riskHTTPHandler) findingQueue(writer http.ResponseWriter, request *http.Request, scope domain.Scope, operation string, query url.Values) {
	filter, ok := parseFindingQueueFilter(query)
	limit, validLimit := workflowPageLimit(query)
	if !ok || !validLimit {
		writeRiskCursorError(writer, request)
		return
	}
	// UTC is the product reporting time zone until a workspace time zone is
	// stored. Include the current date and six previous calendar days.
	now := handler.now().UTC()
	date := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	filterJSON, _ := json.Marshal(filter)
	filterDigest := sha256.Sum256(filterJSON)
	cursorOperation := operation + "/" + date.Format(time.DateOnly) + "/" + hex.EncodeToString(filterDigest[:])
	afterID := ""
	if query.Has("cursor") {
		afterID, ok = handler.decodeRiskCursor(query.Get("cursor"), scope, cursorOperation, limit)
		if !ok {
			writeRiskCursorError(writer, request)
			return
		}
	}
	repository, ok := handler.repository.(findingQueueRepository)
	if !ok {
		writeProductionError(writer, request, ErrRepositoryUnavailable)
		return
	}
	findings, err := repository.ReadFindingQueue(request.Context(), scope)
	if err != nil {
		writeProductionError(writer, request, err)
		return
	}
	items, summary, nextID := buildFindingQueue(findings, filter, now, date, afterID, limit)
	var cursor *string
	if nextID != "" {
		next := handler.encodeRiskCursor(scope, cursorOperation, limit, nextID)
		cursor = &next
	}
	writeJSONValue(writer, request, http.StatusOK, map[string]any{
		"items": items, "summary": summary, "page_info": map[string]any{"next_cursor": cursor, "has_more": cursor != nil},
	}, nil)
}

func parseFindingQueueFilter(query url.Values) (findingQueueFilter, bool) {
	filter := findingQueueFilter{
		View: query.Get("view"), Queue: query.Get("queue"), Search: query.Get("q"), Team: query.Get("team"),
		Application: query.Get("application"), Type: query.Get("type"), Surface: query.Get("surface"), Priority: query.Get("priority"),
		Advisory: query.Get("advisory"),
		Recent:   query.Get("recent") == "true", VerifiedRecent: query.Get("verified_recent") == "true",
	}
	if !stringIn(filter.View, "all", "refined") || !stringIn(filter.Queue, "", "open", "auto_ignored", findingVerified, findingContext, findingSuppressed, findingPrioritized) ||
		!stringIn(filter.Type, "", "code", "dependencies", "containers", "cloud", "ai_tools") ||
		!stringIn(filter.Surface, "", "repository", "image", "runtime", "cloud", "ci", "external", "agent") ||
		!stringIn(filter.Priority, "", "critical", "high", "medium", "low") ||
		!stringIn(query.Get("recent"), "", "false", "true") || !stringIn(query.Get("verified_recent"), "", "false", "true") ||
		(filter.Advisory != "" && !findingAdvisoryPattern.MatchString(filter.Advisory)) {
		return findingQueueFilter{}, false
	}
	for _, value := range []string{filter.Search, filter.Team, filter.Application} {
		if strings.TrimSpace(value) != value || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return findingQueueFilter{}, false
		}
	}
	return filter, true
}

func buildFindingQueue(findings []RiskFinding, filter findingQueueFilter, now, date time.Time, afterID string, limit int) ([]RiskFinding, findingQueueSummary, string) {
	summary := findingQueueSummary{WindowStart: date.AddDate(0, 0, -6), WindowEnd: date.AddDate(0, 0, 1), Timezone: "UTC"}
	items := make([]RiskFinding, 0, limit+1)
	for _, finding := range findings {
		if filter.Surface != "" {
			finding.Occurrences = queueOccurrences(finding.Occurrences, findingQueueFilter{Surface: filter.Surface})
			if len(finding.Occurrences) == 0 {
				continue
			}
		}
		finding = describeFindingQueueGroup(finding, now)
		if !matchesFindingQueueScope(finding, filter) {
			continue
		}
		bucket := finding.Refinement.Bucket
		open := bucket == findingPrioritized || (bucket == findingContext && findingHasOpenWork(finding))
		ignored := slices.ContainsFunc(finding.Occurrences, func(o findingOccurrence) bool { return o.Disposition == "auto_ignored" })
		newGroup := findingInWindow(*finding.FirstSeen, summary)
		verifiedRecent := bucket == findingVerified && finding.VerifiedAt != nil && findingInWindow(*finding.VerifiedAt, summary)
		summary.countFinding(bucket, open, ignored, newGroup, verifiedRecent)

		if filter.View == "refined" && bucket != findingPrioritized || filter.Recent && !newGroup || filter.VerifiedRecent && !verifiedRecent {
			continue
		}
		if filter.Queue != "" && filter.Queue != bucket && !(filter.Queue == "open" && open) && !(filter.Queue == "auto_ignored" && ignored) {
			continue
		}
		finding.Occurrences = queueOccurrences(finding.Occurrences, filter)
		finding.ProductionVerification = scopedFindingVerification(finding.Occurrences, finding.ProductionVerification)
		summary.FilteredGroups++
		summary.FilteredOccurrences += len(finding.Occurrences)
		if finding.ID > afterID && len(items) <= limit {
			items = append(items, finding)
		}
	}
	if len(items) > limit {
		return items[:limit], summary, items[limit-1].ID
	}
	return items, summary, ""
}

func (summary *findingQueueSummary) countFinding(bucket string, open, ignored, newGroup, verifiedRecent bool) {
	summary.TotalGroups++
	switch bucket {
	case findingPrioritized:
		summary.PrioritizedGroups++
	case findingContext:
		summary.AwaitingContext++
	case findingSuppressed:
		summary.FullySuppressed++
	case findingVerified:
		summary.VerifiedGroups++
	}
	if open {
		summary.OpenGroups++
	}
	if ignored {
		summary.AutoIgnoredGroups++
	}
	if newGroup {
		summary.NewGroups++
	}
	if verifiedRecent {
		summary.RecentlyVerified++
	}
}

func findingInWindow(at time.Time, summary findingQueueSummary) bool {
	return !at.Before(summary.WindowStart) && at.Before(summary.WindowEnd)
}

func matchesFindingQueueScope(finding RiskFinding, filter findingQueueFilter) bool {
	if filter.Team != "" && !strings.EqualFold(filter.Team, finding.Owner) || filter.Application != "" && !strings.EqualFold(filter.Application, finding.Application) ||
		filter.Type != "" && filter.Type != finding.FindingType || filter.Priority != "" && filter.Priority != finding.Priority ||
		filter.Advisory != "" && (finding.FindingType != "dependencies" || !strings.EqualFold(finding.Rule, filter.Advisory)) {
		return false
	}
	if filter.Search == "" {
		return true
	}
	query := strings.ToLower(filter.Search)
	for _, value := range []string{finding.ID, finding.Title, finding.Rule, finding.Application, finding.Owner, finding.Location, finding.FindingType} {
		if strings.Contains(strings.ToLower(value), query) {
			return true
		}
	}
	return slices.ContainsFunc(finding.Occurrences, func(o findingOccurrence) bool { return strings.Contains(strings.ToLower(o.Location), query) })
}

func queueOccurrences(occurrences []findingOccurrence, filter findingQueueFilter) []findingOccurrence {
	visible := make([]findingOccurrence, 0, len(occurrences))
	for _, occurrence := range occurrences {
		if filter.Surface != "" && filter.Surface != occurrence.Surface || filter.View == "refined" && occurrenceSuppressed(occurrence) || filter.Queue == "auto_ignored" && occurrence.Disposition != "auto_ignored" {
			continue
		}
		visible = append(visible, occurrence)
	}
	return visible
}

func occurrenceSuppressed(occurrence findingOccurrence) bool {
	return stringIn(occurrence.Disposition, "auto_ignored", "accepted_exception")
}

func findingHasOpenWork(finding RiskFinding) bool {
	if len(finding.Occurrences) == 0 {
		finding.VerifiedAt = nil
		if finding.Refinement.Bucket == findingVerified || finding.Refinement.Bucket == findingSuppressed {
			finding.Refinement.Bucket = findingContext
			finding.Refinement.Reason = "Occurrence evidence is unavailable for the recorded decision."
		}
		return stringIn(finding.Status, "open", "under_review")
	}
	return slices.ContainsFunc(finding.Occurrences, func(o findingOccurrence) bool {
		return !occurrenceSuppressed(o) && (o.Disposition != "verified" || o.VerifiedAt == nil)
	})
}

func describeFindingQueueGroup(finding RiskFinding, now time.Time) RiskFinding {
	if finding.FirstSeen == nil {
		firstSeen := finding.CreatedAt
		finding.FirstSeen = &firstSeen
	}
	if finding.Priority == "" {
		finding.Priority = finding.Severity
	}
	if finding.FindingType == "" {
		if finding.Source == "prowler" {
			finding.FindingType = "cloud"
		} else {
			finding.FindingType = "ai_tools"
		}
	}
	finding.Occurrences = slices.Clone(finding.Occurrences)
	applyFindingVerification(&finding, now)
	for i := range finding.Occurrences {
		occurrence := &finding.Occurrences[i]
		if (occurrenceSuppressed(*occurrence) || occurrence.Disposition == "verified") && occurrence.ExpiresAt != nil && !now.Before(*occurrence.ExpiresAt) {
			occurrence.Disposition = "active"
		}
		if occurrence.Disposition == "verified" && (occurrence.VerifiedAt == nil || occurrence.VerifiedAt.After(now) || len(occurrence.EvidenceIDs) == 0) {
			occurrence.Disposition = "active"
		}
	}
	if finding.Refinement == nil {
		finding.Refinement = &findingRefinement{
			Bucket: findingContext, Reason: "Review the source finding and collect current evidence for prioritization.",
			RuleVersion: findingRuleVersion, Confidence: "unknown", Coverage: "unknown",
		}
		if (finding.Status == "open" || finding.Status == "under_review") && hasProjectedProductionContext(finding) {
			finding.Refinement.Bucket = findingPrioritized
			finding.Refinement.Reason = "Inventory evidence for this posture rule identifies production scope. Review the source before changing it."
			finding.Refinement.Confidence = "confirmed"
			finding.Refinement.Coverage = "inventory"
			if finding.Priority == "medium" || finding.Priority == "low" {
				finding.Priority = "high"
			}
		}
	} else {
		decision := *finding.Refinement
		finding.Refinement = &decision
	}
	if len(finding.Occurrences) == 0 {
		if finding.Status == "accepted" {
			finding.Refinement.Reason = "Risk acceptance is recorded on the historical finding. Occurrence scope is unavailable."
		}
		if finding.Status == "resolved" {
			finding.Refinement.Reason = "The historical finding was resolved. Production verification evidence is unavailable."
		}
		return finding
	}
	fullySuppressed := true
	fullyVerified := true
	var verifiedAt time.Time
	for _, occurrence := range finding.Occurrences {
		fullySuppressed = fullySuppressed && occurrenceSuppressed(occurrence)
		fullyVerified = fullyVerified && occurrence.Disposition == "verified" && occurrence.VerifiedAt != nil && !occurrence.VerifiedAt.After(now)
		if occurrence.VerifiedAt != nil && occurrence.VerifiedAt.After(verifiedAt) {
			verifiedAt = *occurrence.VerifiedAt
		}
	}
	switch {
	case fullyVerified:
		finding.VerifiedAt = &verifiedAt
		finding.Refinement.Bucket = findingVerified
		finding.Refinement.Reason = "All visible occurrences have production verification evidence."
	case fullySuppressed:
		finding.VerifiedAt = nil
		finding.Refinement.Bucket = findingSuppressed
		finding.Refinement.Reason = "All visible occurrences have an active disposition."
	case finding.Refinement.Bucket != findingPrioritized:
		finding.VerifiedAt = nil
		finding.Refinement.Bucket = findingContext
	default:
		finding.VerifiedAt = nil
	}
	return finding
}

func hasProjectedProductionContext(finding RiskFinding) bool {
	// These posture rules require a production-specific fact in the inventory
	// projection that produced the evidence. They confer triage priority only.
	return finding.Source == "posture" && finding.AgentID != "" && len(finding.EvidenceIDs) > 0 &&
		finding.ComplianceContext == "zasp-posture:"+finding.Rule &&
		stringIn(finding.Rule, "untrusted_production_write", "shell_credential", "no_runtime_coverage", "cicd_production_secret")
}

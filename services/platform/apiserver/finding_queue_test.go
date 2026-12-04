package apiserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type findingQueueFixtureRepository struct {
	riskRepositoryStub
	items []RiskFinding
	reads int
}

func (r *findingQueueFixtureRepository) ReadFindingQueue(_ context.Context, scope domain.Scope) ([]RiskFinding, error) {
	r.scope = scope
	r.reads++
	return r.items, nil
}

func findingQueueFixture() []RiskFinding {
	start := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	windowEnd := start.AddDate(0, 0, 7)
	dates := []time.Time{start.Add(-time.Nanosecond), start, start.AddDate(0, 0, 2), start.AddDate(0, 0, 5), windowEnd, start.AddDate(0, 0, 1), start.AddDate(0, 0, 3), start.AddDate(0, 0, -3)}
	findings := make([]RiskFinding, len(dates))
	for i, first := range dates {
		finding := fixtureRiskFinding()
		finding.ID = fmt.Sprintf("pid_10000000-0000-4000-8000-%012d", i+1)
		finding.CreatedAt, finding.UpdatedAt = first, first
		finding.Title = "Dependency update"
		finding.FindingType, finding.Owner, finding.Application = "dependencies", "Support", "Customer support"
		finding.Refinement = &findingRefinement{findingPrioritized, "Reviewed fix", findingRuleVersion, "reviewed", "source"}
		surfaces := []string{"repository", "image"}
		if i == 0 {
			surfaces = append(surfaces, "runtime")
		}
		for j, surface := range surfaces {
			lastSeen := first
			if i == 0 && j == 2 {
				// A recent sighting of an old group never moves its discovery clock.
				lastSeen = start.AddDate(0, 0, 4)
			}
			finding.Occurrences = append(finding.Occurrences, findingOccurrence{
				ID: fmt.Sprintf("pid_20000000-0000-4000-8000-%012d", 10*i+j+1), Surface: surface,
				Location: "support-api/package-lock.json", FirstSeen: lastSeen, LastSeen: lastSeen,
				Severity: "high", Disposition: "active", EvidenceIDs: []string{riskEvidence},
			})
		}
		findings[i] = finding
	}
	findings[5].Refinement = nil
	findings[6].Owner = "Billing"
	findings[6].FindingType = "code"
	expires := windowEnd
	for i := range findings[6].Occurrences {
		findings[6].Occurrences[i].Disposition = "auto_ignored"
		findings[6].Occurrences[i].ExpiresAt = &expires
	}
	verified := start.AddDate(0, 0, 2)
	for i := range findings[7].Occurrences {
		findings[7].Occurrences[i].Disposition = "verified"
		findings[7].Occurrences[i].VerifiedAt = &verified
	}
	return findings
}

func TestFindingQueueTF03ReconcilesSummaryDrilldownsAndWindows(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	fixture := findingQueueFixture()
	repository := &findingQueueFixtureRepository{items: fixture}
	clock := func() time.Time { return time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC) }
	handler, err := newRiskHTTPHandler(repository, []byte("0123456789abcdef0123456789abcdef"), clock, &findingTicketCreatorStub{})
	if err != nil {
		t.Fatal(err)
	}
	type queueResponse struct {
		Items    []RiskFinding       `json:"items"`
		Summary  findingQueueSummary `json:"summary"`
		PageInfo struct {
			NextCursor *string `json:"next_cursor"`
		} `json:"page_info"`
	}
	get := func(query string, status int) queueResponse {
		t.Helper()
		request := riskRequest(t, identity, "listFindings", http.MethodGet, "https://app.zasp.test/api/v1/findings?"+query, "")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != status {
			t.Fatalf("query %s status=%d want %d: %s", query, response.Code, status, response.Body)
		}
		var page queueResponse
		if status == http.StatusOK && json.Unmarshal(response.Body.Bytes(), &page) != nil {
			t.Fatal(response.Body)
		}
		return page
	}
	all := get("view=all", http.StatusOK)
	if all.Summary.TotalGroups != 8 || all.Summary.OpenGroups != 6 || all.Summary.PrioritizedGroups != 5 || all.Summary.AwaitingContext != 1 || all.Summary.FullySuppressed != 1 || all.Summary.VerifiedGroups != 1 || all.Summary.AutoIgnoredGroups != 1 || all.Summary.NewGroups != 5 || all.Summary.RecentlyVerified != 1 || all.Summary.FilteredOccurrences != 17 {
		t.Fatalf("summary = %+v", all.Summary)
	}
	if !all.Summary.WindowStart.Equal(fixture[1].CreatedAt) || !all.Summary.WindowEnd.Equal(fixture[4].CreatedAt) || all.Summary.Timezone != "UTC" {
		t.Fatalf("unexpected discovery window: %+v", all.Summary)
	}
	for _, tc := range []struct {
		query string
		ids   []int
		count int
	}{
		{"view=refined", []int{0, 1, 2, 3, 4}, 11},
		{"view=refined&recent=true", []int{1, 2, 3}, 6},
		{"view=all&recent=true", []int{1, 2, 3, 5, 6}, 10},
		{"view=all&queue=open", []int{0, 1, 2, 3, 4, 5}, 13},
		{"view=all&queue=auto_ignored", []int{6}, 2},
		{"view=all&queue=fully_suppressed", []int{6}, 2},
		{"view=all&queue=awaiting_context", []int{5}, 2},
		{"view=all&queue=prioritized", []int{0, 1, 2, 3, 4}, 11},
		{"view=all&queue=verified&verified_recent=true", []int{7}, 2},
		{"view=refined&recent=true&team=support&application=Customer+support&type=dependencies&q=package-lock&surface=image", []int{1, 2, 3}, 3},
	} {
		t.Run(tc.query, func(t *testing.T) {
			page := get(tc.query, http.StatusOK)
			expectedIDs := make([]string, 0, len(tc.ids))
			for _, index := range tc.ids {
				expectedIDs = append(expectedIDs, fixture[index].ID)
			}
			ids := make([]string, 0, len(page.Items))
			var occurrences int
			for _, finding := range page.Items {
				ids = append(ids, finding.ID)
				occurrences += len(finding.Occurrences)
			}
			if !slices.Equal(ids, expectedIDs) || page.Summary.FilteredGroups != len(ids) || page.Summary.FilteredOccurrences != occurrences || occurrences != tc.count {
				t.Fatalf("ids=%v occurrences=%d, summary=%+v", ids, occurrences, page.Summary)
			}
		})
	}
	page := get("view=refined&limit=2", http.StatusOK)
	if len(page.Items) != 2 || page.PageInfo.NextCursor == nil || page.Summary.FilteredGroups != 5 {
		t.Fatalf("first page %+v", page)
	}
	cursor := *page.PageInfo.NextCursor
	second := get("view=refined&limit=2&cursor="+cursor, http.StatusOK)
	if len(second.Items) != 2 || second.Items[0].ID != fixture[2].ID || second.Summary != page.Summary {
		t.Fatalf("second page %+v", second)
	}
	reads := repository.reads
	get("view=refined&recent=true&limit=2&cursor="+cursor, http.StatusNotFound)
	get("view=all&limit=2&cursor="+cursor, http.StatusNotFound)
	get("view=refined&view=all", http.StatusBadRequest)
	get("verified_recent=true", http.StatusBadRequest)
	if repository.reads != reads || repository.scope != identity.Scope {
		t.Fatalf("ignored invalid filters or scope: reads=%d want=%d", repository.reads, reads)
	}
}

func TestFindingQueueTF02ProductionPriorityPreservesOriginalAndNeverInfersSuppression(t *testing.T) {
	now := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
	finding := fixtureRiskFinding()
	finding.Severity = "medium"
	finding.Rule = "cicd_production_secret"
	finding.ComplianceContext = "zasp-posture:" + finding.Rule
	finding.AgentID = riskNodeOne
	priority := describeFindingQueueGroup(finding, now)
	if priority.Severity != "medium" || priority.Priority != "high" || priority.Refinement.Bucket != findingPrioritized || priority.Refinement.RuleVersion != findingRuleVersion || !strings.Contains(priority.Refinement.Reason, "production scope") {
		t.Fatalf("priority %+v", priority)
	}
	finding.ComplianceContext = ""
	unknown := describeFindingQueueGroup(finding, now)
	if unknown.Severity != "medium" || unknown.Priority != "medium" || unknown.Refinement.Bucket != findingContext || unknown.Refinement.Coverage != "unknown" {
		t.Fatalf("missing evidence inferred a disposition: %+v", unknown)
	}
	finding.Status = "resolved"
	closed := describeFindingQueueGroup(finding, now)
	if closed.Refinement.Bucket == findingVerified || closed.VerifiedAt != nil {
		t.Fatalf("historical resolution inferred verification: %+v", closed)
	}
	finding.Status, finding.AcceptanceReason = "accepted", "Historical exception"
	accepted := describeFindingQueueGroup(finding, now)
	if accepted.Refinement.Bucket == findingSuppressed || findingHasOpenWork(accepted) {
		t.Fatalf("historic acceptance inferred an occurrence decision or reopened the finding: %+v", accepted)
	}
}

func TestFindingQueueTF09UsesOnlyCollectionGrantInItsOwnScope(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	grant := RequestAuthorization{Identity: identity, OperationID: "listFindings", Collection: true}
	args := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String()}
	if !authorizationStatementAllowed(grant, currentFindingQueueSQL, args) {
		t.Fatal("authorized queue statement denied")
	}
	otherOperation := grant
	otherOperation.OperationID = "getFinding"
	nonCollection := grant
	nonCollection.Collection = false
	otherScope := slices.Clone(args)
	otherScope[2] = riskFindingID
	if authorizationStatementAllowed(otherOperation, currentFindingQueueSQL, args) || authorizationStatementAllowed(nonCollection, currentFindingQueueSQL, args) || authorizationStatementAllowed(grant, currentFindingQueueSQL, otherScope) {
		t.Fatal("queue statement crossed authorization boundary")
	}
}

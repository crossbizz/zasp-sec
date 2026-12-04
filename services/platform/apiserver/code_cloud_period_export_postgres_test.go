package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestTE03CodeCloudPeriodEvidenceSnapshot(t *testing.T) {
	b := startInstalledV2Baseline(t)
	caller := b.member("security_admin", "view", "view_compliance")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	hidden := b.id()
	baseChecker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == hidden {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return baseChecker.Check(ctx, request)
	})

	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	end := start.Add(24 * time.Hour)
	integration := b.id()
	repositories := []string{b.id(), b.id(), b.id(), b.id(), b.id()}
	b.seed(func() {
		b.exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,state) VALUES($1,$2,$3,$4,'github','v1','GitHub fixture','active')`, b.o, b.w, b.e, integration)
		for n, repository := range append(repositories, hidden) {
			b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'github_repository',$5,$6,$6,'tool','github')`, b.o, b.w, b.e, repository, fmt.Sprintf("Repository %d", n), start)
			if n >= 3 {
				continue
			}
			b.exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,enabled,selected_by) VALUES($1,$2,$3,$4,$5,true,$6)`, b.o, b.w, b.e, integration, repository, caller.identity.PrincipalID.String())
			b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,requested_at,finished_at,receipt)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'package-lock.json',$9,11,12,$10,'complete',$11,$12,'{}')`, b.o, b.w, b.e, integration, repository,
				b.id(), caller.identity.PrincipalID.String(), strings.Repeat("a", 40), b.id(), n+30, start, start.Add(time.Hour))
		}
	})
	handler := &discoveryWorkflowSurface{evidenceDB: b.product}
	request := fmt.Sprintf(`{"period_start":%q,"period_end":%q}`, start.Format(time.RFC3339), end.Format(time.RFC3339))
	capture := func() *httptest.ResponseRecorder {
		return b.serve(handler, caller, "createCodeCloudPeriodExport", http.MethodPost, codeCloudPeriodExportsPath, nil, request, map[string]string{"Idempotency-Key": "period-evidence-fixture"})
	}
	first := capture()
	var pack struct {
		ID             string            `json:"id"`
		EligibleAssets int               `json:"eligible_assets"`
		AssessedAssets int               `json:"assessed_assets"`
		UnknownAssets  int               `json:"unknown_assets"`
		Assets         []json.RawMessage `json:"assets"`
	}
	if first.Code != http.StatusOK || json.Unmarshal(first.Body.Bytes(), &pack) != nil || !validProductID(pack.ID) ||
		pack.EligibleAssets != 5 || pack.AssessedAssets != 3 || pack.UnknownAssets != 2 || len(pack.Assets) != 5 || strings.Contains(first.Body.String(), hidden) {
		t.Fatalf("snapshot did not reconcile scope and coverage: %d %s", first.Code, first.Body)
	}
	load := func() *httptest.ResponseRecorder {
		return b.serve(handler, caller, "getCodeCloudPeriodExport", http.MethodGet, codeCloudPeriodExportsPath+"/"+pack.ID, map[string]string{"id": pack.ID}, "", nil)
	}
	b.seed(func() {
		b.exec(`UPDATE zasp_inventory_entities SET display_name='Renamed after capture' WHERE (organization_id,workspace_id,environment_id,id)=($1,$2,$3,$4)`, b.o, b.w, b.e, repositories[0])
	})
	for _, repeated := range []*httptest.ResponseRecorder{capture(), load()} {
		if repeated.Code != http.StatusOK || !bytes.Equal(repeated.Body.Bytes(), first.Body.Bytes()) {
			t.Fatalf("retained pack changed after update: %d %s", repeated.Code, repeated.Body)
		}
	}
	hidden = repositories[0]
	if denied := load(); denied.Code != http.StatusNotFound || strings.Contains(denied.Body.String(), hidden) {
		t.Fatalf("revoked resource leaked from retained export: %d %s", denied.Code, denied.Body)
	}
}

func TestTE07CodeCloudSLAAndControlEvidenceAsOfPeriod(t *testing.T) {
	b := startInstalledV2Baseline(t)
	caller := b.member("security_admin", "view", "view_compliance")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Second)
	first, due := start.Add(-time.Hour), start.Add(4*time.Hour)
	reassigned, approved, expiry := start.Add(8*time.Hour), start.Add(12*time.Hour), start.Add(20*time.Hour)
	cutoff := start.Add(16 * time.Hour)
	finding, preHistoryFinding, occurrence, preHistoryOccurrence, evidence, unassessed := b.id(), b.id(), b.id(), b.id(), b.id(), b.id()
	b.seed(func() {
		b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'aws_ecr_image','Unassessed shared image',$5,$5,'asset','aws')`, b.o, b.w, b.e, unassessed, first)
		for n, pair := range [][2]string{{finding, occurrence}, {preHistoryFinding, preHistoryOccurrence}} {
			b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
VALUES($1,$2,$3,$4,'code_cloud','reported','Fixture finding','medium','open')`, b.o, b.w, b.e, pair[0])
			groupKey := fmt.Sprintf("period-sla-%d", n)
			b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,first_seen,owner)
VALUES($1,$2,$3,$4,$5,'dependencies','environment',$3,$6,'Current Team')`, b.o, b.w, b.e, pair[0], groupKey, first)
			b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,evidence_id,first_seen,last_seen,sla_due)
VALUES($1,$2,$3,$4,$5,$6,'environment',$3,'medium','medium','ci','fixture/package-lock.json',$7,$8,$8,$9)`, b.o, b.w, b.e, pair[1], pair[0], groupKey, evidence, first, due)
			b.exec(`INSERT INTO zasp_code_cloud.finding_membership_history(organization_id,workspace_id,environment_id,occurrence_id,finding_id,joined_at)
VALUES($1,$2,$3,$4,$5,$6)`, b.o, b.w, b.e, pair[1], pair[0], first)
		}
		b.exec(`INSERT INTO zasp_code_cloud.period_owner_history(organization_id,workspace_id,environment_id,finding_id,recorded_at,owner)
VALUES($1,$2,$3,$4,$5,'Support Platform'),($1,$2,$3,$4,$6,'Billing Platform')`, b.o, b.w, b.e, finding, first, reassigned)
		b.exec(`INSERT INTO zasp_code_cloud.period_occurrence_history(organization_id,workspace_id,environment_id,occurrence_id,recorded_at,evidence_id,disposition,expires_at)
VALUES($1,$2,$3,$4,$5,$6,'active',NULL),($1,$2,$3,$4,$7,$6,'accepted_exception',$8)`, b.o, b.w, b.e, occurrence, first, evidence, approved, expiry)
	})
	// These are real write-trigger events after the window. They must not be
	// backdated or change either of the as-of owner and disposition summaries.
	b.exec(`UPDATE zasp_code_cloud.finding_groups SET owner='Platform Operations' WHERE (organization_id,workspace_id,environment_id,finding_id)=($1,$2,$3,$4)`, b.o, b.w, b.e, finding)
	b.exec(`UPDATE zasp_code_cloud.finding_occurrences SET disposition='verified',verified_at=clock_timestamp() WHERE (organization_id,workspace_id,environment_id,occurrence_id)=($1,$2,$3,$4)`, b.o, b.w, b.e, occurrence)
	if count := b.text(`SELECT count(*)::text FROM zasp_code_cloud.period_owner_history WHERE finding_id=$1 AND owner='Platform Operations'`, finding); count != "1" {
		t.Fatalf("owner trigger did not preserve the new dated assignment: %q", count)
	}
	if count := b.text(`SELECT count(*)::text FROM zasp_code_cloud.period_occurrence_history WHERE occurrence_id=$1 AND disposition='verified'`, occurrence); count != "1" {
		t.Fatalf("occurrence trigger did not record verification: %q", count)
	}
	type slaState struct {
		Owner, Disposition string
		OwnerState         string    `json:"owner_state"`
		SLAState           string    `json:"sla_state"`
		DispositionAt      time.Time `json:"disposition_recorded_at"`
		ExceptionExpires   time.Time `json:"exception_expires_at"`
	}
	type slaTotal struct {
		Cutoff, Owner    string
		Overdue, Unknown int
		WithinSLA        int `json:"within_sla"`
		Exceptions       int `json:"scoped_exceptions"`
	}
	read := func(end time.Time, key string) (*httptest.ResponseRecorder, []slaTotal) {
		t.Helper()
		request := fmt.Sprintf(`{"period_start":%q,"period_end":%q}`, start.Format(time.RFC3339), end.Format(time.RFC3339))
		handler := &discoveryWorkflowSurface{evidenceDB: b.product}
		result := b.serve(handler, caller, "createCodeCloudPeriodExport", http.MethodPost, codeCloudPeriodExportsPath, nil, request, map[string]string{"Idempotency-Key": key})
		var payload struct {
			Totals      []slaTotal `json:"sla_by_owner"`
			Occurrences []struct {
				ID          string
				Due         time.Time `json:"sla_due"`
				Disposition string    `json:"disposition_at_capture"`
				Start       slaState  `json:"sla_at_start"`
				End         slaState  `json:"sla_at_end"`
				Changes     []struct {
					Owner      string
					RecordedAt time.Time `json:"recorded_at"`
				} `json:"owner_history"`
			}
			Control struct {
				ID   string    `json:"control_id"`
				AsOf time.Time `json:"as_of"`
			} `json:"control_review"`
			Assets []struct {
				ID     string
				Status string `json:"assessment_status"`
			}
		}
		if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &payload) != nil ||
			len(payload.Occurrences) != 2 || len(payload.Totals) != 4 || len(payload.Assets) != 1 ||
			payload.Assets[0].ID != unassessed || payload.Assets[0].Status != "unknown" ||
			payload.Control.ID != "soc2_security-findings" || !payload.Control.AsOf.Equal(end) {
			t.Fatalf("as-of report did not retain its scope and gap: %d %s", result.Code, result.Body)
		}
		for _, item := range payload.Occurrences {
			if item.ID == preHistoryOccurrence {
				if item.End.SLAState != "unknown" || item.End.OwnerState != "unknown" || item.End.Owner != "" {
					t.Fatalf("new owner leaked into historical gap: %+v", item)
				}
				continue
			}
			if item.ID != occurrence || !item.Due.Equal(due) || item.Disposition != "verified" ||
				item.Start.Owner != "Support Platform" || item.Start.SLAState != "within_sla" ||
				item.End.Owner != "Billing Platform" || item.End.SLAState != "overdue" || !item.End.DispositionAt.Equal(approved) ||
				len(item.Changes) != 1 || item.Changes[0].Owner != "Billing Platform" || !item.Changes[0].RecordedAt.Equal(reassigned) {
				t.Fatalf("reassignment or later disposition changed historical SLA: %+v", item)
			}
			if end.Before(expiry) && (item.End.Disposition != "accepted_exception" || !item.End.ExceptionExpires.Equal(expiry)) ||
				end.After(expiry) && (item.End.Disposition != "active" || !item.End.ExceptionExpires.IsZero()) {
				t.Fatalf("time-bounded exception did not match cutoff %s: %+v", end, item.End)
			}
		}
		return result, payload.Totals
	}
	firstRead, totals := read(cutoff, "sla-report-before-expiry")
	ended := map[string]slaTotal{}
	for _, total := range totals {
		ended[total.Cutoff+"/"+total.Owner] = total
	}
	if ended["start/Support Platform"].WithinSLA != 1 || ended["end/Billing Platform"].Overdue != 1 || ended["end/Billing Platform"].Exceptions != 1 || ended["end/"].Unknown != 1 {
		t.Fatalf("team counts did not match occurrence clocks: %+v", totals)
	}
	_, afterExpiry := read(expiry.Add(time.Hour), "sla-report-after-expiry")
	for _, total := range afterExpiry {
		if total.Exceptions != 0 {
			t.Fatalf("expired exception still contributed to the owner rollup: %+v", total)
		}
	}
	replay, _ := read(cutoff, "sla-report-before-expiry")
	if !bytes.Equal(firstRead.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("report replay changed the dated evidence")
	}
}

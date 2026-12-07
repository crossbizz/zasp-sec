package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestV8TF06TF07FindingDispositionOnInstalledBaseline(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	requester := b.member("security_engineer", "view", "manage_findings", "manage_workflows")
	reviewer := b.member("security_admin", "view", "manage_findings", "manage_workflows")
	approvalViewer := b.member("read_only_viewer", "view")
	finding, first, sibling, e1, e2, siblingSubject := b.id(), b.id(), b.id(), b.id(), b.id(), b.id()
	hiddenFinding, hiddenOccurrence, hiddenRequest := "pid_00000000-0000-4000-8000-000000000001", b.id(), b.id()
	posture, deniedPosture := b.id(), b.id()
	b.seed(func() {
		b.exec(`INSERT INTO public.zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,title,severity,status)
VALUES($1,$2,$3,$4,'posture','Visible posture finding','high','open'),($1,$2,$3,$5,'posture','Restricted posture finding','high','open'),
 ($1,$2,$3,'pid_00000000-0000-4000-8000-000000000002','prowler','Unattached finding','high','open')`, b.o, b.w, b.e, posture, deniedPosture)
		b.exec(`INSERT INTO public.zasp_risk_finding_evidence VALUES($1,$2,$3,$4,1,$6),($1,$2,$3,$5,1,$6)`, b.o, b.w, b.e, posture, deniedPosture, e1)
	})
	pageTargets := func(after string) json.RawMessage {
		t.Helper()
		var value json.RawMessage
		if err := b.login("zasp_svc_api").QueryRow(b.ctx, `SELECT zasp_authorization80.finding_page_targets($1,$2,$3,NULLIF($4,''),1)`, b.o, b.w, b.e, after).Scan(&value); err != nil {
			t.Fatalf("resolve bounded finding page: %v", err)
		}
		return value
	}
	firstLegacy, secondLegacy := min(posture, deniedPosture), max(posture, deniedPosture)
	for after, expected := range map[string]string{"": firstLegacy, firstLegacy: secondLegacy} {
		var targets []struct {
			ID      string `json:"id"`
			Kind    string `json:"kind"`
			Version int64  `json:"version"`
		}
		if err := json.Unmarshal(pageTargets(after), &targets); err != nil || len(targets) != 1 || targets[0].ID != expected || targets[0].Kind != "finding" || targets[0].Version != 1 {
			t.Fatalf("ordered bounded page must skip unattached Prowler records: %+v, %v", targets, err)
		}
	}
	if got := pageTargets(secondLegacy); string(got) != "[]" {
		t.Fatalf("bounded page did not end after the last legacy finding: %s", got)
	}
	checked, err := b.checked(approvalViewer, RoutedOperation{OperationID: "listFindings"})
	if err != nil {
		t.Fatal(err)
	}
	boundedGrant, _ := requestAuthorizationFromContext(checked)
	boundedGrant.boundedFindingPage = true
	boundedGrant, err = attestAuthorization(boundedGrant, b.authorizer.AttestationKey, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	boundedProof, err := authorizationProofJSON(boundedGrant)
	if err != nil {
		t.Fatal(err)
	}
	b.seed(func() {
		b.exec(`INSERT INTO public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind)
VALUES($1,$2,$3,$4,'repository','Restricted repository','active',now(),now(),'asset')`, b.o, b.w, b.e, siblingSubject)
		b.exec(`INSERT INTO public.zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,title,severity,status)
VALUES($1,$2,$3,$4,'code_cloud','Supported source finding','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO public.zasp_risk_finding_evidence VALUES($1,$2,$3,$4,1,$5)`, b.o, b.w, b.e, finding, e1)
		b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,first_seen)
VALUES($1,$2,$3,$4,'disposition-fixture','code','environment',$3,now())`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,evidence_id,first_seen,last_seen,sla_due,disposition,rule_version,expires_at)
VALUES($1,$2,$3,$5,$4,'first','environment',$3,'high','high','repository','src/first.ts',$7,now(),now(),now()+interval '7 days','auto_ignored','fixture-rule-v1',now()+interval '2 hours'),
 ($1,$2,$3,$6,$4,'sibling','asset',$9,'high','high','repository','src/sibling.ts',$8,now(),now(),now()+interval '7 days','auto_ignored','fixture-rule-v1',now()+interval '2 hours')`, b.o, b.w, b.e, finding, first, sibling, e1, e2, siblingSubject)
		// A request on an earlier finding is hidden from the approval viewer.
		// It must not consume the first position or create a phantom cursor.
		b.exec(`INSERT INTO public.zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,title,severity,status)
VALUES($1,$2,$3,$4,'code_cloud','Hidden exception','high','open')`, b.o, b.w, b.e, hiddenFinding)
		b.exec(`INSERT INTO public.zasp_risk_finding_evidence VALUES($1,$2,$3,$4,1,$5)`, b.o, b.w, b.e, hiddenFinding, e2)
		b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,first_seen)
VALUES($1,$2,$3,$4,'hidden-disposition-fixture','code','environment',$3,now())`, b.o, b.w, b.e, hiddenFinding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,evidence_id,first_seen,last_seen,sla_due,disposition)
VALUES($1,$2,$3,$5,$4,'hidden-first','asset',$6,'high','high','repository','src/hidden.ts',$7,now(),now(),now()+interval '7 days','active')`,
			b.o, b.w, b.e, hiddenFinding, hiddenOccurrence, siblingSubject, e2)
		// A visible sibling keeps this group readable even though its only
		// exception request is on the hidden occurrence.
		b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,evidence_id,first_seen,last_seen,sla_due,disposition)
VALUES($1,$2,$3,$5,$4,'visible-without-request','environment',$3,'high','high','repository','src/without-request.ts',$6,now(),now(),now()+interval '7 days','active')`,
			b.o, b.w, b.e, hiddenFinding, b.id(), e1)
		b.exec(`INSERT INTO zasp_code_cloud.finding_exception_requests(organization_id,workspace_id,environment_id,request_id,finding_id,occurrence_id,requester_id,reason,evidence_id,expires_at,state)
VALUES($1,$2,$3,$4,$5,$6,$7,'Hidden reason',$8,now()+interval '1 hour','pending')`, b.o, b.w, b.e, hiddenRequest, hiddenFinding, hiddenOccurrence, requester.identity.PrincipalID.String(), e2)
	})
	if got := pageTargets(""); string(got) != "null" {
		t.Fatalf("Code Cloud scope must resolve the full authorization graph: %s", got)
	}
	func() {
		tx, err := b.login("zasp_svc_api").Begin(b.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(b.ctx)
		if _, err := tx.Exec(b.ctx, `SELECT zasp_authorization80.fence($1::text)`, string(boundedProof)); err != nil {
			t.Fatalf("establish bounded fence: %v", err)
		}
		var payload json.RawMessage
		err = tx.QueryRow(b.ctx, `SELECT zasp_authorization80.risk_page('finding',$1,$2,$3,NULL,1)`, b.o, b.w, b.e).Scan(&payload)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "40001" {
			t.Fatalf("bounded page must restart when Code Cloud appeared after resolution: %v", err)
		}
	}()
	checker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == deniedPosture || request.ResourceID == siblingSubject && (request.Permission != "view" || request.PrincipalID == approvalViewer.identity.PrincipalID.String()) {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return checker.Check(ctx, request)
	})
	for _, operation := range []string{"mutateFindingOccurrence", "reviewFindingOccurrence"} {
		_, err := b.checked(requester, RoutedOperation{OperationID: operation, PathParameters: map[string]string{"id": finding, "occurrenceId": sibling}})
		if !errors.Is(err, ErrAuthorizationDenied) {
			t.Fatalf("%s authorized a sibling without a write grant: %v", operation, err)
		}
	}
	handler, err := newRiskHTTPHandler(&PostgresRepository{database: b.product}, []byte(strings.Repeat("v", 32)), time.Now,
		FindingTicketCreatorFunc(func(context.Context, FindingTicketCommand) (FindingTicket, error) {
			return FindingTicket{}, ErrRepositoryUnavailable
		}))
	if err != nil {
		t.Fatal(err)
	}
	act := func(actor installedPrincipal, version int64, key string, input findingOccurrenceAction) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		operation, path := "mutateFindingOccurrence", "/api/v1/findings/"+finding+"/occurrences/"+first+"/disposition"
		if stringIn(input.Action, "approve_exception", "decline_exception") {
			operation, path = "reviewFindingOccurrence", path+"/review"
		}
		return b.serve(handler, actor, operation, http.MethodPost, path, map[string]string{"id": finding, "occurrenceId": first},
			string(raw), map[string]string{"If-Match": quoteVersion(version), "Idempotency-Key": key})
	}
	read := func() RiskFinding {
		t.Helper()
		response := b.serve(handler, requester, "getFinding", http.MethodGet, "/api/v1/findings/"+finding, map[string]string{"id": finding}, "", nil)
		var value RiskFinding
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &value) != nil || len(value.Occurrences) != 2 {
			t.Fatalf("read finding: %d %s", response.Code, response.Body)
		}
		return value
	}
	getOccurrence := func(value RiskFinding, id string) findingOccurrence {
		t.Helper()
		for _, candidate := range value.Occurrences {
			if candidate.ID == id {
				return candidate
			}
		}
		t.Fatal("occurrence missing from authorized group")
		return findingOccurrence{}
	}
	restore := findingOccurrenceAction{Action: "restore", Reason: "Approved rule no longer matches this location"}
	initial := act(requester, 1, "restore-occurrence-fixture-1", restore)
	duplicate := act(requester, 1, "restore-occurrence-fixture-1", restore)
	if initial.Code != http.StatusOK || duplicate.Code != http.StatusOK || !bytes.Equal(initial.Body.Bytes(), duplicate.Body.Bytes()) {
		t.Fatalf("restore and replay: %d %s, %d %s", initial.Code, initial.Body, duplicate.Code, duplicate.Body)
	}
	restored := read()
	if getOccurrence(restored, first).Disposition != "active" || getOccurrence(restored, sibling).Disposition != "auto_ignored" {
		t.Fatal("restore changed its sibling or failed to reopen its target")
	}
	requestExpires := time.Now().UTC().Add(time.Hour)
	pending := act(requester, restored.Version, "request-exception-fixture-1", findingOccurrenceAction{
		Action: "request_exception", Reason: "Pending migration to the new policy", ExpiresAt: &requestExpires,
	})
	var result findingOccurrenceActionReceipt
	if pending.Code != http.StatusOK || json.Unmarshal(pending.Body.Bytes(), &result) != nil || result.ExceptionRequest == nil || result.ExceptionRequest.State != "pending" || result.Disposition != "active" {
		t.Fatalf("request closed the finding or was not retained: %d %s", pending.Code, pending.Body)
	}

	assertApprovals := func(state string, reviewActor string) {
		t.Helper()
		response := b.serve(handler, approvalViewer, "listFindings", http.MethodGet, "/api/v1/findings?risk_exceptions=true&limit=1", nil, "", nil)
		var page struct {
			Items    []RiskFinding `json:"items"`
			PageInfo struct {
				NextCursor *string `json:"next_cursor"`
				HasMore    bool    `json:"has_more"`
			} `json:"page_info"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil ||
			len(page.Items) != 1 || page.Items[0].ID != finding || len(page.Items[0].Occurrences) != 1 || page.PageInfo.HasMore || page.PageInfo.NextCursor != nil {
			_, native := b.fenced("zasp_svc_api", approvalViewer, RoutedOperation{OperationID: "listFindings"}, findingExceptionPageSQL, b.o, b.w, b.e, "", 1)
			t.Fatalf("filtered approvals page: %d %s (native %v)", response.Code, response.Body, native)
		}
		occurrence := page.Items[0].Occurrences[0]
		if occurrence.ID != first || len(occurrence.EvidenceIDs) != 1 || occurrence.EvidenceIDs[0] != e1 ||
			occurrence.ExceptionRequest == nil || occurrence.ExceptionRequest.ID != result.ExceptionRequest.ID ||
			occurrence.ExceptionRequest.State != state || occurrence.ExceptionRequest.ReviewerID != reviewActor {
			t.Fatalf("approval did not preserve exact occurrence evidence and detail state: %+v", occurrence)
		}
	}
	assertApprovals("pending", "")
	ordinary := b.serve(handler, approvalViewer, "listFindings", http.MethodGet, "/api/v1/findings?limit=25", nil, "", nil)
	if ordinary.Code != http.StatusOK || !bytes.Contains(ordinary.Body.Bytes(), []byte(hiddenFinding)) || bytes.Contains(ordinary.Body.Bytes(), []byte("exception_request")) {
		t.Fatalf("ordinary list unexpectedly projected exception data: %d %s", ordinary.Code, ordinary.Body)
	}
	queue := b.serve(handler, approvalViewer, "listFindings", http.MethodGet, "/api/v1/findings?view=all&limit=25", nil, "", nil)
	var queuePage struct {
		Items   []RiskFinding       `json:"items"`
		Summary findingQueueSummary `json:"summary"`
	}
	if queue.Code != http.StatusOK || json.Unmarshal(queue.Body.Bytes(), &queuePage) != nil ||
		len(queuePage.Items) != 3 || queuePage.Summary.TotalGroups != 3 || queuePage.Summary.FilteredOccurrences != 2 ||
		!bytes.Contains(queue.Body.Bytes(), []byte(posture)) || bytes.Contains(queue.Body.Bytes(), []byte(deniedPosture)) ||
		bytes.Contains(queue.Body.Bytes(), []byte(sibling)) || bytes.Contains(queue.Body.Bytes(), []byte(hiddenOccurrence)) ||
		bytes.Contains(queue.Body.Bytes(), []byte("exception_request")) {
		t.Fatalf("queue must summarize only visible findings and occurrences: %d %s", queue.Code, queue.Body)
	}
	var native *pgconn.PgError
	var payload json.RawMessage
	err = b.login("zasp_svc_api").QueryRow(b.ctx, currentFindingQueueSQL, b.o, b.w, b.e).Scan(&payload)
	if !errors.As(err, &native) || native.Code != "42501" {
		t.Fatalf("native findings queue ran without a signed fence: %v", err)
	}
	_, err = b.fenced("zasp_svc_api", approvalViewer, RoutedOperation{OperationID: "listFindings"}, currentFindingQueueSQL, b.id(), b.w, b.e)
	if !errors.As(err, &native) || native.Code != "42501" {
		t.Fatalf("native findings queue accepted a fence for a different organization: %v", err)
	}
	mixed := b.serve(handler, approvalViewer, "listFindings", http.MethodGet, "/api/v1/findings?risk_exceptions=true&view=all", nil, "", nil)
	if mixed.Code != http.StatusBadRequest {
		t.Fatalf("approval filter accepted a different page contract: %d %s", mixed.Code, mixed.Body)
	}
	approve := findingOccurrenceAction{Action: "approve_exception", Reason: "Reviewed the reduced scope", RequestID: result.ExceptionRequest.ID}
	if denied := act(requester, result.Version, "self-review-exception-fixture-1", approve); denied.Code != http.StatusForbidden {
		t.Fatalf("requester authorized own exception: %d %s", denied.Code, denied.Body)
	}
	approved := act(reviewer, result.Version, "approve-exception-fixture-1", approve)
	if approved.Code != http.StatusOK || json.Unmarshal(approved.Body.Bytes(), &result) != nil || result.ExceptionRequest == nil || result.ExceptionRequest.State != "approved" {
		t.Fatalf("independent review: %d %s", approved.Code, approved.Body)
	}
	changed := read()
	firstNow := getOccurrence(changed, first)
	if firstNow.Disposition != "accepted_exception" || firstNow.ExceptionRequest == nil || firstNow.ExceptionRequest.ReviewerID != reviewer.identity.PrincipalID.String() || getOccurrence(changed, sibling).Disposition != "auto_ignored" {
		t.Fatal("approved exception escaped its selected occurrence or lost its review")
	}
	assertApprovals("approved", reviewer.identity.PrincipalID.String())
	assigned := act(requester, changed.Version, "route-occurrence-fixture-1", findingOccurrenceAction{
		Action: "assign_owner", Reason: "Route to the scoped reviewer", Owner: reviewer.identity.PrincipalID.String(),
	})
	routed := read()
	if assigned.Code != http.StatusOK || routed.Owner != reviewer.identity.PrincipalID.String() || routed.SLADue == nil || changed.SLADue == nil || !routed.SLADue.Equal(*changed.SLADue) {
		t.Fatalf("assignment changed deadlines or failed: %d %s", assigned.Code, assigned.Body)
	}
	b.exec(`UPDATE zasp_code_cloud.finding_exception_requests SET requested_at=now()-interval '2 days',expires_at=now()-interval '1 day' WHERE request_id=$1`, result.ExceptionRequest.ID)
	b.exec(`UPDATE zasp_code_cloud.finding_occurrences SET expires_at=now()-interval '1 day' WHERE occurrence_id=$1`, first)
	expired := getOccurrence(read(), first)
	if expired.Disposition != "active" || expired.ExceptionRequest == nil || expired.ExceptionRequest.State != "expired" {
		t.Fatalf("expiry left the occurrence hidden: %#v", expired)
	}
	assertApprovals("expired", reviewer.identity.PrincipalID.String())

	secondRequest := act(requester, routed.Version, "request-exception-fixture-2", findingOccurrenceAction{
		Action: "request_exception", Reason: "New request after effective expiry", ExpiresAt: &requestExpires,
	})
	if secondRequest.Code != http.StatusOK || json.Unmarshal(secondRequest.Body.Bytes(), &result) != nil ||
		result.ExceptionRequest == nil || result.ExceptionRequest.State != "pending" {
		t.Fatalf("request after expiry did not reopen review: %d %s", secondRequest.Code, secondRequest.Body)
	}
	declined := act(reviewer, result.Version, "decline-exception-fixture-2", findingOccurrenceAction{
		Action: "decline_exception", Reason: "Compensating evidence is insufficient", RequestID: result.ExceptionRequest.ID,
	})
	if declined.Code != http.StatusOK || json.Unmarshal(declined.Body.Bytes(), &result) != nil ||
		result.Disposition != "active" || result.ExceptionRequest == nil || result.ExceptionRequest.State != "declined" ||
		result.ExceptionRequest.ReviewReason != "Compensating evidence is insufficient" {
		t.Fatalf("decline did not preserve active work and retain the reason: %d %s", declined.Code, declined.Body)
	}
	assertApprovals("declined", reviewer.identity.PrincipalID.String())
	if count := b.text(`SELECT count(*)::text FROM zasp_code_cloud.occurrence_action_receipts WHERE finding_id=$1 AND operation='restore'`, finding); count != "1" {
		t.Fatalf("restore replay changed receipt count: %s", count)
	}
}

package apiserver

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

type installedFixDraft struct {
	revision string
	result   fixplan.DraftLookup
	writes   []fixplan.DraftChange
	lookups  int
}

func (d *installedFixDraft) CurrentRevision(_ context.Context, grant fixplan.WriterGrant) (string, error) {
	if grant.GitHubRepositoryID != 71 || grant.InstallationID != 23 || grant.Generation != 2 {
		return "", fixplan.ErrWriterUnavailable
	}
	return d.revision, nil
}

func (d *installedFixDraft) Find(context.Context, fixplan.WriterGrant, string) (fixplan.DraftLookup, error) {
	d.lookups++
	return d.result, nil
}

func (d *installedFixDraft) ReadFile(_ context.Context, _ fixplan.WriterGrant, revision, file string) ([]byte, error) {
	if revision != d.revision || (file != "src/first.ts" && file != "src/second.ts") {
		return nil, fixplan.ErrStale
	}
	return []byte("log(event, email);\n"), nil
}

func (d *installedFixDraft) Reconcile(_ context.Context, _ fixplan.WriterGrant, change fixplan.DraftChange) (fixplan.DraftLookup, error) {
	d.writes = append(d.writes, change)
	head := strings.Repeat("b", 40)
	if change.ExistingPR != 0 {
		head = strings.Repeat("c", 40)
	}
	d.result = fixplan.DraftLookup{
		PullRequestID: 42, PullRequestURL: "https://github.com/fixture/selected/pull/42",
		BaseRevision: change.BaseRevision, DraftHead: head, AppliedOccurrences: change.OccurrenceIDs,
	}
	return fixplan.DraftLookup{}, context.DeadlineExceeded
}

func TestT_F11T_F14InstalledFindingFixDraft(t *testing.T) {
	b := startInstalledV2Baseline(t)
	requester := b.member("security_engineer", "view", "manage_findings")
	reader := b.member("security_engineer", "view")
	finding, repo, first, second, proposalID := b.id(), b.id(), b.id(), b.id(), b.id()
	revision := strings.Repeat("a", 40)
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("log(event, email);\n")))
	proposal := fixplan.Proposal{ID: proposalID, FindingID: finding, Category: fixplan.Code, Version: 1, Confidence: "high", Reason: "Reduce sensitive logging",
		Source: &fixplan.SourceProposal{Source: fixplan.Source{RepositoryID: repo, Revision: revision}, Validation: "Review targeted logging unit test", Targets: []fixplan.Target{
			{OccurrenceID: first, Edits: []fixplan.Edit{{Path: "src/first.ts", BeforeDigest: digest, StartLine: 1, Before: []string{"log(event, email);"}, After: []string{"log(event);"}}}},
			{OccurrenceID: second, Edits: []fixplan.Edit{{Path: "src/second.ts", BeforeDigest: digest, StartLine: 1, Before: []string{"log(event, email);"}, After: []string{"log(event);"}}}},
		}},
	}
	if err := proposal.Validate(); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	b.seed(func() {
		b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind) VALUES($1,$2,$3,$4,'repository','Selected repository','active',now(),now(),'asset')`, b.o, b.w, b.e, repo)
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
VALUES($1,$2,$3,$4,'code_cloud','fixture-logging','Review logging fields','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,first_seen)
VALUES($1,$2,$3,$4,'code-fixture','code','asset',$5,transaction_timestamp())`, b.o, b.w, b.e, finding, repo)
		for i, occurrence := range []string{first, second} {
			key := fmt.Sprintf("fixture-code-%d", i)
			b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,revision,evidence_id,first_seen,last_seen,sla_due)
VALUES($1,$2,$3,$5,$4,$6,'asset',$7,'high','high','repository',$6,$8,$9,transaction_timestamp(),transaction_timestamp(),transaction_timestamp()+interval '1 day')`, b.o, b.w, b.e, finding, occurrence, key, repo, revision, b.id())
		}
		b.exec(`INSERT INTO zasp_code_cloud.fix_proposals(organization_id,workspace_id,environment_id,finding_id,proposal_id,version,category,body)
VALUES($1,$2,$3,$4,$5,1,'code',$6)`, b.o, b.w, b.e, finding, proposalID, body)
		b.exec(`INSERT INTO zasp_code_cloud.fix_writer_bindings(organization_id,workspace_id,environment_id,repository_id,installation_id,github_repository_id,generation,revision,active,observed_at,expires_at)
VALUES($1,$2,$3,$4,23,71,2,$5,true,transaction_timestamp(),transaction_timestamp()+interval '10 minutes')`, b.o, b.w, b.e, repo, revision)
	})
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	handler, err := newRiskHTTPHandler(&PostgresRepository{database: b.product}, make([]byte, 32), nil, &findingTicketCreatorStub{})
	if err != nil {
		t.Fatal(err)
	}
	provider := &installedFixDraft{revision: revision}
	handler.fixWriter = provider
	path := "/api/v1/findings/" + finding + "/fix"
	payload := fmt.Sprintf(`{"proposal_id":%q,"revision":%q,"occurrence_ids":[%q]}`, proposalID, revision, first)
	params := map[string]string{"id": finding}
	call := func(actor installedPrincipal, requestKey string, status int) *FindingFixAttempt {
		t.Helper()
		response := b.serve(handler, actor, "submitFindingFix", http.MethodPost, path, params, payload, map[string]string{"If-Match": `"1"`, "Idempotency-Key": requestKey})
		if response.Code != status {
			t.Fatalf("fix request returned %d, expected %d: %s", response.Code, status, response.Body)
		}
		if status >= 300 {
			return nil
		}
		var attempt FindingFixAttempt
		if err := json.Unmarshal(response.Body.Bytes(), &attempt); err != nil || !validFixAttempt(attempt, finding) {
			t.Fatalf("invalid attempt: %s", response.Body)
		}
		return &attempt
	}
	const request = "fix-code-submit-0001"
	b.refused[reader.identity.PrincipalID.String()+" manage_findings"] = true
	if _, err := b.checked(reader, RoutedOperation{OperationID: "submitFindingFix", PathParameters: params}); !errors.Is(err, ErrAuthorizationDenied) {
		t.Fatalf("read-only principal gained Fix submission authority: %v", err)
	}
	call(requester, request, http.StatusServiceUnavailable)
	handler.fixReadOnly = true
	call(requester, "fix-code-paused-new-0001", http.StatusForbidden)
	accepted := provider.result
	provider.result = fixplan.DraftLookup{}
	pending := call(requester, request, http.StatusAccepted)
	if pending.State != "queued" || pending.ExternalReceipt != nil || len(provider.writes) != 1 {
		t.Fatalf("T-P06 missing draft recovery should remain queued: %#v, writes %d", pending, len(provider.writes))
	}
	provider.result = accepted
	original := call(requester, request, http.StatusAccepted)
	replay := call(requester, request, http.StatusAccepted)
	if original.ID != pending.ID || original.ID != replay.ID || original.State != "draft_opened" || original.Verification != "pending" || original.ExternalReceipt == nil ||
		*original.ExternalReceipt != provider.result.PullRequestURL || len(provider.writes) != 1 || len(provider.writes[0].Files) != 1 ||
		provider.writes[0].Files[0].Path != "src/first.ts" || string(provider.writes[0].Files[0].Content) != "log(event);\n" {
		t.Fatalf("unexpected delivery or replay: %#v / %#v, writes %#v", original, replay, provider.writes)
	}

	const followUp = "fix-code-submit-0002"
	handler.fixReadOnly = false
	payload = fmt.Sprintf(`{"proposal_id":%q,"revision":%q,"occurrence_ids":[%q]}`, proposalID, revision, second)
	wrong := accepted
	wrong.PullRequestID, wrong.PullRequestURL = 43, "https://github.com/fixture/selected/pull/43"
	missingLocation := accepted
	missingLocation.AppliedOccurrences = []string{second}
	for _, unverifiable := range []fixplan.DraftLookup{{}, wrong, missingLocation} {
		provider.result = unverifiable
		call(requester, followUp, http.StatusConflict)
		if len(provider.writes) != 1 {
			t.Fatalf("unverified follow-up wrote at the provider: %#v", provider.writes)
		}
	}
	provider.result = accepted
	for _, drift := range []struct {
		version  int
		revision string
	}{{2, revision}, {1, strings.Repeat("d", 40)}} {
		lookups := provider.lookups
		b.exec(`UPDATE zasp_code_cloud.fix_attempts SET proposal_version=$1,revision=$2 WHERE attempt_id=$3`, drift.version, drift.revision, original.ID)
		call(requester, followUp, http.StatusConflict)
		if provider.lookups != lookups || len(provider.writes) != 1 {
			t.Fatal("inconsistent recorded proposal reached the provider")
		}
	}
	b.exec(`UPDATE zasp_code_cloud.fix_attempts SET proposal_version=1,revision=$1 WHERE attempt_id=$2`, revision, original.ID)
	handler.fixReadOnly = true
	queued := call(requester, followUp, http.StatusAccepted)
	if queued.State != "queued" || queued.ExternalReceipt != nil || len(provider.writes) != 1 {
		t.Fatalf("paused follow-up changed the provider: %#v", queued)
	}
	handler.fixReadOnly = false
	call(requester, followUp, http.StatusServiceUnavailable)
	added := call(requester, followUp, http.StatusAccepted)
	replay = call(requester, followUp, http.StatusAccepted)
	if added.ID != queued.ID || added.ID != replay.ID || added.State != "draft_opened" || added.Verification != "pending" ||
		added.ExternalReceipt == nil || *added.ExternalReceipt != *original.ExternalReceipt || len(provider.writes) != 2 {
		t.Fatalf("follow-up did not reuse the original PR and receipt: %#v / %#v", added, replay)
	}
	change := provider.writes[1]
	if change.ExistingPR != 42 || change.ExistingPRURL != *original.ExternalReceipt || len(change.Files) != 2 ||
		change.Files[0].Path != "src/first.ts" || change.Files[1].Path != "src/second.ts" ||
		string(change.Files[0].Content) != "log(event);\n" || string(change.Files[1].Content) != "log(event);\n" {
		t.Fatalf("follow-up did not preserve exactly the two reviewed files: %#v", change)
	}
}

func TestT_F11T_F16InstalledFindingFixRequests(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if b.text(`SELECT (to_regprocedure('zasp_authorization80.finding_fix_work(text,text,text,text,text)') IS NOT NULL)::text`) != "true" {
		t.Fatal("installed baseline is missing the Fix schema")
	}
	requester := b.member("security_engineer", "view", "manage_findings")
	reviewer := b.member("security_engineer", "view", "manage_findings")
	finding, occurrence, proposalID := b.id(), b.id(), b.id()
	revision := "sha256:" + strings.Repeat("a", 64)
	proposal := fixplan.Proposal{ID: proposalID, FindingID: finding, Category: fixplan.Cloud, Version: 1, Confidence: "owner_review", Reason: "Review one recorded cloud attachment",
		Cloud: &fixplan.CloudPlan{OccurrenceID: occurrence, AccountID: "123456789012", ResourceID: "fixture-policy-attachment", Revision: revision,
			CurrentState: "Attachment exists", DesiredState: "Attachment removed", Rollback: "Restore the attachment", ReadBack: "Check the attachment independently"},
	}
	body, err := json.Marshal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	b.seed(func() {
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
VALUES($1,$2,$3,$4,'code_cloud','fixture-cloud-attachment','Review test attachment','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,first_seen)
VALUES($1,$2,$3,$4,'cloud-fixture','cloud','environment',$3,transaction_timestamp())`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,revision,evidence_id,first_seen,last_seen,sla_due)
VALUES($1,$2,$3,$5,$4,'cloud-fixture','environment',$3,'high','high','cloud','fixture-policy-attachment',$6,$7,transaction_timestamp(),transaction_timestamp(),transaction_timestamp()+interval '1 day')`, b.o, b.w, b.e, finding, occurrence, revision, b.id())
		b.exec(`INSERT INTO zasp_code_cloud.fix_proposals(organization_id,workspace_id,environment_id,finding_id,proposal_id,version,category,body,reviewer_id)
VALUES($1,$2,$3,$4,$5,1,'cloud',$6,$7)`, b.o, b.w, b.e, finding, proposalID, body, reviewer.identity.PrincipalID.String())
	})
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	handler, err := newRiskHTTPHandler(&PostgresRepository{database: b.product}, make([]byte, 32), nil, &findingTicketCreatorStub{})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/findings/" + finding + "/fix"
	params := map[string]string{"id": finding}
	read := b.serve(handler, requester, "getFindingFix", http.MethodGet, path, params, "", nil)
	var work FindingFixWork
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &work) != nil ||
		len(work.Items) != 1 || len(work.WritableProposalIDs) != 1 || len(work.Attempts) != 0 {
		t.Fatalf("initial read=%d %s", read.Code, read.Body)
	}
	submission := fmt.Sprintf(`{"proposal_id":%q,"revision":%q,"occurrence_ids":[%q]}`, proposalID, revision, occurrence)
	call := func(actor installedPrincipal, operation, method, key string, version int64, value string, expectedStatus int) FindingFixAttempt {
		t.Helper()
		response := b.serve(handler, actor, operation, method, path, params, value, map[string]string{
			"If-Match": fmt.Sprintf(`"%d"`, version), "Idempotency-Key": key,
		})
		if response.Code != expectedStatus {
			t.Fatalf("%s %s returned %d expected %d: %s", operation, key, response.Code, expectedStatus, response.Body)
		}
		var attempt FindingFixAttempt
		if expectedStatus < 300 && (json.Unmarshal(response.Body.Bytes(), &attempt) != nil || !validFixAttempt(attempt, finding)) {
			t.Fatalf("invalid attempt: %s", response.Body)
		}
		return attempt
	}
	original := call(requester, "submitFindingFix", http.MethodPost, "fix-submit-once-0001", 1, submission, http.StatusAccepted)
	if original.CloudPlan == nil || *original.CloudPlan != *proposal.Cloud {
		t.Fatalf("attempt did not capture the original immutable plan: %#v", original.CloudPlan)
	}
	for _, key := range []string{"fix-submit-once-0001", "fix-submit-equivalent-02"} {
		replay := call(requester, "submitFindingFix", http.MethodPost, key, 1, submission, http.StatusAccepted)
		if replay.ID != original.ID || replay.State != "awaiting_owner" || len(replay.AvailableActions) != 0 {
			t.Fatalf("submission did not reuse the await-review attempt: %#v", replay)
		}
	}
	review := func(actor installedPrincipal, key string, version int64, decision string, status int) FindingFixAttempt {
		t.Helper()
		return call(actor, "reviewFindingFix", http.MethodPatch, key, version,
			fmt.Sprintf(`{"attempt_id":%q,"decision":%q,"reason":"Review exact attachment scope"}`, original.ID, decision), status)
	}
	review(requester, "fix-self-review-0001", 1, "approve", http.StatusForbidden)
	changes := review(reviewer, "fix-change-review-01", 1, "request_changes", http.StatusOK)
	if changes.ID != original.ID || changes.State != "changes_requested" || changes.Version != 2 || changes.ReviewFeedback != "Review exact attachment scope" {
		t.Fatalf("unexpected change request: %#v", changes)
	}
	amendment := func(actor installedPrincipal, key string, expected int64, plan string, status int) FindingFixAttempt {
		t.Helper()
		return call(actor, "reviewFindingFix", http.MethodPatch, key, expected,
			fmt.Sprintf(`{"attempt_id":%q,"decision":"resubmit","reason":"Review the updated rollback and read-back","amendment":%s}`, original.ID, plan), status)
	}
	const patch = `{"rollback":"Restore only the named attachment","read_back":"Reread both the named role and its attachment"}`
	amendment(reviewer, "fix-reviewer-amend-01", 2, patch, http.StatusForbidden)
	amendment(requester, "fix-scope-edit-denied", 2, `{"rollback":"Restore the attachment","read_back":"Check attachment","resource_id":"other-target"}`, http.StatusBadRequest)
	resubmitted := amendment(requester, "fix-resubmit-review-1", 2, patch, http.StatusOK)
	updated := *proposal.Cloud
	updated.Rollback = "Restore only the named attachment"
	updated.ReadBack = "Reread both the named role and its attachment"
	if resubmitted.ID != original.ID || resubmitted.State != "awaiting_owner" || resubmitted.Version != 3 || resubmitted.CloudPlan == nil || *resubmitted.CloudPlan != updated {
		t.Fatalf("unexpected resubmission: %#v", resubmitted)
	}
	duplicate := amendment(requester, "fix-resubmit-review-1", 2, patch, http.StatusOK)
	if duplicate.ID != original.ID || duplicate.CloudPlan == nil || *duplicate.CloudPlan != updated || duplicate.Version != 3 {
		t.Fatalf("amendment replay changed the attempt: %#v", duplicate)
	}
	amendment(requester, "fix-resubmit-review-1", 2, `{"rollback":"Different instructions","read_back":"Same scope"}`, http.StatusConflict)
	read = b.serve(handler, reviewer, "getFindingFix", http.MethodGet, path, params, "", nil)
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &work) != nil || len(work.Attempts) != 1 ||
		work.Attempts[0].CloudPlan == nil || *work.Attempts[0].CloudPlan != updated {
		t.Fatalf("independent reviewer did not see the amended plan: %d %s", read.Code, read.Body)
	}
	review(reviewer, "fix-prior-revision-review", 2, "approve", http.StatusConflict)
	review(reviewer, "fix-cached-review-no-ack", 3, "approve", http.StatusConflict)
	review(requester, "fix-repeat-self-review-1", 3, "approve", http.StatusForbidden)
	approve := func(key string, version int64, status int) FindingFixAttempt {
		return call(reviewer, "reviewFindingFix", http.MethodPatch, key, version,
			fmt.Sprintf(`{"attempt_id":%q,"decision":"approve","reason":"Review the current plan","reviewed_plan_version":%d}`, original.ID, version), status)
	}
	approve("fix-acknowledged-prior", 2, http.StatusConflict)
	approved := approve("fix-approve-review-01", 3, http.StatusOK)
	replayed := approve("fix-approve-review-01", 3, http.StatusOK)
	if approved.ID != original.ID || approved.State != "approved" || approved.Verification != "pending" ||
		approved.Version != 4 || replayed.ID != approved.ID || replayed.Version != approved.Version || approved.ExternalReceipt != nil ||
		approved.CloudPlan == nil || *approved.CloudPlan != updated {
		t.Fatalf("approval did not preserve pending verification and replay identity: %#v / %#v", approved, replayed)
	}
	amendment(requester, "fix-edit-after-approval", 4, `{"rollback":"Different instructions","read_back":"Same scope"}`, http.StatusConflict)
	if saved := b.text(`SELECT preview#>>'{cloud_plan,rollback}' FROM zasp_code_cloud.fix_attempts WHERE (organization_id,workspace_id,environment_id,attempt_id)=($1,$2,$3,$4)`, b.o, b.w, b.e, original.ID); saved != proposal.Cloud.Rollback {
		t.Fatalf("amendment rewrote the original plan: %s", saved)
	}
	if state := b.text(`SELECT status FROM zasp_risk_findings WHERE (organization_id,workspace_id,environment_id,id)=($1,$2,$3,$4)`, b.o, b.w, b.e, finding); state != "open" {
		t.Fatalf("approval changed finding disposition: %s", state)
	}
}

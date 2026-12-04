package apiserver

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

type installedContainerDraft struct {
	installedFixDraft
	path, source string
	calls        int
}

func (d *installedContainerDraft) CurrentRevision(ctx context.Context, grant fixplan.WriterGrant) (string, error) {
	d.calls++
	return d.installedFixDraft.CurrentRevision(ctx, grant)
}

func (d *installedContainerDraft) Find(ctx context.Context, grant fixplan.WriterGrant, branch string) (fixplan.DraftLookup, error) {
	d.calls++
	return d.installedFixDraft.Find(ctx, grant, branch)
}

func (d *installedContainerDraft) ReadFile(_ context.Context, _ fixplan.WriterGrant, revision, path string) ([]byte, error) {
	d.calls++
	if revision != d.revision || path != d.path {
		return nil, fixplan.ErrStale
	}
	return []byte(d.source), nil
}

func (d *installedContainerDraft) Reconcile(_ context.Context, _ fixplan.WriterGrant, change fixplan.DraftChange) (fixplan.DraftLookup, error) {
	d.calls++
	d.writes = append(d.writes, change)
	d.result = fixplan.DraftLookup{
		PullRequestID: 52, PullRequestURL: "https://github.com/fixture/checkout/pull/52",
		BaseRevision: change.BaseRevision, DraftHead: strings.Repeat("e", 40),
		AppliedOccurrences: change.OccurrenceIDs, CandidateID: change.CandidateID,
	}
	return fixplan.DraftLookup{}, context.DeadlineExceeded
}

func TestT_F15InstalledContainerFixRequiresExactSourceAuthority(t *testing.T) {
	b := startInstalledV2Baseline(t)
	requester := b.member("security_engineer", "view", "manage_findings")
	finding, repository, occurrence, workload, runtimeOccurrence, proposalID, binding, evidence := b.id(), b.id(), b.id(), b.id(), b.id(), b.id(), b.id(), b.id()
	revision := strings.Repeat("a", 40)
	baseImage := "sha256:" + strings.Repeat("1", 64)
	patchImage := "sha256:" + strings.Repeat("2", 64)
	minorImage := "sha256:" + strings.Repeat("3", 64)
	runtimeDigest := "sha256:" + strings.Repeat("4", 64)
	const dockerfile = "apps/checkout/Dockerfile"
	oldLine := "FROM registry.example/fixture/base@" + baseImage
	source := oldLine + "\nLABEL org.opencontainers.image.title=fixture\nUSER 65532\n"
	before := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(source)))
	edit := func(replacement string) fixplan.Edit {
		return fixplan.Edit{Path: dockerfile, StartLine: 1, BeforeDigest: before, Before: []string{oldLine},
			After: []string{"FROM registry.example/fixture/base@" + replacement}}
	}
	proposal := fixplan.Proposal{ID: proposalID, FindingID: finding, Category: fixplan.Containers, Version: 1, Confidence: "high", Reason: "Review assessed replacement base images",
		Source: &fixplan.SourceProposal{Source: fixplan.Source{RepositoryID: repository, Revision: revision}, Validation: "Review source and replacement image assessment",
			Targets: []fixplan.Target{{OccurrenceID: occurrence, Edits: []fixplan.Edit{}}}},
		Container: &fixplan.ContainerChange{Current: baseImage, OccurrenceID: occurrence, SourceBindingID: binding,
			Candidates: []fixplan.ContainerCandidate{
				{ID: "patch", Label: "Patch image", Replacement: patchImage, Fixed: 4, Remaining: 1, Compatibility: "Same release family", Edit: edit(patchImage)},
				{ID: "minor", Label: "Minor image", Replacement: minorImage, Fixed: 5, Introduced: 1, Compatibility: "Check runtime compatibility", Edit: edit(minorImage)},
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
		b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'github_repository','fixture/checkout','active',now(),now(),'tool','github'),
 ($1,$2,$3,$5,'kubernetes_workload','Fixture workload','active',now(),now(),'runtime','kubernetes')`, b.o, b.w, b.e, repository, workload)
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
VALUES($1,$2,$3,$4,'code_cloud','fixture-container-advisory','Review base image choices','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,first_seen)
VALUES($1,$2,$3,$4,'container-fixture','containers','tool',$5,transaction_timestamp())`, b.o, b.w, b.e, finding, repository)
		b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,revision,evidence_id,first_seen,last_seen,sla_due)
VALUES($1,$2,$3,$5,$4,'fixed-source-fixture','tool',$6,'high','high','repository',$7,$8,$9,now(),now(),now()+interval '1 day'),
 ($1,$2,$3,$10,$4,'independent-runtime-fixture','runtime',$11,'high','high','runtime','fixture deployment',$12,$13,now(),now(),now()+interval '1 day')`,
			b.o, b.w, b.e, finding, occurrence, repository, dockerfile+":1", revision, evidence, runtimeOccurrence, workload, runtimeDigest, b.id())
		b.exec(`INSERT INTO zasp_code_cloud.fix_proposals(organization_id,workspace_id,environment_id,finding_id,proposal_id,version,category,body)
VALUES($1,$2,$3,$4,$5,1,'containers',$6)`, b.o, b.w, b.e, finding, proposalID, body)
		b.exec(`INSERT INTO zasp_code_cloud.fix_writer_bindings(organization_id,workspace_id,environment_id,repository_id,installation_id,github_repository_id,generation,revision,active,observed_at,expires_at)
VALUES($1,$2,$3,$4,23,71,2,$5,true,now(),now()+interval '20 minutes')`, b.o, b.w, b.e, repository, revision)
	})
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	handler, err := newRiskHTTPHandler(&PostgresRepository{database: b.product}, make([]byte, 32), nil, &findingTicketCreatorStub{})
	if err != nil {
		t.Fatal(err)
	}
	provider := &installedContainerDraft{installedFixDraft: installedFixDraft{revision: revision}, path: dockerfile, source: source}
	handler.fixWriter = provider
	path, parameters := "/api/v1/findings/"+finding+"/fix", map[string]string{"id": finding}

	read := func(writable bool) FindingFixWork {
		t.Helper()
		response := b.serve(handler, requester, "getFindingFix", http.MethodGet, path, parameters, "", nil)
		var work FindingFixWork
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &work) != nil || len(work.Items) != 1 ||
			!reflect.DeepEqual(work.Items[0].Container, proposal.Container) {
			t.Fatalf("container review lost exact candidates: %d %s", response.Code, response.Body)
		}
		if writable && !reflect.DeepEqual(work.WritableProposalIDs, []string{proposalID}) || !writable && len(work.WritableProposalIDs) != 0 {
			t.Fatalf("unexpected source authority for writable=%t: %s", writable, response.Body)
		}
		return work
	}
	post := func(key, candidate string, status int) FindingFixAttempt {
		t.Helper()
		payload := fmt.Sprintf(`{"proposal_id":%q,"revision":%q,"occurrence_ids":[%q],"candidate_id":%q}`, proposalID, revision, occurrence, candidate)
		response := b.serve(handler, requester, "submitFindingFix", http.MethodPost, path, parameters, payload,
			map[string]string{"If-Match": `"1"`, "Idempotency-Key": key})
		if response.Code != status {
			t.Fatalf("container request returned %d, expected %d: %s", response.Code, status, response.Body)
		}
		var attempt FindingFixAttempt
		if status == http.StatusAccepted && (json.Unmarshal(response.Body.Bytes(), &attempt) != nil || !validFixAttempt(attempt, finding)) {
			t.Fatalf("invalid container attempt: %s", response.Body)
		}
		return attempt
	}
	blocked := func(key string) {
		t.Helper()
		calls := provider.calls
		read(false)
		post(key, "patch", http.StatusForbidden)
		if provider.calls != calls {
			t.Fatal("unqualified source binding reached the GitHub writer")
		}
	}
	blocked("container-no-binding-0001")
	operator := b.login("zasp_operator")
	if _, err := operator.Exec(b.ctx, `SELECT zasp_code_cloud.register_container_fix_source($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		b.o, b.w, b.e, binding, finding, occurrence, repository, revision, dockerfile, before, baseImage, 1, evidence, time.Now().UTC().Add(15*time.Minute)); err != nil {
		t.Fatalf("bind exact operator-verified source: %v", err)
	}
	qualified := read(true)
	for _, choice := range proposal.Container.Candidates {
		preview, err := fixplan.Select(qualified.Items[0], fixplan.Selection{OccurrenceIDs: []string{occurrence}, CandidateID: choice.ID}, map[string]bool{occurrence: true})
		if err != nil || !reflect.DeepEqual(preview.Edits, []fixplan.Edit{choice.Edit}) {
			t.Fatalf("reviewed %s preview changed: %#v, %v", choice.ID, preview, err)
		}
	}
	changeRevision := func(value string) {
		b.exec(`UPDATE zasp_code_cloud.finding_occurrences SET revision=$5 WHERE (organization_id,workspace_id,environment_id,occurrence_id)=($1,$2,$3,$4)`, b.o, b.w, b.e, occurrence, value)
	}
	changeRevision(strings.Repeat("f", 40))
	blocked("container-stale-source-01")
	changeRevision(revision)
	read(true)

	// Reserve work through the signed production statement without claiming it
	// for delivery. A later candidate update must preserve the original intent.
	const queuedKey = "container-queued-original-01"
	preview, err := fixplan.Select(proposal, fixplan.Selection{OccurrenceIDs: []string{occurrence}, CandidateID: "patch"}, map[string]bool{occurrence: true})
	if err != nil {
		t.Fatal(err)
	}
	reviewedJSON, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	reservedID := b.id()
	raw, err := b.fenced("zasp_svc_api", requester, RoutedOperation{OperationID: "submitFindingFix", PathParameters: parameters}, currentFixSubmitSQL,
		b.o, b.w, b.e, requester.identity.PrincipalID.String(), finding, proposalID, int64(1), reservedID, queuedKey, json.RawMessage(reviewedJSON))
	var reserved FindingFixAttempt
	if err != nil || json.Unmarshal(raw, &reserved) != nil || reserved.ID != reservedID || reserved.State != "queued" || provider.calls != 0 {
		t.Fatalf("could not reserve the reviewed container candidate: %s, %v", raw, err)
	}
	updateBody := func(value []byte) {
		b.exec(`UPDATE zasp_code_cloud.fix_proposals SET body=$6::jsonb WHERE (organization_id,workspace_id,environment_id,finding_id,proposal_id)=($1,$2,$3,$4,$5)`, b.o, b.w, b.e, finding, proposalID, value)
	}
	originalChoice := proposal.Container.Candidates[0]
	changedImage := "sha256:" + strings.Repeat("5", 64)
	proposal.Container.Candidates[0].Replacement = changedImage
	proposal.Container.Candidates[0].Edit = edit(changedImage)
	changedBody, err := json.Marshal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	updateBody(changedBody)
	read(true)
	post(queuedKey, "patch", http.StatusConflict)
	if provider.calls != 0 {
		t.Fatal("changed candidate was dispatched in place of the reviewed queued digest")
	}
	proposal.Container.Candidates[0] = originalChoice
	updateBody(body)

	const requestKey = "container-minor-selected-01"
	post(requestKey, "minor", http.StatusServiceUnavailable)
	receipt := post(requestKey, "minor", http.StatusAccepted)
	replay := post(requestKey, "minor", http.StatusAccepted)
	if receipt.ID != replay.ID || receipt.State != "draft_opened" || receipt.Verification != "pending" || receipt.Selection.CandidateID != "minor" ||
		receipt.ExternalReceipt == nil || *receipt.ExternalReceipt != provider.result.PullRequestURL {
		t.Fatalf("container retry lost the selected draft or verification state: %#v / %#v", receipt, replay)
	}
	if len(provider.writes) != 1 || len(provider.writes[0].Files) != 1 || provider.writes[0].Files[0].Path != dockerfile ||
		string(provider.writes[0].Files[0].Content) != strings.Replace(source, baseImage, minorImage, 1) ||
		!reflect.DeepEqual(provider.writes[0].OccurrenceIDs, []string{occurrence}) {
		t.Fatalf("container delivery changed anything beyond the reviewed selected base image: %#v", provider.writes)
	}
	if _, err := operator.Exec(b.ctx, `SELECT zasp_code_cloud.revoke_container_fix_source($1,$2,$3,$4)`, b.o, b.w, b.e, binding); err != nil {
		t.Fatalf("revoke operator-verified source: %v", err)
	}
	blocked("container-revoked-source-01")
	providerCalls := provider.calls
	if previous := post(requestKey, "minor", http.StatusAccepted); previous.ID != receipt.ID || previous.Verification != "pending" || provider.calls != providerCalls {
		t.Fatalf("revocation duplicated or discarded verified delivery history: %#v", previous)
	}
}

package awsdiscovery

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

type readbackIAM struct {
	role                   deploymentverification.CloudIAMRole
	attached               []string
	identityAccount        string
	partial, replacedAtEnd bool
	roleCalls, listCalls   int
}

func (fixture *readbackIAM) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Account: aws.String(fixture.identityAccount), Arn: aws.String("arn:aws:sts::" + fixture.identityAccount + ":assumed-role/observer/read-only")}, nil
}

func (fixture *readbackIAM) GetRole(_ context.Context, input *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	fixture.roleCalls++
	if aws.ToString(input.RoleName) != "billing-worker" {
		return nil, fmt.Errorf("unexpected provider role request")
	}
	roleID := fixture.role.RoleID
	if fixture.replacedAtEnd && fixture.roleCalls%2 == 0 {
		roleID = "AROA11111111111111111"
	}
	return &iam.GetRoleOutput{Role: &iamtypes.Role{Arn: aws.String(fixture.role.ARN), RoleId: aws.String(roleID), RoleName: input.RoleName}}, nil
}

func (fixture *readbackIAM) ListAttachedRolePolicies(_ context.Context, input *iam.ListAttachedRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	fixture.listCalls++
	if aws.ToString(input.RoleName) != "billing-worker" {
		return nil, fmt.Errorf("unexpected provider attachment request")
	}
	if fixture.partial {
		return &iam.ListAttachedRolePoliciesOutput{IsTruncated: true, Marker: aws.String("repeated")}, nil
	}
	if input.Marker == nil {
		return &iam.ListAttachedRolePoliciesOutput{IsTruncated: true, Marker: aws.String("second-page")}, nil
	}
	if aws.ToString(input.Marker) != "second-page" {
		return nil, fmt.Errorf("unexpected provider page")
	}
	out := &iam.ListAttachedRolePoliciesOutput{}
	for _, arn := range fixture.attached {
		out.AttachedPolicies = append(out.AttachedPolicies, iamtypes.AttachedPolicy{PolicyArn: aws.String(arn)})
	}
	return out, nil
}

// T-P10 and T-G13-b use AWS SDK request types and deterministic provider
// responses. Only the complete named managed-attachment read is asserted.
func TestTP10IAMDriftBindsExactResourceAndKeepsMergedChangePending(t *testing.T) {
	id := func() domain.ProductID {
		t.Helper()
		value, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	org, workspace := id(), id()
	scope, err := domain.NewScope(org, workspace, id())
	if err != nil {
		t.Fatal(err)
	}
	otherScope, err := domain.NewScope(org, workspace, id())
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Microsecond)
	const effect = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	createEffect := func(scope domain.Scope) context.Context {
		t.Helper()
		ctx, cancel, err := collection.WithScopedProductEffect(t.Context(), effect, scope, base.Add(time.Minute), func(context.Context) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cancel)
		return ctx
	}
	ctx, wrongScope := createEffect(scope), createEffect(otherScope)
	const admin = "arn:aws:iam::aws:policy/AdministratorAccess"
	const parallel = "arn:aws:iam::123456789012:policy/ParallelAdministrator"
	const roleName = "aws_iam_role.billing_worker"
	digest := func(char string) string { return "sha256:" + strings.Repeat(char, 64) }
	prodRole := deploymentverification.CloudIAMRole{Scope: scope, AccountID: "123456789012", ARN: "arn:aws:iam::123456789012:role/prod/billing-worker", RoleID: "AROA22222222222222222"}
	stageRole := deploymentverification.CloudIAMRole{Scope: otherScope, AccountID: "234567890123", ARN: "arn:aws:iam::234567890123:role/stage/billing-worker", RoleID: "AROA33333333333333333"}
	sourceRevision := strings.Repeat("a", 40)
	prod := deploymentverification.IaCStateBinding{Role: prodRole, RepositoryID: id(), Address: roleName, StateVersion: digest("1"), RepositoryRevision: sourceRevision}
	stage := deploymentverification.IaCStateBinding{Role: stageRole, RepositoryID: prod.RepositoryID, Address: roleName, StateVersion: digest("2"), RepositoryRevision: sourceRevision}
	target := deploymentverification.CloudAttachmentTarget{Binding: prod, FindingID: id(), OccurrenceID: id(), OwnerID: id(), ReaderID: id(), WriterID: id(), BoundAt: base, Freshness: time.Hour}
	monitor, err := deploymentverification.NewCloudAttachmentMonitor(target, deploymentverification.DeclaredIAMAttachment{Binding: prod, PolicyARN: admin, Attached: false}, base)
	if err != nil {
		t.Fatal(err)
	}
	reader := &readbackIAM{role: prodRole, identityAccount: prodRole.AccountID, attached: []string{admin, parallel}}
	request := IAMAttachmentReadRequest{Role: prodRole, EffectID: effect, ReaderID: target.ReaderID, EvidenceID: id(), Cursor: 1}
	at := base.Add(time.Second)
	clock := func() time.Time { return at }
	if _, err := ReadIAMRoleAttachments(wrongScope, reader, reader, request, clock); err == nil || reader.roleCalls != 0 {
		t.Fatal("another environment admitted a provider read")
	}
	reader.identityAccount = stageRole.AccountID
	if snapshot, err := ReadIAMRoleAttachments(ctx, reader, reader, request, clock); err == nil || snapshot.Complete || reader.roleCalls != 0 {
		t.Fatal("another account admitted a role read")
	}
	reader.identityAccount = prodRole.AccountID
	snapshot, err := ReadIAMRoleAttachments(ctx, reader, reader, request, clock)
	if err != nil || !snapshot.Complete || len(snapshot.Attachments) != 2 || reader.roleCalls != 2 || reader.listCalls != 2 {
		t.Fatalf("exact paged role read: %+v, %v", snapshot, err)
	}
	if transition, err := monitor.Observe(snapshot, at); err != nil || transition == nil || transition.Drift != "drifted" {
		t.Fatalf("initial drift: %+v, %v", transition, err)
	}
	proposal := fixplan.Proposal{ID: id().String(), FindingID: target.FindingID.String(), Category: fixplan.Cloud, Version: 1, Confidence: "owner_review", Reason: "Confirm the policy attachment in the selected environment",
		Cloud: &fixplan.CloudPlan{OccurrenceID: target.OccurrenceID.String(), AccountID: prodRole.AccountID, ResourceID: prodRole.ARN, Revision: prod.StateVersion,
			CurrentState: "Named managed policy attached", DesiredState: "Named managed policy detached", Rollback: "Reapply the reviewed state", ReadBack: "Re-read the named attachment"},
		Source: &fixplan.SourceProposal{Source: fixplan.Source{RepositoryID: prod.RepositoryID.String(), Revision: sourceRevision}, Validation: "Verify the exact account, role and state before review",
			Targets: []fixplan.Target{{OccurrenceID: target.OccurrenceID.String(), Edits: []fixplan.Edit{{Path: "infra/main.tf", StartLine: 1, BeforeDigest: digest("4"), Before: []string{"attachment_enabled = true"}, After: []string{"attachment_enabled = false"}}}}}}}
	if preview, err := monitor.SourceFix(proposal, at); err != nil || preview.Revision != sourceRevision || len(preview.Edits) != 1 {
		t.Fatalf("qualified source proposal: %+v, %v", preview, err)
	}
	for name, wrong := range map[string]deploymentverification.IaCStateBinding{
		"same logical name, other environment": stage,
		"same role, other state version":       {Role: prodRole, RepositoryID: prod.RepositoryID, Address: roleName, StateVersion: stage.StateVersion, RepositoryRevision: sourceRevision},
		"same role, other source revision":     {Role: prodRole, RepositoryID: prod.RepositoryID, Address: roleName, StateVersion: prod.StateVersion, RepositoryRevision: strings.Repeat("b", 40)},
	} {
		t.Run(name, func(t *testing.T) {
			other, err := deploymentverification.NewCloudAttachmentMonitor(target, deploymentverification.DeclaredIAMAttachment{Binding: wrong, PolicyARN: admin, Attached: false}, base)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.Observe(snapshot, at); err != nil {
				t.Fatal(err)
			}
			status := other.Status(at)
			if status.OwnerID != target.OwnerID || status.Reason != "iac_mapping_unconfirmed" || status.SourceProposalEligible || !status.EvidenceID.IsZero() {
				t.Fatalf("ambiguous target was qualified: %+v", status)
			}
			if _, err := other.SourceFix(proposal, at); err == nil {
				t.Fatal("ambiguous binding rendered a source patch")
			}
		})
	}
	if err := monitor.RecordChange(stage, deploymentverification.ChangeMerged, at, at); err == nil {
		t.Fatal("accepted the other environment's merge")
	}
	at = base.Add(2 * time.Second)
	if err := monitor.RecordChange(prod, deploymentverification.ChangeMerged, at, at); err != nil {
		t.Fatal(err)
	}
	if status := monitor.Status(at); status.Change != deploymentverification.ChangeMerged || status.CurrentlyVerified || status.Disposition != deploymentverification.DispositionOpen {
		t.Fatalf("source merge verified the provider: %+v", status)
	}
	read := func(cursor uint64) deploymentverification.IAMAttachmentSnapshot {
		t.Helper()
		at = base.Add(time.Duration(cursor+2) * time.Second)
		request.Cursor, request.EvidenceID = cursor, id()
		value, err := ReadIAMRoleAttachments(ctx, reader, reader, request, clock)
		if err != nil || !value.Complete {
			t.Fatalf("provider read: %+v, %v", value, err)
		}
		return value
	}
	unchanged := read(2)
	if _, err := monitor.Observe(unchanged, at); err != nil || monitor.Status(at).CurrentlyVerified {
		t.Fatal("unchanged provider read after merge verified the change")
	}
	reader.attached = []string{parallel}
	detached := read(3)
	if transition, err := monitor.Observe(detached, at); err != nil || transition == nil || transition.Disposition != deploymentverification.DispositionVerified {
		t.Fatalf("named detachment not verified: %+v, %v", transition, err)
	}
	if status := monitor.Status(at); !status.CurrentlyVerified || status.Attachment != deploymentverification.PermissionAbsent || status.EffectiveAdministrator != deploymentverification.PermissionUnknown {
		t.Fatalf("attachment receipt answered broader effective access: %+v", status)
	}
	reader.attached = []string{admin, parallel}
	rollback := read(4)
	if transition, err := monitor.Observe(rollback, at); err != nil || transition == nil || transition.Disposition != deploymentverification.DispositionReopened || transition.EvidenceID != rollback.EvidenceID {
		t.Fatalf("out of band attachment did not reopen: %+v, %v", transition, err)
	}
	if transition, err := monitor.Observe(rollback, at); err != nil || transition != nil || monitor.Status(at).CurrentlyVerified {
		t.Fatalf("repeated read recorded another drift transition: %+v, %v", transition, err)
	}
	reader.partial = true
	request.Cursor, request.EvidenceID = 5, id()
	if snapshot, err := ReadIAMRoleAttachments(ctx, reader, reader, request, clock); err == nil || snapshot.Complete {
		t.Fatal("repeated page treated as complete")
	} else if _, err := monitor.Observe(snapshot, at); err != nil || monitor.Status(at).Coverage != deploymentverification.CoverageUnknown {
		t.Fatalf("failed page did not revoke current coverage: %v", err)
	}
	reader.partial, reader.replacedAtEnd, reader.roleCalls = false, true, 0
	if snapshot, err := ReadIAMRoleAttachments(ctx, reader, reader, request, clock); err == nil || snapshot.Complete {
		t.Fatal("role replaced between provider reads was accepted")
	}
	if status := monitor.Status(base.Add(time.Hour)); status.Reason != "iac_mapping_stale" || status.CurrentlyVerified || status.SourceProposalEligible {
		t.Fatalf("stale mapping still eligible: %+v", status)
	}
}

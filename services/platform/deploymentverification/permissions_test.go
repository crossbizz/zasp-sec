package deploymentverification

import (
	"errors"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/graphstore"
)

func fixturePermissionSubject(t *testing.T, action string) PermissionSubject {
	t.Helper()
	return PermissionSubject{Scope: fixtureTarget(t).Scope, AgentID: fixtureID(t, 207), PrincipalID: fixtureID(t, 208), ResourceID: fixtureID(t, 209), Operation: action}
}

// T-G11-a. A gateway deny leaves the configured grant visible and supplies
// no claim about a destination operation or the principal's effective grant.
func TestAgentPermissionEvidenceKeepsIndependentFacts(t *testing.T) {
	subject := fixturePermissionSubject(t, "update")
	evidence := AgentPermissionEvidence{
		Binding:         &AgentPermissionFact{Subject: subject, EvidenceID: fixtureID(t, 201)},
		ConfiguredGrant: &AgentPermissionFact{Subject: subject, EvidenceID: fixtureID(t, 202)},
		Gateway:         &GatewayPermissionFact{Subject: subject, Evidence: graphstore.ActionEvidence{EvidenceID: fixtureID(t, 203), ObservedAt: fixtureTime, Source: "authenticated_workload", EventType: "action_decision", Verdict: "block"}},
	}
	value, err := DescribeAgentPermission(subject, evidence)
	if err != nil || value.BindingEvidenceID != evidence.Binding.EvidenceID || value.ConfiguredGrantEvidenceID != evidence.ConfiguredGrant.EvidenceID ||
		value.GatewayDecision != "block" || !value.DestinationOperationEvidenceID.IsZero() {
		t.Fatalf("configured and gateway evidence: %+v, %v", value, err)
	}
	otherPrincipal := subject
	otherPrincipal.PrincipalID = fixtureID(t, 211)
	evidence.DestinationOperation = &AgentPermissionFact{Subject: otherPrincipal, EvidenceID: fixtureID(t, 204)}
	value, err = DescribeAgentPermission(subject, evidence)
	if err != nil || !value.DestinationOperationEvidenceID.IsZero() {
		t.Fatalf("foreign principal was attributed to this operation: %+v, %v", value, err)
	}
	evidence.DestinationOperation.Subject = subject
	value, err = DescribeAgentPermission(subject, evidence)
	if err != nil || value.DestinationOperationEvidenceID != evidence.DestinationOperation.EvidenceID {
		t.Fatalf("destination confirmation missing: %+v, %v", value, err)
	}
}

func fixturePermissionReadback(t *testing.T, action string) (PermissionTarget, PermissionReadback, time.Time) {
	t.Helper()
	subject := fixturePermissionSubject(t, action)
	target := PermissionTarget{Subject: subject, IndependentReaderID: fixtureID(t, 14), ChangeWriterID: fixtureID(t, 15), ChangedAt: fixtureTime, Freshness: 10 * time.Minute}
	readAt := fixtureTime.Add(time.Minute)
	value := PermissionReadback{Subject: subject, Observation: Observation{Scope: subject.Scope, ReaderID: target.IndependentReaderID, EvidenceID: fixtureID(t, 225), Cursor: 1, ObservedAt: readAt, IngestedAt: readAt}}
	return target, value, readAt
}

// T-G13-a. Removing one CRM grant keeps update exposure open while another
// effective grant allows it. Lookup independently has to remain available.
func TestVerifyPermissionsRequiresRemovalOfEveryUpdateGrantAndKeepsLookup(t *testing.T) {
	target, read, now := fixturePermissionReadback(t, "update")
	target.PreserveOperation = "lookup"
	pending, err := VerifyPermissions(target, PermissionReadback{}, now)
	if err != nil || pending.EffectiveChangeVerified || pending.EffectiveGrant != PermissionUnknown {
		t.Fatalf("change event alone verified permissions: %+v, %v", pending, err)
	}
	read.CompleteEffectiveGrants = true
	read.EffectiveGrants = []EffectiveGrant{{ID: fixtureID(t, 1), Operation: "lookup"}, {ID: fixtureID(t, 2), Operation: "update"}}
	value, err := VerifyPermissions(target, read, now)
	if err != nil || value.EffectiveGrant != PermissionPresent || value.PreservedGrant != PermissionPresent || value.EffectiveChangeVerified {
		t.Fatalf("parallel grant was overlooked: %+v, %v", value, err)
	}
	read.EffectiveGrants = read.EffectiveGrants[:1]
	value, err = VerifyPermissions(target, read, now)
	if err != nil || value.EffectiveGrant != PermissionAbsent || value.PreservedGrant != PermissionPresent || !value.EffectiveChangeVerified {
		t.Fatalf("independently confirmed change was unavailable: %+v, %v", value, err)
	}
	read.EffectiveGrants = nil
	value, err = VerifyPermissions(target, read, now)
	if err != nil || value.PreservedGrant != PermissionAbsent || value.EffectiveChangeVerified {
		t.Fatalf("loss of lookup permitted verification: %+v, %v", value, err)
	}
}

// T-G13-b. An IAM attachment receipt proves just that attachment's state.
func TestVerifyPermissionsSeparatesIAMAttachmentAndEffectiveAccess(t *testing.T) {
	target, read, now := fixturePermissionReadback(t, "administrator")
	target.Attachment = fixtureID(t, 231)
	read.CompleteAttachments, read.CompleteEffectiveGrants = true, true
	read.Attachments = []domain.ProductID{fixtureID(t, 232)}
	read.EffectiveGrants = []EffectiveGrant{{ID: fixtureID(t, 232), Operation: "administrator"}}
	value, err := VerifyPermissions(target, read, now)
	if err != nil || value.Attachment != PermissionAbsent || !value.AttachmentVerified || value.EffectiveGrant != PermissionPresent || value.EffectiveChangeVerified {
		t.Fatalf("attachment receipt implied removal of all administrator access: %+v, %v", value, err)
	}
	read.CompleteEffectiveGrants = false
	value, err = VerifyPermissions(target, read, now)
	if err != nil || !value.AttachmentVerified || value.EffectiveGrant != PermissionUnknown || value.EffectiveChangeVerified {
		t.Fatalf("incomplete effective grant reader implied closure: %+v, %v", value, err)
	}
	value, err = VerifyPermissions(target, read, now.Add(target.Freshness))
	if err != nil || value.AttachmentVerified || value.Attachment != PermissionUnknown {
		t.Fatalf("stale read-back verified detachment: %+v, %v", value, err)
	}
	read.ReaderID = target.ChangeWriterID
	if value, err = VerifyPermissions(target, read, now); !errors.Is(err, ErrEvidence) || value.AttachmentVerified {
		t.Fatalf("write role was allowed to give independent evidence: %+v, %v", value, err)
	}
}

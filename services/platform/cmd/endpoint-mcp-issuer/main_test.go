package main

import (
	"context"
	"crypto/ed25519"
	"reflect"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

type testPolicySigner ed25519.PrivateKey

func (s testPolicySigner) Sign(_ context.Context, p []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.PrivateKey(s), p), nil
}

func TestIssueMCPPolicyUsesOnlyTheBoundJob(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Now().UTC().Truncate(time.Microsecond)
	binding := endpointprotocol.Binding{Organization: "org", Workspace: "ws", Environment: "env", Device: "device", Generation: 2}
	scope := issuerScope{Organization: "org", Workspace: "ws", Environment: "env", Cohort: "pilot"}
	signer := testPolicySigner(private)
	job := policyJob{Binding: binding, Cohort: "pilot", Revision: 17, IntentRevision: 3, IssuedAt: issued, Rules: []endpointprotocol.MCPSelector{{Client: "claude_code", Adapter: endpointprotocol.MCPAdapterMacOS, Tool: "mcp__corp__List", Mode: "monitor"}}}
	signed, err := issuePolicy(context.Background(), scope, job, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := signed.AuthenticatedMCPPolicyFor(public, binding, issued)
	if !ok || p.Revision != 17 || p.IntentRevision != 3 || p.ExpiresAt.Sub(p.IssuedAt) != 24*time.Hour || !reflect.DeepEqual(p.Rules, job.Rules) {
		t.Fatalf("policy = %#v, valid = %v", p, ok)
	}
	job.Rules = []endpointprotocol.MCPSelector{}
	job.Revision++
	signed, err = issuePolicy(context.Background(), scope, job, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	p, ok = signed.AuthenticatedMCPPolicyFor(public, binding, issued)
	if !ok || p.Revision != 18 || p.Rules == nil || len(p.Rules) != 0 {
		t.Fatalf("rollback = %#v, valid = %v", p, ok)
	}
	job.Cohort = "production"
	if _, err := issuePolicy(context.Background(), scope, job, public, signer); err == nil {
		t.Fatal("signed a different cohort")
	}
	job.Cohort = scope.Cohort
	job.Binding.Organization = "other"
	if _, err := issuePolicy(context.Background(), scope, job, public, signer); err == nil {
		t.Fatal("signed a different tenant")
	}
}

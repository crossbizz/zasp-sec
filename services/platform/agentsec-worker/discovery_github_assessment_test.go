package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
)

type githubAssessmentProviderStub struct {
	discoveryCollectionAPIStub
	assessments int
}

func (stub *githubAssessmentProviderStub) AssessSelectedNPMLock(ctx context.Context, token []byte, target githubdiscovery.SelectedRepositoryAssessment, check func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error, _ githubdiscovery.NPMAdvisorySnapshot) (githubdiscovery.NPMAssessment, error) {
	stub.assessments++
	if string(token) != "synthetic-github-installation-token" {
		return githubdiscovery.NPMAssessment{}, collection.ErrCredential
	}
	if err := check(ctx, target); err != nil {
		return githubdiscovery.NPMAssessment{}, err
	}
	return githubdiscovery.NPMAssessment{Subject: target.NPMAssessmentSubject, Coverage: "complete"}, nil
}

func TestDiscoveryAssessmentTR04RequiresExactGitHubCredentialAndEffect(t *testing.T) {
	now := time.Now().UTC()
	scope := discoveryCredentialScope(t)
	effectID := strings.Repeat("a", 64)
	credential := collection.CredentialRequest{
		Scope: scope, EffectID: effectID, IntegrationID: discoveryCredentialID(4).String(), ConnectionID: discoveryCredentialID(5).String(), JobID: discoveryCredentialID(6).String(),
		Provider: collection.ProviderGitHub, Class: collection.CredentialGitHubInstallation, Reference: "ref:github/installation/123456",
		ExpectedSubject: collection.SubjectBinding{Kind: "github_installation", ID: "123456"},
	}
	envelope := discoveryCredentialEnvelope{
		Version: discoveryCredentialEnvelopeVersion, Provider: credential.Provider, SubjectKind: credential.ExpectedSubject.Kind, SubjectID: credential.ExpectedSubject.ID,
		ExpiresAt: now.Add(time.Minute), BearerToken: []byte("synthetic-github-installation-token"),
	}
	raw, err := encodeDiscoveryCredentialEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	material, err := collection.NewCredentialMaterial(credential, raw, envelope.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	defer material.Destroy()
	delegate := &githubAssessmentProviderStub{}
	api := &discoveryBearerCollectionAPI{provider: collection.ProviderGitHub, github: delegate}
	target := githubdiscovery.SelectedRepositoryAssessment{
		NPMAssessmentSubject: githubdiscovery.NPMAssessmentSubject{Scope: scope, RepositoryID: 101, Revision: strings.Repeat("b", 40), LockfilePath: "package-lock.json"},
		InstallationID:       123456, OwnerID: 501, Owner: "acme", Repository: "billing",
	}
	allowsSelection := false
	checkSelection := func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error {
		if !allowsSelection {
			return collection.ErrContract
		}
		return nil
	}
	ctx, cancel, err := collection.WithScopedProductEffect(context.Background(), effectID, scope, now.Add(time.Minute), func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if _, err := api.AssessGitHubRepository(context.Background(), material, credential, target, checkSelection, nil); err == nil || delegate.assessments != 0 {
		t.Fatalf("unbound effect reached provider: %v", err)
	}
	foreign := target
	foreign.InstallationID++
	if _, err := api.AssessGitHubRepository(ctx, material, credential, foreign, checkSelection, nil); err == nil || delegate.assessments != 0 {
		t.Fatalf("foreign installation reached provider: %v", err)
	}
	if _, err := api.AssessGitHubRepository(ctx, material, credential, target, checkSelection, nil); !errors.Is(err, collection.ErrContract) {
		t.Fatalf("missing selection did not stop scan: %v", err)
	}
	allowsSelection = true
	result, err := api.AssessGitHubRepository(ctx, material, credential, target, checkSelection, nil)
	if err != nil || result.Coverage != "complete" || result.Subject != target.NPMAssessmentSubject {
		t.Fatalf("valid assessment = %#v / %v", result, err)
	}
}

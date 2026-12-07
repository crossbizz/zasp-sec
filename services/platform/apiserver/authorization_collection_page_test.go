package apiserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type testAgentPageResolver struct {
	testing.TB
	targets []AuthorizationTarget
	after   []string
}

func (r *testAgentPageResolver) ResolveAuthorization(context.Context, RequestIdentity, RoutedOperation) (AuthorizationTargets, error) {
	r.Fatal("agent page must not resolve the full collection")
	return AuthorizationTargets{}, authorization.ErrUnavailable
}

func (r *testAgentPageResolver) resolveCollectionPage(_ context.Context, _ domain.Scope, kind, after string, limit int) ([]AuthorizationTarget, error) {
	if kind != "agent" {
		r.Fatalf("unexpected candidate kind %s", kind)
	}
	r.after = append(r.after, after)
	for index, target := range r.targets {
		if target.ID > after {
			return r.targets[index:min(index+limit, len(r.targets))], nil
		}
	}
	return nil, nil
}

func TestAuthorizationAgentPageUsesVisibleCursorAndLookahead(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	credential := CredentialBinding{Kind: CredentialBrowserSession, ID: "agent-page", Digest: [32]byte{3}}
	rev := authorization.Revision{OrganizationID: identity.Scope.OrganizationID().String(), Desired: 1, Applied: 1, Generation: 1, StoreID: "01K00000000000000000000001", ModelID: "01K00000000000000000000002"}
	deny := map[string]bool{}
	resolver := &testAgentPageResolver{TB: t}
	for n := range 100 {
		id := fmt.Sprintf("pid_50%06x-0000-4000-8000-%012d", n, n)
		resolver.targets = append(resolver.targets, AuthorizationTarget{Scope: identity.Scope, Kind: "agent", ID: id, Version: 1, SourceID: id})
		deny[id] = n < 59
	}
	checker := authorizationDecisionFunc(func(_ context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		return authorization.Decision{Allowed: !deny[request.ResourceID], ModelID: rev.ModelID}, nil
	})
	a := &OpenFGAAuthorizer{Reader: collectionTestRevisionRead(func(_ context.Context, _ string) (authorization.Revision, error) { return rev, nil }), Checker: checker, Resolver: resolver, StoreID: rev.StoreID, ModelID: rev.ModelID, AttestationKey: authorizationFixtureAttestor(t)}
	handler := &inventoryHTTPHandler{signingKey: bytes.Repeat([]byte{8}, 32)}
	route := RoutedOperation{OperationID: "listAgents"}
	page := func(query string, credential CredentialBinding) (RequestAuthorization, error) {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/agents?"+query, nil)
		ctx := withCollectionPageAuthorization(request.Context(), request, route.OperationID, handler)
		return a.Authorize(ctx, identity, credential, route)
	}
	first, err := page("limit=2", credential)
	if err != nil || !first.Collection || len(first.Allowed) < 3 || !reflect.DeepEqual(first.Allowed[:3], resolver.targets[59:62]) || len(first.Targets) >= len(resolver.targets) || len(resolver.after) < 2 {
		t.Fatalf("agent page targets=%d allowed=%d scans=%d, error=%v", len(first.Targets), len(first.Allowed), len(resolver.after), err)
	}
	bound := *handler
	bound.signingKey = authorizationCursorKey(context.WithValue(context.Background(), requestAuthorizationContextKey{}, first), handler.signingKey)
	cursor := bound.encodeCursor(identity.Scope, route.OperationID, InventoryKindAgent, "", 2, first.Allowed[1].ID)
	resolver.after = nil
	next, err := page("limit=2&cursor="+cursor, credential)
	if err != nil || len(next.Allowed) < 3 || !reflect.DeepEqual(next.Allowed[:3], resolver.targets[61:64]) || !reflect.DeepEqual(resolver.after, []string{first.Allowed[1].ID}) {
		t.Fatalf("next page targets=%d allowed=%d scans=%d, error=%v", len(next.Targets), len(next.Allowed), len(resolver.after), err)
	}
	resolver.after = nil
	credential.ID = "another-credential"
	if _, err := page("limit=2&cursor="+cursor, credential); !errors.Is(err, ErrRepositoryNotFound) || len(resolver.after) != 0 {
		t.Fatalf("foreign cursor reached candidate resolution, scans=%d, error=%v", len(resolver.after), err)
	}
	credential.ID = first.Credential.ID
	rev.Desired++
	rev.Applied++
	if _, err := page("limit=2&cursor="+cursor, credential); !errors.Is(err, ErrRepositoryNotFound) || len(resolver.after) != 0 {
		t.Fatalf("old revision cursor reached candidate resolution, scans=%d, error=%v", len(resolver.after), err)
	}
}

type testFindingPageResolver struct {
	target    AuthorizationTarget
	codeCloud bool
	pageCalls int
	fullCalls int
}

func (r *testFindingPageResolver) ResolveAuthorization(context.Context, RequestIdentity, RoutedOperation) (AuthorizationTargets, error) {
	r.fullCalls++
	return AuthorizationTargets{Targets: []AuthorizationTarget{r.target}, Collection: true, Complete: true}, nil
}

func (r *testFindingPageResolver) resolveCollectionPage(_ context.Context, _ domain.Scope, kind, after string, limit int) ([]AuthorizationTarget, error) {
	r.pageCalls++
	if kind != "finding" || after != "" || limit != 101 {
		return nil, authorization.ErrInvalid
	}
	if r.codeCloud {
		return nil, errFindingPageNeedsFullProof
	}
	return []AuthorizationTarget{r.target}, nil
}

func TestAuthorizationFindingPageUsesBoundedProofOnlyForLegacyRawReads(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBrowserSession
	credential := CredentialBinding{Kind: CredentialBrowserSession, ID: "finding-page", Digest: [32]byte{3}}
	rev := authorization.Revision{OrganizationID: identity.Scope.OrganizationID().String(), Desired: 1, Applied: 1, Generation: 1, StoreID: "01K00000000000000000000001", ModelID: "01K00000000000000000000002"}
	id := "pid_40000000-0000-4000-8000-000000000001"
	resolver := &testFindingPageResolver{target: AuthorizationTarget{Scope: identity.Scope, Kind: "finding", ID: id, Version: 1, SourceID: id}}
	checker := authorizationDecisionFunc(func(_ context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		return authorization.Decision{Allowed: request.ResourceID == id, ModelID: rev.ModelID}, nil
	})
	a := &OpenFGAAuthorizer{Reader: authorizationRevisionFixture{rev}, Checker: checker, Resolver: resolver, StoreID: rev.StoreID, ModelID: rev.ModelID, AttestationKey: authorizationFixtureAttestor(t)}
	handler := &riskHTTPHandler{signingKey: bytes.Repeat([]byte{8}, 32)}
	route := RoutedOperation{OperationID: "listFindings"}
	authorize := func(query string) (RequestAuthorization, error) {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/findings?"+query, nil)
		ctx := withCollectionPageAuthorization(request.Context(), request, route.OperationID, handler)
		return a.Authorize(ctx, identity, credential, route)
	}
	grant, err := authorize("limit=100")
	if err != nil || !grant.boundedFindingPage || resolver.pageCalls != 1 || resolver.fullCalls != 0 || len(grant.Allowed) != 1 {
		t.Fatalf("legacy raw page collected bounded=%v page=%d full=%d allowed=%d, error=%v", grant.boundedFindingPage, resolver.pageCalls, resolver.fullCalls, len(grant.Allowed), err)
	}
	grant.boundedFindingPage = false
	if _, err := authorizationProofJSON(grant); !errors.Is(err, ErrAuthorizationDenied) {
		t.Fatalf("changing the signed proof mode should be denied, got %v", err)
	}
	resolver.codeCloud = true
	grant, err = authorize("limit=100")
	if err != nil || grant.boundedFindingPage || resolver.pageCalls != 2 || resolver.fullCalls != 1 {
		t.Fatalf("mixed raw page collected bounded=%v page=%d full=%d, error=%v", grant.boundedFindingPage, resolver.pageCalls, resolver.fullCalls, err)
	}
	grant, err = authorize("limit=100&view=all")
	if err != nil || grant.boundedFindingPage || resolver.pageCalls != 2 || resolver.fullCalls != 2 {
		t.Fatalf("grouped queue collected bounded=%v page=%d full=%d, error=%v", grant.boundedFindingPage, resolver.pageCalls, resolver.fullCalls, err)
	}
}

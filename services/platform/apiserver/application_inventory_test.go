package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

func TestG03ApplicationInventoryBindsScopeAndExactSelector(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	applicationID := "pid_90000001-0000-4000-8000-000000000001"
	o, w, e := identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String()
	for _, test := range []struct {
		name, operation string
		args            []any
		allowed         bool
	}{
		{"list scope", "listApplications", []any{o, w, e, "", "", 25}, true},
		{"detail scope", "getApplication", []any{o, w, e, applicationID, "", 1}, true},
		{"other operation", "listFindings", []any{o, w, e, "", "", 25}, false},
		{"changed workspace", "listApplications", []any{o, o, e, "", "", 25}, false},
		{"detail through list", "listApplications", []any{o, w, e, applicationID, "", 1}, false},
		{"other app ID", "getApplication", []any{o, w, e, w, "", 1}, false},
		{"detail with cursor", "getApplication", []any{o, w, e, applicationID, w, 1}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			grant := RequestAuthorization{Identity: identity, Collection: true, OperationID: test.operation, PathParameters: map[string]string{"id": applicationID}}
			if got := authorizationStatementAllowed(grant, currentApplicationInventorySQL, test.args); got != test.allowed {
				t.Fatalf("statement allowed = %t, want %t", got, test.allowed)
			}
		})
	}
}

type applicationInventoryStub struct {
	inventoryRepositoryStub
	page  applicationInventoryPage
	calls int
}

func (stub *applicationInventoryStub) readApplicationInventory(context.Context, domain.Scope, string, string, int) (applicationInventoryPage, error) {
	stub.calls++
	return stub.page, nil
}

func TestG03ApplicationInventoryReadsCIOnlyAndDeniesUnavailable(t *testing.T) {
	const applicationID = "pid_10000001-0000-4000-8000-000000000001"
	row := applicationInventorySummary{ID: applicationID, Name: "CI-only service", Owner: "Support Platform", Version: 1, UpdatedAt: time.Now().UTC(), AssetCount: 0}
	repo := &applicationInventoryStub{page: applicationInventoryPage{Items: []applicationInventorySummary{row}}}
	handler, err := newInventoryHTTPHandler(repo, []byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, inventoryRequest(t, "listApplications", "https://app.zasp.test/api/v1/applications?limit=1"))
	var page struct{ Items []applicationInventorySummary }
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].ID != applicationID {
		t.Fatalf("unexpected application page: %d %s", response.Code, response.Body)
	}
	response = httptest.NewRecorder()
	repo.page = applicationInventoryPage{Items: []applicationInventorySummary{}}
	handler.ServeHTTP(response, inventoryRequest(t, "getApplication", "https://app.zasp.test/api/v1/applications/"+applicationID))
	if response.Code != http.StatusNotFound {
		t.Fatalf("inaccessible application status = %d", response.Code)
	}
	detail := applicationInventoryDetail{Application: row, Members: []applicationInventoryMember{}, Complete: true}
	repo.page.Detail = &detail
	if !validApplicationInventoryPage(repo.page, applicationID, "", 1) {
		t.Fatal("CI-only application with authorized evidence and no inventory was rejected")
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, inventoryRequest(t, "getApplication", "https://app.zasp.test/api/v1/applications/"+applicationID))
	var got applicationInventoryDetail
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &got) != nil || got.Application.Owner != row.Owner || got.Members == nil || len(got.Members) != 0 {
		t.Fatalf("unexpected application record: %d %s", response.Code, response.Body)
	}
}

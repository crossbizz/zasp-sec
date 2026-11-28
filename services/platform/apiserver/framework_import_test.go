package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

const testFrameworkImport = `{"key":"custom_internal","name":"Internal controls","edition":"v1","source_url":"https://policy.example/controls","license":"Internal use","controls":[{"id":"B.02","title":"Review access"},{"id":"A.01","title":"Assign an owner"}]}`

func TestDecodeCustomFramework(t *testing.T) {
	got, ok := decodeCustomFramework([]byte(testFrameworkImport))
	if !ok || len(got.Controls) != 2 || got.Controls[0].ID != "A.01" {
		t.Fatalf("valid framework did not produce canonical control order: %+v", got)
	}
	for name, input := range map[string]string{
		"duplicate edition field": strings.Replace(testFrameworkImport, `"edition":"v1"`, `"edition":"v1","edition":"v2"`, 1),
		"duplicate title field":   strings.Replace(testFrameworkImport, `"title":"Review access"`, `"title":"ignored","title":"Review access"`, 1),
		"duplicate control ID":    strings.Replace(testFrameworkImport, "A.01", "B.02", 1),
		"built-in key":            strings.Replace(testFrameworkImport, "custom_internal", "mitre_atlas", 1),
		"tenant ID":               strings.Replace(testFrameworkImport, `"name":`, `"organization_id":"other","name":`, 1),
		"imported evidence":       strings.Replace(testFrameworkImport, `"title":`, `"verified":true,"title":`, 1),
		"mistyped key":            strings.Replace(testFrameworkImport, `"title":`, `"Title":`, 1),
		"blank name":              strings.Replace(testFrameworkImport, "Internal controls", " ", 1),
		"control character":       strings.Replace(testFrameworkImport, "Review access", `Review\naccess`, 1),
		"non-printable label":     strings.Replace(testFrameworkImport, "Review access", "Review\u202eaccess", 1),
		"oversized title":         strings.Replace(testFrameworkImport, "Review access", strings.Repeat("é", 241), 1),
		"source credentials":      strings.Replace(testFrameworkImport, "//policy", "//user:password@policy", 1),
		"plaintext source":        strings.Replace(testFrameworkImport, "https:", "http:", 1),
		"invalid source":          strings.Replace(testFrameworkImport, "https://policy", "/policy", 1),
		"invalid source port":     strings.Replace(testFrameworkImport, "policy.example", "policy.example:65536", 1),
		"empty controls":          strings.Replace(testFrameworkImport, `[{"id":"B.02","title":"Review access"},{"id":"A.01","title":"Assign an owner"}]`, `[]`, 1),
		"trailing value":          testFrameworkImport + "{}",
		"malformed utf8":          strings.Replace(testFrameworkImport, "Review access", string([]byte{0xff}), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := decodeCustomFramework([]byte(input)); ok {
				t.Fatal("accepted invalid import")
			}
		})
	}
	if !validCustomFrameworkText(strings.Repeat("é", 240), 240) {
		t.Fatal("title length counts Unicode characters")
	}
}

func TestFrameworkImportRequiresCurrentOrganizationGrant(t *testing.T) {
	i := fixtureRequestIdentity(t)
	i.FreshAuthenticated = true
	i.Permissions = []string{"manage_identity"}
	handler := &complianceHTTPHandler{}
	for name, grant := range map[string]*RequestAuthorization{
		"legacy identity": nil,
		"view only":       {OperationID: "listComplianceEditions", Identity: i, Credential: CredentialBinding{Kind: CredentialBrowserSession}},
		"no org target":   {OperationID: "importComplianceEdition", Identity: i, Credential: CredentialBinding{Kind: CredentialBrowserSession}},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/compliance/editions", strings.NewReader(testFrameworkImport))
			if grant != nil {
				r = r.WithContext(context.WithValue(r.Context(), requestAuthorizationContextKey{}, *grant))
			}
			w := httptest.NewRecorder()
			handler.importFrameworkEdition(w, r, i)
			if w.Code != http.StatusForbidden {
				t.Fatalf("import returned %d", w.Code)
			}
		})
	}
}

func TestFrameworkImportStatementScope(t *testing.T) {
	i := fixtureRequestIdentity(t)
	i.FreshAuthenticated = true
	org := i.Scope.OrganizationID().String()
	g := RequestAuthorization{
		OperationID: "importComplianceEdition",
		Identity:    i,
		Allowed:     []AuthorizationTarget{{Scope: i.Scope, Kind: "organization_identity", ID: org}},
	}
	args := []any{org, i.Scope.WorkspaceID().String(), i.Scope.EnvironmentID().String(), i.PrincipalID.String(), testFrameworkImport, complianceHTTPJobID}
	if handled, allowed := productStatementAllowed(g, importFrameworkEditionSQL, args); !handled || !allowed {
		t.Fatal("expected import to bind selected organization, user, and audited write")
	}
	for _, pos := range []int{0, 1, 2, 3, 5} {
		original := args[pos]
		args[pos] = "other"
		if _, allowed := productStatementAllowed(g, importFrameworkEditionSQL, args); allowed {
			t.Fatalf("accepted foreign or invalid argument at %d", pos)
		}
		args[pos] = original
	}
	g.Identity.FreshAuthenticated = false
	if _, allowed := productStatementAllowed(g, importFrameworkEditionSQL, args); allowed {
		t.Fatal("accepted stale session")
	}
}

func TestComplianceBodyLimitRemainsSmallOutsideImport(t *testing.T) {
	raw := strings.Repeat("x", 1025)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if _, err := complianceRequestBody(req); err != ErrRepositoryOperation {
		t.Fatal("existing export/grant body limit changed")
	}
	p, _ := decodeCustomFramework([]byte(testFrameworkImport))
	ctrl := p.Controls[1]
	p.Controls = nil
	for n := range 1001 {
		ctrl.ID = "A" + strconv.Itoa(n)
		p.Controls = append(p.Controls, ctrl)
	}
	body, _ := json.Marshal(p)
	if _, valid := decodeCustomFramework(body); valid {
		t.Fatal("accepted more than 1,000 controls")
	}
}

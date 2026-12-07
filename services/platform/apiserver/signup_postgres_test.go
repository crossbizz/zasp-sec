package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

const (
	signupTestOrigin     = "https://signup.example.test"
	signupTestProject    = "project-test-signup"
	signupTestEmail      = "alex@example.test"
	signupTestSeedOrg    = "organization-test-northstar"
	signupTestSeedMember = "member-test-northstar"
	signupTestNewOrg     = "organization-test-signup"
	signupTestNewMember  = "member-test-signup"
)

type signupProviderFixture struct {
	mu            sync.Mutex
	created       map[string]any
	creates       int
	exchanges     int
	verifies      int
	sessionSelect map[string]string
}

func (fixture *signupProviderFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	var args map[string]any
	if r.Method == http.MethodPost && json.NewDecoder(r.Body).Decode(&args) != nil {
		w.WriteHeader(400)
		return
	}
	var data map[string]any
	switch r.URL.Path {
	case "/v1/b2b/oauth/discovery/authenticate":
		fixture.verifies++
		var candidates []any
		email := signupTestEmail
		switch args["discovery_oauth_token"] {
		case "signup-first", "signup-duplicate":
		case "signin-existing", "switch-paid":
			candidates = append(candidates, fixture.discoveryCandidate(signupTestSeedOrg, signupTestSeedMember))
			candidates = append(candidates, fixture.discoveryCandidate(signupTestNewOrg, signupTestNewMember))
			candidates = append(candidates, fixture.discoveryCandidate("organization-test-unknown", "member-test-unknown"))
		case "switch-different":
			email = "different@example.test"
		default:
			w.WriteHeader(400)
			return
		}
		data = map[string]any{"status_code": 200, "provider_type": "google", "email_address": email, "discovered_organizations": candidates,
			"intermediate_session_token": "intermediate-fixture", "intermediate_session_token_expires_at": time.Now().UTC().Add(9 * time.Minute)}
	case "/v1/b2b/discovery/organizations/create":
		if fixture.created != nil {
			w.WriteHeader(409)
			return
		}
		fixture.creates++
		fixture.created = map[string]any{"organization_id": signupTestNewOrg}
		for _, key := range []string{"organization_external_id", "organization_slug", "trusted_metadata", "email_jit_provisioning", "oauth_tenant_jit_provisioning", "sso_jit_provisioning"} {
			fixture.created[key] = args[key]
		}
		data = fixture.session(signupTestNewOrg, signupTestNewMember, fixture.created)
	case "/v1/b2b/discovery/intermediate_sessions/exchange":
		fixture.exchanges++
		switch args["organization_id"] {
		case signupTestSeedOrg:
			data = fixture.session(signupTestSeedOrg, signupTestSeedMember, map[string]any{"organization_id": signupTestSeedOrg})
		case signupTestNewOrg:
			data = fixture.session(signupTestNewOrg, signupTestNewMember, fixture.created)
		default:
			w.WriteHeader(403)
			return
		}
	case "/v1/b2b/sessions/authenticate":
		jwt, _ := args["session_jwt"].(string)
		organization := fixture.sessionSelect[jwt]
		switch organization {
		case signupTestSeedOrg:
			data = fixture.session(organization, signupTestSeedMember, map[string]any{"organization_id": organization})
		case signupTestNewOrg:
			data = fixture.session(organization, signupTestNewMember, fixture.created)
		default:
			w.WriteHeader(401)
			return
		}
	case "/v1/b2b/organizations/" + signupTestNewOrg + "/members/" + signupTestNewMember:
		data = map[string]any{"status_code": 200, "member": fixture.member(signupTestNewOrg, signupTestNewMember)}
	default:
		if fixture.created != nil && r.URL.Path == "/v1/b2b/organizations/"+fixture.created["organization_external_id"].(string) {
			data = map[string]any{"status_code": 200, "organization": fixture.created}
		} else {
			w.WriteHeader(404)
			return
		}
	}
	_ = json.NewEncoder(w).Encode(data)
}

func (fixture *signupProviderFixture) member(org, member string) map[string]any {
	return map[string]any{"member_id": member, "organization_id": org, "status": "active", "email_address": signupTestEmail, "email_address_verified": true}
}

func (fixture *signupProviderFixture) discoveryCandidate(org, member string) map[string]any {
	return map[string]any{"member_authenticated": true, "organization": map[string]string{"organization_id": org},
		"membership": map[string]any{"type": "active_member", "member": fixture.member(org, member)}}
}

func (fixture *signupProviderFixture) session(org, member string, orgObject map[string]any) map[string]any {
	jwt := "fixture." + strings.TrimPrefix(org, "organization-test-") + ".proof"
	fixture.sessionSelect[jwt] = org
	now := time.Now().UTC().Truncate(time.Second)
	return map[string]any{"status_code": 200, "member_authenticated": true, "session_jwt": jwt, "member_id": member, "member": fixture.member(org, member),
		"organization": orgObject, "member_session": map[string]any{"member_session_id": "member-session-" + member, "organization_id": org,
			"member_id": member, "started_at": now, "expires_at": now.Add(time.Hour), "authentication_factors": []any{map[string]string{"type": "oauth"}}}}
}

func TestSignupDiscoverySessionInstalledPostgres(t *testing.T) {
	if os.Getenv("ZASP_P7_MODEL_TEST") != "1" {
		t.Skip("requires disposable local OpenFGA")
	}
	ctx, owner := startBaselineDatabase(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	connAs := func(role string) *pgx.Conn {
		t.Helper()
		config := owner.Config().Copy()
		config.User = role
		connection, err := pgx.ConnectConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.Close(context.Background()) })
		return connection
	}

	client, fga := newAuthorizationProjectionFGA(t)
	writer, err := authorization.NewOpenFGATupleWriter(client, fga)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig, err := pgxpool.ParseConfig(owner.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.ConnConfig = owner.Config().Copy()
	poolConfig.ConnConfig.User = "zasp_svc_outbox"
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	projection, err := authorization.NewPostgresProjectionRepository(pool)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(o string) {
		t.Helper()
		receipt, err := authorization.Reconcile(ctx, projection, writer, o, fga.StoreID, fga.ModelID)
		if err != nil || !receipt.Applied {
			t.Fatalf("OpenFGA projection was not applied: %v", err)
		}
	}

	first := fixtureRequestIdentity(t)
	o, w, e, p := first.Scope.OrganizationID().String(), first.Scope.WorkspaceID().String(), first.Scope.EnvironmentID().String(), first.PrincipalID.String()
	exec(`INSERT INTO public.zasp_organizations(id,name,domain) VALUES($1,'Northstar','northstar.invalid')`, o)
	exec(`INSERT INTO public.zasp_workspaces(id,organization_id,name) VALUES($1,$2,'Default')`, w, o)
	exec(`INSERT INTO public.zasp_environments(id,organization_id,workspace_id,name,environment_class) VALUES($1,$2,$3,'Production','production')`, e, o, w)
	exec(`INSERT INTO public.zasp_identity_memberships(principal_id,organization_id,organization_reference,member_reference,role) VALUES($1,$2,$3,$4,'read_only_viewer')`, p, o, signupTestSeedOrg, signupTestSeedMember)
	exec(`INSERT INTO public.zasp_authorized_scopes(principal_id,organization_id,workspace_id,environment_id,label,permissions,is_default) VALUES($1,$2,$3,$4,'Production','["view"]',true)`, p, o, w, e)
	exec(`SELECT zasp_authorization79.configure($1,$2,$3)`, o, fga.StoreID, fga.ModelID)
	exec(`SELECT zasp_org_plan.operator_set($1,'startup',clock_timestamp()-interval '1 day',
	  clock_timestamp()+interval '1 year','fixture-order','Signup test fixture',0,'{}',false,NULL)`, o)
	apply(o)

	fixture := &signupProviderFixture{sessionSelect: map[string]string{}}
	vendor := httptest.NewServer(fixture)
	defer vendor.Close()
	deployment := authorization.IdentityDeployment{PublicOrigin: signupTestOrigin, ProviderBaseURL: vendor.URL, ProjectID: signupTestProject, ConfiguredOrganization: signupTestSeedOrg, Mode: "saas"}
	audience, err := deployment.Audience()
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{0x76}, 32)
	sessionKey, _ := authorization.NewIdentitySessionKey(seed)
	webhookKey, _ := authorization.NewIdentityWebhookKey(seed)
	exec(`SELECT zasp_authorization80_identity.register_session($1,$2,$3,$4,'zasp_svc_api','')`, sessionKey.Version(), sessionKey.Verifier(), audience, signupTestProject)
	exec(`SELECT zasp_authorization80_identity.register_webhook($1,$2,$3,$4,'zasp_svc_api','')`, webhookKey.Version(), webhookKey.Verifier(), audience, signupTestProject)
	api := connAs("zasp_svc_api")
	db, err := NewPostgresJSONDatabase(&authorizationConnectionDriver{conn: api})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(db)
	if err != nil {
		t.Fatal(err)
	}
	authenticate, err := NewStytchOAuthAuthenticator(vendor.URL, signupTestProject, "secret-fixture-only", time.Second, func() time.Time { return time.Now().UTC().Truncate(time.Millisecond) })
	if err != nil {
		t.Fatal(err)
	}
	pinnedURL := vendor.URL + "/v1/b2b/public/oauth/google/start"
	pinned, err := NewRepositoryIdentityProviderWithStart(authenticate, repo, repo, pinnedURL, "public-token-fixture", signupTestSeedOrg, signupTestOrigin+"/auth/callback")
	if err != nil {
		t.Fatal(err)
	}
	if err = pinned.RequireNativeIdentity(seed, deployment); err != nil {
		t.Fatal(err)
	}
	service, err := NewProductionDiscoverySessions(pinned, pinnedURL, "public-token-fixture", signupTestOrigin, bytes.Repeat([]byte{0x12}, 64), true, fga.StoreID, fga.ModelID)
	if err != nil {
		t.Fatal(err)
	}
	newSurface := func(discovery *DiscoverySessions) http.Handler {
		t.Helper()
		router, err := NewComposition(Dependencies{Session: &sessionHTTPHandler{repository: repo, provider: pinned, cookie: CookiePolicy{DiscoverySessions: discovery}},
			Identity: &identityHTTPHandler{}, Inventory: &coreHTTPHandler{}, Risk: &riskHTTPHandler{}, Workflow: &workflowHTTPHandler{}, Connector: &connectorHTTPHandler{}})
		if err != nil {
			t.Fatal(err)
		}
		surface, err := NewProductMiddleware(ProductSecurity{PublicOrigin: signupTestOrigin, MaximumBodyBytes: 16384, Authenticate: repo.Authenticate,
			GenerateCorrelationID: func() string { return o }}, router)
		if err != nil {
			t.Fatal(err)
		}
		return surface
	}
	surface := newSurface(service)
	request := func(handler http.Handler, method, path, body, key, csrf, scope string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, signupTestOrigin+path, strings.NewReader(body))
		req = req.WithContext(WithVerifiedDiscoveryClientAddress(ctx, "192.0.2.44"))
		req.Header.Set("Origin", signupTestOrigin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if scope != "" {
			req.Header.Set("X-Zasp-Expected-Scope", scope)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	readCookie := func(out *httptest.ResponseRecorder, name string) *http.Cookie {
		t.Helper()
		for _, cookie := range out.Result().Cookies() {
			if cookie.Name == name {
				return cookie
			}
		}
		t.Fatalf("response %d missing %s", out.Code, name)
		return nil
	}
	const route = "/api/v1/session/discovery"
	parseStart := func(out *httptest.ResponseRecorder) (*http.Cookie, string) {
		t.Helper()
		var body map[string]string
		if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &body) != nil {
			t.Fatalf("start status=%d", out.Code)
		}
		redirect, err := url.Parse(body["redirect_url"])
		if err != nil {
			t.Fatal("malformed provider redirect")
		}
		callback, err := url.Parse(redirect.Query().Get("discovery_redirect_url"))
		if err != nil {
			t.Fatal("malformed provider callback")
		}
		cookie := readCookie(out, discoveryCookie)
		if !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.SameSite != http.SameSiteLaxMode {
			t.Fatal("pre-auth cookie security")
		}
		return cookie, callback.Query().Get("state")
	}
	start := func(handler http.Handler, mode string) (*http.Cookie, string) {
		t.Helper()
		return parseStart(request(handler, http.MethodPost, route+"/start", `{"mode":"`+mode+`"}`, "", "", ""))
	}
	verify := func(handler http.Handler, state, token string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		return request(handler, http.MethodPost, route+"/verify", `{"state":"`+state+`","token":"`+token+`"}`, "", "", "", cookies...)
	}
	disc, state := start(surface, "signup")
	out := verify(surface, state, "signup-first")
	if out.Code != 410 {
		t.Fatalf("missing cookie verification status %d", out.Code)
	}
	out = verify(surface, "invalid", "signup-first", disc)
	if out.Code != 400 {
		t.Fatalf("mismatched state verification status %d", out.Code)
	}
	out = verify(surface, state, "signup-first", disc)
	var view discoveryFlow
	if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &view) != nil || !view.CanCreate || len(view.Organizations) != 0 {
		t.Fatalf("verified chooser status %d", out.Code)
	}
	if strings.Contains(out.Body.String(), signupTestEmail) || out.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("verification response policy")
	}
	out = verify(surface, state, "signup-first", disc)
	if out.Code != 400 {
		t.Fatalf("replayed verification status %d", out.Code)
	}
	const create = `{"create":{"kind":"team","name":"Alex Team"}}`
	out = request(surface, http.MethodPost, route+"/complete", create, "signup-original-key", "", "", disc)
	if out.Code != 202 {
		t.Fatalf("signup provisioning status %d body=%q", out.Code, out.Body.String())
	}
	var newOrg string
	if err = owner.QueryRow(ctx, `SELECT organization_id FROM zasp_discovery_signup.reservations`).Scan(&newOrg); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		query string
		want  int
	}{
		{`SELECT count(*) FROM public.zasp_organizations WHERE id=$1 AND name='Alex Team' AND domain LIKE '%.invalid'`, 1},
		{`SELECT count(*) FROM public.zasp_workspaces WHERE organization_id=$1 AND name='Default'`, 1},
		{`SELECT count(*) FROM public.zasp_environments WHERE organization_id=$1`, 3},
		{`SELECT count(*) FROM public.zasp_data_controls WHERE organization_id=$1 AND collection_mode='metadata_only'`, 3},
		{`SELECT count(*) FROM public.zasp_identity_memberships WHERE organization_id=$1 AND role='organization_admin' AND active`, 1},
		{`SELECT count(*) FROM zasp_authorization79.outbox WHERE organization_id=$1`, 1},
		{`SELECT count(*) FROM zasp_org_plan.grants WHERE organization_id=$1 AND tier='free' AND source='signup'`, 1},
	} {
		var count int
		if err = owner.QueryRow(ctx, check.query, newOrg).Scan(&count); err != nil || count != check.want {
			t.Fatalf("provisioning invariant count=%d expected=%d error=%v", count, check.want, err)
		}
	}
	if _, err = api.Exec(ctx, `SELECT * FROM zasp_discovery_signup.reservations`); err == nil {
		t.Fatal("API read the reservation table")
	}
	if _, err = api.Exec(ctx, `SELECT zasp_discovery_signup.insert_owner($1,$2,$3,$4)`, newOrg, p, signupTestNewOrg, signupTestNewMember); err == nil {
		t.Fatal("API called the private member write helper")
	}
	apply(newOrg)
	out = request(surface, http.MethodGet, route, "", "", "", "", disc)
	if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &view) != nil || view.Status != "ready" {
		t.Fatalf("ready State status %d", out.Code)
	}
	out = request(surface, http.MethodPost, route+"/complete", create, "signup-original-key", "", "", disc)
	if out.Code != 200 {
		t.Fatalf("signup completion status %d body=%q", out.Code, out.Body.String())
	}
	session := readCookie(out, browserSessionCookie)
	identity, err := repo.Authenticate(ctx, Credential{Kind: CredentialBrowserSession, Value: session.Value})
	if err != nil || identity.Scope.OrganizationID().String() != newOrg {
		t.Fatalf("signup session target: %v", err)
	}
	out = request(surface, http.MethodPost, route+"/complete", create, "signup-original-key", "", "", disc)
	if out.Code != 200 || readCookie(out, browserSessionCookie).Value != session.Value {
		t.Fatalf("lost-response replay status %d", out.Code)
	}
	out = request(surface, http.MethodPost, route+"/complete", `{"create":{"kind":"personal"}}`, "signup-original-key", "", "", disc)
	if out.Code != 409 {
		t.Fatalf("changed idempotency input status %d", out.Code)
	}

	apply(newOrg)
	rotatedKey := append(bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x12}, 32)...)
	rotated, err := NewProductionDiscoverySessions(pinned, pinnedURL, "public-token-fixture", signupTestOrigin, rotatedKey, true, fga.StoreID, fga.ModelID)
	if err != nil {
		t.Fatal(err)
	}
	rotatedSurface := newSurface(rotated)
	other, otherState := start(rotatedSurface, "signup")
	if out = verify(rotatedSurface, otherState, "signup-duplicate", other); out.Code != 200 {
		t.Fatalf("duplicate identity status %d", out.Code)
	}
	out = request(rotatedSurface, http.MethodPost, route+"/complete", create, "signup-duplicate-key", "", "", other)
	if out.Code != 200 {
		t.Fatalf("duplicate reservation status %d body=%q", out.Code, out.Body.String())
	}
	duplicateCookie := readCookie(out, browserSessionCookie)
	duplicate, err := repo.Authenticate(ctx, Credential{Kind: CredentialBrowserSession, Value: duplicateCookie.Value})
	if err != nil || duplicate.Scope != identity.Scope || duplicate.PrincipalID != identity.PrincipalID {
		t.Fatal("duplicate signup reassigned membership")
	}
	fixture.mu.Lock()
	creates := fixture.creates
	fixture.mu.Unlock()
	if creates != 1 {
		t.Fatalf("provider created %d organizations", creates)
	}

	frozen := *service
	frozen.signup = false
	signinSurface := newSurface(&frozen)
	out = request(signinSurface, http.MethodPost, route+"/start", `{"mode":"signup"}`, "", "", "")
	if out.Code != 404 {
		t.Fatalf("frozen signup status %d", out.Code)
	}
	returning, returnState := start(signinSurface, "signin")
	out = verify(signinSurface, returnState, "signin-existing", returning)
	if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &view) != nil || len(view.Organizations) != 2 || view.CanCreate ||
		strings.Contains(out.Body.String(), "organization-test") {
		t.Fatalf("returning chooser status %d", out.Code)
	}

	out = request(signinSurface, http.MethodPost, route+"/complete", `{"organization_id":"`+o+`"}`, "separate-browser-key", "", "", returning)
	if out.Code != 200 {
		t.Fatalf("independent browser sign-in status %d", out.Code)
	}
	paidOtherBrowser := readCookie(out, browserSessionCookie)
	apply(o)
	session, identity = duplicateCookie, duplicate
	scope := expectedScopeValue(identity.Scope)
	for _, scenario := range []struct {
		token string
		want  int
	}{{"switch-different", 403}, {"switch-paid", 200}} {
		out = request(surface, http.MethodPost, "/api/v1/session/organization-switch/start", `{}`, "", identity.CSRFToken, scope, session)
		switchCookie, switchState := parseStart(out)
		out = verify(surface, switchState, scenario.token, switchCookie, session)
		if out.Code != scenario.want {
			t.Fatalf("switch verification status=%d expected=%d", out.Code, scenario.want)
		}
		if scenario.want != 200 {
			if _, err = repo.Authenticate(ctx, Credential{Kind: CredentialBrowserSession, Value: session.Value}); err != nil {
				t.Fatal("mismatched identity revoked current session")
			}
			continue
		}
		if json.Unmarshal(out.Body.Bytes(), &view) != nil || len(view.Organizations) != 1 || view.Organizations[0].ID != o || view.CanCreate {
			t.Fatal("switch chooser leaked unauthorized organizations")
		}
		out = request(surface, http.MethodPost, route+"/complete", `{"organization_id":"`+o+`"}`, "organization-switch-key", "", "", switchCookie, session)
		if out.Code != 200 {
			t.Fatalf("switch completion status=%d body=%q", out.Code, out.Body.String())
		}
		switched := readCookie(out, browserSessionCookie)
		paid, authErr := repo.Authenticate(ctx, Credential{Kind: CredentialBrowserSession, Value: switched.Value})
		if authErr != nil || paid.PrincipalID.String() != p || paid.Scope.OrganizationID().String() != o || switched.Value == session.Value {
			t.Fatal("switch did not produce a new session for the selected provider member")
		}
		if _, authErr = repo.Authenticate(ctx, Credential{Kind: CredentialBrowserSession, Value: session.Value}); authErr == nil {
			t.Fatal("old browser session still authenticated")
		}
		if _, authErr = repo.Authenticate(ctx, Credential{Kind: CredentialBrowserSession, Value: paidOtherBrowser.Value}); authErr != nil {
			t.Fatal("the switch revoked a separate browser already signed in to the target")
		}
	}
	// The verified provider identity cannot restore a revoked product owner.
	// A separate fixture administrator keeps the last-admin guard in force.
	admin, err := newWorkflowProductID()
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO public.zasp_identity_memberships(principal_id,organization_id,organization_reference,member_reference,role)
	 VALUES($1,$2,$3,'member-test-other-admin','organization_admin')`, admin, newOrg, signupTestNewOrg)
	exec(`UPDATE public.zasp_identity_memberships SET active=false
	 WHERE organization_id=$1 AND member_reference=$2`, newOrg, signupTestNewMember)
	revoked, revokedState := start(surface, "signup")
	if out = verify(surface, revokedState, "signup-duplicate", revoked); out.Code != 200 {
		t.Fatalf("verified provider with revoked product membership status %d", out.Code)
	}
	out = request(surface, http.MethodPost, route+"/complete", create, "signup-revoked-key", "", "", revoked)
	if out.Code != 403 {
		t.Fatalf("revoked membership status %d", out.Code)
	}
	var revokedCount int
	if err = owner.QueryRow(ctx, `SELECT count(*) FROM public.zasp_identity_memberships WHERE organization_id=$1 AND member_reference=$2 AND NOT active`, newOrg, signupTestNewMember).Scan(&revokedCount); err != nil || revokedCount != 1 {
		t.Fatalf("revoked owner was restored: count %d, error %v", revokedCount, err)
	}

	throttled, throttleState := start(surface, "signin")
	fixture.mu.Lock()
	verificationsBefore := fixture.verifies
	fixture.mu.Unlock()
	for i := 0; i < 5; i++ {
		out = verify(surface, "invalid", "signin-existing", throttled)
		if out.Code != 400 {
			t.Fatalf("invalid verification status %d", out.Code)
		}
	}
	out = verify(surface, throttleState, "signin-existing", throttled)
	if out.Code != 429 {
		t.Fatalf("verification threshold status %d", out.Code)
	}
	fixture.mu.Lock()
	verificationsAfter := fixture.verifies
	fixture.mu.Unlock()
	if verificationsBefore != verificationsAfter {
		t.Fatal("throttled or malformed verification called the provider")
	}

	expired, _ := start(surface, "signin")
	exec(`UPDATE zasp_discovery_signup.intents SET expires_at=clock_timestamp()-interval '1 second' WHERE handle=$1`, shaDiscovery(expired.Value))
	out = request(surface, http.MethodGet, route, "", "", "", "", expired)
	if out.Code != 410 {
		t.Fatalf("expired intent status %d", out.Code)
	}

	start(surface, "signin")
	start(surface, "signin")
	out = request(surface, http.MethodPost, route+"/start", `{"mode":"signin"}`, "", "", "")
	if out.Code != 429 || out.Header().Get("Retry-After") == "" {
		t.Fatalf("shared ingress threshold status %d", out.Code)
	}
	t.Log("Verified provider fixture, intact installed schema, exact member mapping, one organization/owner, native OpenFGA projection, key rotation with idempotent replay, frozen signup, atomic browser switch, and revoked owner containment")
}

package apiserver

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestManagedEnrollmentInstalledPostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	installedIdentityVerifiers(b)
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	admin := b.member("security_admin", "view", "manage_workflows")
	sponsor := b.member("read_only_viewer", "view")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	b.exec("INSERT INTO public.zasp_managed_endpoint_authority(verifier_key) VALUES($1) ON CONFLICT(singleton) DO UPDATE SET verifier_key=EXCLUDED.verifier_key", key)
	h := &identityHTTPHandler{repository: repo, managedEnrollmentKey: key, now: time.Now}

	now := time.Now().UTC()
	rootPublic, rootSigner, _ := ed25519.GenerateKey(rand.Reader)
	rootTemplate := &x509.Certificate{Subject: pkix.Name{CommonName: "Disposable group CA"}, SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootPublic, rootSigner)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	makeCRL := func(number int64, revoked ...x509.RevocationListEntry) []byte {
		t.Helper()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute),
			NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: revoked}, root, rootSigner)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	policy, _, _ := ed25519.GenerateKey(rand.Reader)
	mcpPolicy, _, _ := ed25519.GenerateKey(rand.Reader)
	deployment := managedEndpointDeployment{Cohort: "managed-fixture", Provider: "jamf", ProviderTenant: "pilot-tenant", ProviderGroup: "41",
		Sponsor: sponsor.identity.PrincipalID.String(), CA: rootDER, CRL: makeCRL(1), PolicyKey: policy, MCPPolicyKey: mcpPolicy}
	adminCall := func(operation, method, path, id, key, version string, payload any, want int) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		headers, params := map[string]string{}, map[string]string{}
		if id != "" {
			params["id"] = id
		}
		if key != "" {
			headers["Idempotency-Key"] = key
		}
		if version != "" {
			headers["If-Match"] = version
		}
		response := b.serve(h, admin, operation, method, path, params, string(body), headers)
		if response.Code != want {
			t.Fatalf("%s returned %d want %d: %s", operation, response.Code, want, response.Body.String())
		}
		return response
	}
	// Seed the disposable organization's contract as it changes from Free
	// to the compatibility state of a previously installed V9 customer.
	setFixtureFree := func(free bool) {
		b.exec(`INSERT INTO zasp_org_plan.grants(organization_id,revision,tier,source,effective_at,contract_reference,actor,reason)
		 SELECT $1,1,CASE WHEN $2 THEN 'free' END,CASE WHEN $2 THEN 'operator' ELSE 'compatibility' END,
		        '-infinity','','fixture','managed endpoint release fixture'
		 ON CONFLICT(organization_id,revision) DO UPDATE SET tier=EXCLUDED.tier,source=EXCLUDED.source`, b.o, free)
	}
	const deployments = endpointprotocol.ManagedEnrollmentPath + "/deployments"
	deploymentKey := "managed-create-" + b.id()
	setFixtureFree(true)
	denied := adminCall("createManagedEndpointDeployment", "POST", deployments, "", deploymentKey, "", deployment, 403)
	if !strings.Contains(denied.Body.String(), `"code":"plan_required"`) ||
		b.text("SELECT count(*)::text FROM public.zasp_managed_endpoint_groups WHERE organization_id=$1", b.o) != "0" {
		t.Fatal("Free plan admitted a managed deployment")
	}
	setFixtureFree(false)
	created := adminCall("createManagedEndpointDeployment", "POST", deployments, "", deploymentKey, "", deployment, 200)
	var scope struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(created.Body.Bytes(), &scope) != nil || !endpointprotocol.ManagedGroupID(scope.ID) || created.Header().Get("ETag") != `"0"` ||
		!validProductID(created.Header().Get("X-Audit-ID")) {
		t.Fatalf("invalid deployment receipt %s", created.Body.String())
	}
	rosterPath := deployments + "/" + scope.ID + "/roster"
	const assigned = "42000000-0000-4000-8000-000000000007"
	const unassigned = "42000000-0000-4000-8000-000000000008"
	roster := managedEndpointRoster{Devices: []string{assigned}}
	rosterKey := "managed-roster-" + b.id()
	for range 2 {
		updated := adminCall("replaceManagedEndpointRoster", "PUT", rosterPath, scope.ID, rosterKey, `"0"`, roster, 200)
		if updated.Header().Get("ETag") != `"1"` || strings.Contains(updated.Body.String(), assigned) {
			t.Fatal("roster idempotency or privacy drifted")
		}
	}
	adminCall("replaceManagedEndpointRoster", "PUT", rosterPath, scope.ID, "managed-stale-"+b.id(), `"0"`, roster, 409)

	makeLeaf := func(value string, serial int64) ([][]byte, ed25519.PrivateKey) {
		t.Helper()
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		uri, _ := url.Parse("urn:zasp:mdm-device:jamf:" + strings.TrimPrefix(scope.ID, "pid_") + ":" + value)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{URIs: []*url.URL{uri}, SerialNumber: big.NewInt(serial),
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}, root, pub, rootSigner)
		if err != nil {
			t.Fatal(err)
		}
		return [][]byte{der}, priv
	}
	chain, certKey := makeLeaf(assigned, 2)
	unknownChain, unknownKey := makeLeaf(unassigned, 3)
	_, endpointKey, _ := ed25519.GenerateKey(rand.Reader)
	_, wrongKey, _ := ed25519.GenerateKey(rand.Reader)
	makeToken := func() string {
		t.Helper()
		var seed [32]byte
		if _, err := rand.Read(seed[:]); err != nil {
			t.Fatal(err)
		}
		return "zasp_pat_" + base64.RawURLEncoding.EncodeToString(seed[:])
	}
	machineRouter := func(handler *identityHTTPHandler) http.Handler {
		t.Helper()
		router, err := NewRouter([]Operation{
			{Method: http.MethodPost, Pattern: endpointprotocol.ManagedEnrollmentChallengePath, OperationID: "challengeManagedEndpointEnrollment", Handler: handler},
			{Method: http.MethodPost, Pattern: endpointprotocol.ManagedEnrollmentPath, OperationID: "exchangeManagedEndpointEnrollment", Handler: handler},
		})
		if err != nil {
			t.Fatal(err)
		}
		return router
	}
	router := machineRouter(h)
	sendMachine := func(handler http.Handler, path string, payload endpointprotocol.ManagedEnrollmentRequest) *httptest.ResponseRecorder {
		body, err := json.Marshal(payload)
		if err != nil {
			panic(err)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)).WithContext(b.ctx)
		req.Header.Set("Content-Type", "application/json")
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		return resp
	}
	machineCall := func(op, path string, payload endpointprotocol.ManagedEnrollmentRequest, want int) *httptest.ResponseRecorder {
		t.Helper()
		resp := sendMachine(router, path, payload)
		if resp.Code != want {
			t.Fatalf("%s returned %d want %d: %s", op, resp.Code, want, resp.Body.String())
		}
		return resp
	}
	sign := func(chain [][]byte, certKey, deviceKey ed25519.PrivateKey, token, nonce string, generation uint64) endpointprotocol.ManagedEnrollmentRequest {
		t.Helper()
		input, err := endpointprotocol.SignManagedEnrollmentClaim(scope.ID, chain, managedProofDigest([]byte(token)), nonce, generation, certKey, deviceKey, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return input
	}
	challenge := func(chain [][]byte, certKey, deviceKey ed25519.PrivateKey, token string, generation uint64, want int) string {
		t.Helper()
		resp := machineCall("challengeManagedEndpointEnrollment", endpointprotocol.ManagedEnrollmentChallengePath, sign(chain, certKey, deviceKey, token, "", generation), want)
		if want != 200 {
			return ""
		}
		var nonce endpointprotocol.ManagedEnrollmentChallenge
		if json.Unmarshal(resp.Body.Bytes(), &nonce) != nil || !nonce.Valid(time.Now()) {
			t.Fatal("invalid challenge")
		}
		return nonce.Nonce
	}
	claim := func(input endpointprotocol.ManagedEnrollmentRequest, want int) endpointprotocol.ManagedEnrollment {
		t.Helper()
		resp := machineCall("exchangeManagedEndpointEnrollment", endpointprotocol.ManagedEnrollmentPath, input, want)
		var grant endpointprotocol.ManagedEnrollment
		if want == 200 && (json.Unmarshal(resp.Body.Bytes(), &grant) != nil || !grant.Valid(time.Now())) {
			t.Fatal("invalid device grant")
		}
		return grant
	}

	credential := makeToken()
	nonce := challenge(unknownChain, unknownKey, endpointKey, credential, 0, 200)
	claim(sign(unknownChain, unknownKey, endpointKey, credential, nonce, 0), 403)
	b.exec("UPDATE public.zasp_managed_endpoint_groups SET roster_refreshed_at=clock_timestamp()-interval '25 hours' WHERE id=$1", scope.ID)
	challenge(chain, certKey, endpointKey, credential, 0, 403)
	b.exec("UPDATE public.zasp_managed_endpoint_groups SET roster_refreshed_at=clock_timestamp() WHERE id=$1", scope.ID)

	nonce = challenge(chain, certKey, endpointKey, credential, 0, 200)
	initial := sign(chain, certKey, endpointKey, credential, nonce, 0)
	setFixtureFree(true)
	denied = machineCall("exchangeManagedEndpointEnrollment", endpointprotocol.ManagedEnrollmentPath, initial, 403)
	if !strings.Contains(denied.Body.String(), `"code":"plan_required"`) ||
		b.text("SELECT count(*)::text FROM public.zasp_endpoint_devices WHERE organization_id=$1", b.o) != "0" ||
		b.text("SELECT count(*)::text FROM public.zasp_product_api_tokens WHERE token_digest=public.digest($1,'sha256')", credential) != "0" {
		t.Fatal("Free plan admitted a managed device")
	}
	setFixtureFree(false)
	// Reuse the challenge rejected by the plan gate to prove its nonce and
	// device writes rolled back together.
	concurrent := sign(chain, certKey, endpointKey, credential, challenge(chain, certKey, endpointKey, credential, 0, 200), 0)
	secondDB := b.database("zasp_svc_api")
	if err := secondDB.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	secondRepo, err := NewPostgresRepository(secondDB)
	if err != nil {
		t.Fatal(err)
	}
	peer := &identityHTTPHandler{repository: secondRepo, managedEnrollmentKey: key, now: time.Now}
	peerRouter := machineRouter(peer)
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		second <- sendMachine(peerRouter, endpointprotocol.ManagedEnrollmentPath, concurrent)
	}()
	grant := claim(initial, 200)
	comparison := <-second
	var concurrentGrant endpointprotocol.ManagedEnrollment
	if comparison.Code != 200 || json.Unmarshal(comparison.Body.Bytes(), &concurrentGrant) != nil ||
		concurrentGrant.Binding != grant.Binding || concurrentGrant.CredentialID != grant.CredentialID {
		t.Fatalf("concurrent claim received %d: %s", comparison.Code, comparison.Body.String())
	}
	claim(initial, 409)
	retry := claim(sign(chain, certKey, endpointKey, credential, challenge(chain, certKey, endpointKey, credential, 0, 200), 0), 200)
	if grant.Binding != retry.Binding || grant.CredentialID != retry.CredentialID || grant.Generation != 1 || grant.Organization != b.o || grant.Workspace != b.w || grant.Environment != b.e {
		t.Fatal("retry minted or changed the scoped credential")
	}
	different := makeToken()
	claim(sign(chain, certKey, wrongKey, different, challenge(chain, certKey, wrongKey, different, 0, 200), 0), 403)

	if _, err := repo.Authenticate(b.ctx, Credential{Kind: CredentialBearerToken, Value: credential}); err != nil {
		t.Fatalf("enrolled PAT authentication: %v", err)
	}
	setFixtureFree(true)
	replay := adminCall("createManagedEndpointDeployment", "POST", deployments, "", deploymentKey, "", deployment, 200)
	if replay.Header().Get("X-Audit-ID") != created.Header().Get("X-Audit-ID") {
		t.Fatal("downgrade changed the existing deployment receipt")
	}
	renewed := claim(sign(chain, certKey, endpointKey, different, challenge(chain, certKey, endpointKey, different, 1, 200), 1), 200)
	if renewed.Device != grant.Device || renewed.Generation != 2 || renewed.CredentialID == grant.CredentialID {
		t.Fatal("invalid renewed generation")
	}
	if _, err := repo.Authenticate(b.ctx, Credential{Kind: CredentialBearerToken, Value: credential}); err == nil {
		t.Fatal("superseded PAT still authenticates")
	}
	if _, err := repo.Authenticate(b.ctx, Credential{Kind: CredentialBearerToken, Value: different}); err != nil {
		t.Fatalf("renewed PAT authentication: %v", err)
	}

	api := b.login("zasp_svc_api")
	if _, err := api.Exec(b.ctx, `SELECT verifier_key FROM public.zasp_managed_endpoint_authority`); err == nil {
		t.Fatal("normal API role read enrollment key")
	}
	if _, err := api.Exec(b.ctx, `SELECT zasp_authorization80.managed_endpoint_claim($1,$2,$2,$3,$2,0,$2,$4,$2,$2,$2)`, scope.ID, strings.Repeat("0", 64), base64.StdEncoding.EncodeToString(policy), time.Now().Unix()+60); err == nil {
		t.Fatal("normal API role bypassed certificate verifier")
	}

	refreshed := managedEndpointRoster{Devices: []string{assigned}, CRL: makeCRL(2, x509.RevocationListEntry{SerialNumber: big.NewInt(2), RevocationTime: now.Add(-time.Second)})}
	adminCall("replaceManagedEndpointRoster", "PUT", rosterPath, scope.ID, "managed-crl-"+b.id(), `"1"`, refreshed, 200)
	challenge(chain, certKey, endpointKey, different, 2, 403)
	if state := b.text("SELECT state FROM public.zasp_endpoint_devices WHERE id=$1", grant.Device); state != "retired" {
		t.Fatalf("revoked device state %s", state)
	}
	if _, err := repo.Authenticate(b.ctx, Credential{Kind: CredentialBearerToken, Value: different}); err == nil {
		t.Fatal("revoked certificate retained an active credential")
	}
	nextChain, nextCert := makeLeaf(assigned, 4)
	nonce = challenge(nextChain, nextCert, endpointKey, different, 0, 200)
	adminCall("replaceManagedEndpointRoster", "PUT", rosterPath, scope.ID, "managed-remove-"+b.id(), `"2"`, managedEndpointRoster{Devices: []string{}}, 200)
	claim(sign(nextChain, nextCert, endpointKey, different, nonce, 0), 403)
	if state := b.text("SELECT state FROM public.zasp_endpoint_devices WHERE id=$1", grant.Device); state != "retired" {
		t.Fatalf("removed device state %s", state)
	}
}

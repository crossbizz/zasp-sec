package apiserver

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

const (
	discoveryCookie      = "__Host-zasp_discovery"
	discoveryWaitSeconds = 2
)

type discoveryClientAddressKey struct{}

// WithVerifiedDiscoveryClientAddress attaches the address from the existing
// trusted ingress validation after that validation succeeds.
func WithVerifiedDiscoveryClientAddress(ctx context.Context, address string) context.Context {
	return context.WithValue(ctx, discoveryClientAddressKey{}, address)
}

type DiscoverySessions struct {
	provider       discoveryIdentityProvider
	issuer         *identitySessionIssuer
	store          discoveryStore
	cipher         cipher.AEAD
	fingerprintKey []byte
	project        string
	origin         string
	host           string
	storeID        string
	modelID        string
	signup         bool
}

func NewProductionDiscoverySessions(provider *RepositoryIdentityProvider, authorizeURL, publicToken, origin string, key []byte, signup bool, storeID, modelID string) (*DiscoverySessions, error) {
	if provider == nil || provider.identityIssuer == nil || provider.identityIssuer.deployment.Mode != "saas" ||
		len(key) != 64 || !postLoginProjectionID.MatchString(storeID) || !postLoginProjectionID.MatchString(modelID) {
		return nil, ErrRepositoryConfiguration
	}
	auth, ok := provider.authenticator.(*StytchOAuthAuthenticator)
	if !ok {
		return nil, ErrRepositoryConfiguration
	}
	stytch, err := NewStytchDiscoveryProvider(auth, authorizeURL, publicToken, origin)
	if err != nil {
		return nil, err
	}
	address, err := url.Parse(origin)
	if err != nil || address.Scheme != "https" || address.Host == "" || address.Path != "" || address.String() != origin ||
		address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return nil, ErrRepositoryConfiguration
	}
	service := &DiscoverySessions{provider: stytch, issuer: provider.identityIssuer, store: discoveryStore{provider.identityIssuer.repository},
		fingerprintKey: append([]byte(nil), key[32:]...), project: auth.project, origin: origin, host: address.Host, signup: signup, storeID: storeID, modelID: modelID}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, ErrRepositoryConfiguration
	}
	service.cipher, err = cipher.NewGCM(block)
	if err != nil {
		return nil, ErrRepositoryConfiguration
	}
	return service, nil
}

// Go keeps the plaintext in request-local state. PostgreSQL sees only the
// sealed intent and the keyed, project-specific deduplication fingerprint.
type discoverySecrets struct {
	Verifier     string `json:"verifier,omitempty"`
	Intermediate string `json:"intermediate,omitempty"`
	Email        string `json:"email,omitempty"`
	OldToken     string `json:"old_token,omitempty"`
	OldCSRF      string `json:"old_csrf,omitempty"`
	OldOrg       string `json:"old_organization,omitempty"`
	OldPrincipal string `json:"old_principal,omitempty"`
	JWT          string `json:"jwt,omitempty"`
	ProviderOrg  string `json:"provider_organization,omitempty"`
	ProviderUser string `json:"provider_member,omitempty"`
	IssuedToken  string `json:"issued_token,omitempty"`
}

func (*discoverySecrets) String() string { return "[sealed Discovery state]" }

func (s *DiscoverySessions) derive(purpose, value string) []byte {
	mac := hmac.New(sha256.New, s.fingerprintKey)
	_, _ = mac.Write([]byte("zasp-discovery-v10\x00" + purpose + "\x00" + s.project + "\x00" + value))
	return mac.Sum(nil)
}

func (s *DiscoverySessions) seal(handle string, secrets discoverySecrets) (string, error) {
	raw, err := json.Marshal(secrets)
	if err != nil {
		return "", errDiscoveryUnavailable
	}
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", errDiscoveryUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(s.cipher.Seal(nonce, nonce, raw, []byte(handle))), nil
}

func (s *DiscoverySessions) unseal(handle, value string) (discoverySecrets, error) {
	var secrets discoverySecrets
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) < s.cipher.NonceSize()+s.cipher.Overhead() || len(raw) > 15000 {
		return secrets, errDiscoveryInvalid
	}
	payload, err := s.cipher.Open(nil, raw[:s.cipher.NonceSize()], raw[s.cipher.NonceSize():], []byte(handle))
	if err != nil || json.Unmarshal(payload, &secrets) != nil {
		return discoverySecrets{}, errDiscoveryInvalid
	}
	return secrets, nil
}

func shaDiscovery(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func discoveryPreAuthRoute(method, path string) bool {
	return (method == http.MethodGet && path == "/api/v1/session/discovery") ||
		(method == http.MethodPost && stringIn(path, "/api/v1/session/discovery/start", "/api/v1/session/discovery/verify", "/api/v1/session/discovery/complete"))
}

func (s *DiscoverySessions) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s == nil {
		writeProductionError(w, r, ErrRepositoryNotFound)
		return
	}
	if !s.sameOrigin(r) {
		writeDiscoveryError(w, r, errDiscoveryInvalid)
		return
	}
	var err error
	switch r.URL.Path {
	case "/api/v1/session/discovery/start":
		err = s.start(w, r, false)
	case "/api/v1/session/organization-switch/start":
		err = s.start(w, r, true)
	case "/api/v1/session/discovery/verify":
		err = s.verify(w, r)
	case "/api/v1/session/discovery":
		err = s.flow(w, r)
	case "/api/v1/session/discovery/complete":
		err = s.complete(w, r)
	default:
		err = ErrRepositoryNotFound
	}
	if errors.Is(err, errDiscoveryExpired) {
		clearDiscoveryCookie(w)
	}
	if err != nil {
		writeDiscoveryError(w, r, err)
	}
}

func (s *DiscoverySessions) sameOrigin(r *http.Request) bool {
	if r.URL.RawQuery != "" || r.Host != s.host || r.Header.Get("Authorization") != "" {
		return false
	}
	origins := r.Header.Values("Origin")
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(origins) > 1 || len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin") {
		return false
	}
	if len(origins) == 1 {
		return origins[0] == s.origin
	}
	return r.Method == http.MethodGet && len(sites) == 1
}

func (s *DiscoverySessions) start(w http.ResponseWriter, r *http.Request, switching bool) error {
	var input struct {
		Mode       string `json:"mode"`
		ReturnPath string `json:"return_to"`
	}
	if switching {
		var request struct {
			ReturnPath string `json:"return_to"`
		}
		if decodeProductionJSON(r, &request) != nil {
			return errDiscoveryInvalid
		}
		input.Mode, input.ReturnPath = "switch", request.ReturnPath
	} else if decodeProductionJSON(r, &input) != nil || !stringIn(input.Mode, "signup", "signin") {
		return errDiscoveryInvalid
	}
	if input.Mode == "signup" && !s.signup {
		return errDiscoveryDisabled
	}
	if input.ReturnPath == "" {
		input.ReturnPath = "/"
	}
	if input.ReturnPath != "/" {
		return errDiscoveryInvalid
	}

	address, _ := r.Context().Value(discoveryClientAddressKey{}).(string)
	ip := net.ParseIP(address)
	if ip == nil {
		return errDiscoveryUnavailable
	}
	handle, err := randomCredential()
	if err != nil {
		return errDiscoveryUnavailable
	}
	state, err := randomCredential()
	if err != nil {
		return errDiscoveryUnavailable
	}
	verifier, err := randomCredential()
	if err != nil {
		return errDiscoveryUnavailable
	}
	secret := discoverySecrets{Verifier: verifier}
	var oldOrg, oldPrincipal, oldDigest any
	if switching {
		identity, ok := IdentityFromRequest(r)
		cookie, cookieErr := r.Cookie(browserSessionCookie)
		if !ok || identity.CredentialKind != CredentialBrowserSession || !requestHasValidCSRF(r) ||
			cookieErr != nil || !validDiscoveryHandle(cookie.Value) {
			return errDiscoveryAuthentication
		}
		secret.OldToken, secret.OldCSRF = cookie.Value, identity.CSRFToken
		secret.OldOrg, secret.OldPrincipal = identity.Scope.OrganizationID().String(), identity.PrincipalID.String()
		oldOrg, oldPrincipal, oldDigest = secret.OldOrg, secret.OldPrincipal, shaDiscovery(secret.OldToken)
	}
	digest := shaDiscovery(handle)
	sealed, err := s.seal(digest, secret)
	if err != nil {
		return err
	}
	redirect, err := s.provider.StartURL(state, verifier)
	if err != nil {
		return err
	}
	previous, _ := browserDiscoveryHandle(r)
	_, err = s.store.call(r.Context(), identityDiscoveryOpen, digest, shaDiscovery(state), input.Mode, input.ReturnPath, sealed,
		hex.EncodeToString(s.derive("rate", ip.String())), oldOrg, oldPrincipal, oldDigest, previous)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: discoveryCookie, Value: handle, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	writeJSONValue(w, r, http.StatusOK, map[string]string{"redirect_url": redirect}, nil)
	return nil
}

func browserDiscoveryHandle(r *http.Request) (string, error) {
	cookies := r.CookiesNamed(discoveryCookie)
	if len(cookies) != 1 || !validDiscoveryHandle(cookies[0].Value) {
		return "", errDiscoveryExpired
	}
	return shaDiscovery(cookies[0].Value), nil
}

func clearDiscoveryCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: discoveryCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0)})
}

func discoveryLease() (string, error) {
	raw, err := randomCredential()
	if err != nil {
		return "", errDiscoveryUnavailable
	}
	return shaDiscovery(raw), nil
}

func (s *DiscoverySessions) verify(w http.ResponseWriter, r *http.Request) error {
	handle, err := browserDiscoveryHandle(r)
	if err != nil {
		return err
	}
	var input struct {
		Token string `json:"token"`
		State string `json:"state"`
	}
	if decodeProductionJSON(r, &input) != nil {
		return errDiscoveryInvalid
	}
	lease, err := discoveryLease()
	if err != nil {
		return err
	}
	ctx := r.Context()
	claimed, err := s.store.call(ctx, identityDiscoveryClaimVerify, handle, shaDiscovery(input.State), lease)
	if err != nil {
		return err
	}
	verificationErr := s.verifyClaimed(w, r, handle, lease, claimed, input.Token)
	if verificationErr != nil {
		// A failed or interrupted provider verification cannot keep the intent
		// leased for a different replica while the browser starts again.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_, releaseErr := s.store.call(cleanup, identityDiscoveryFinishVerify, handle, lease, nil, nil, nil, nil)
		if errors.Is(releaseErr, errDiscoveryRateLimited) {
			return releaseErr
		}
	}
	return verificationErr
}

func (s *DiscoverySessions) verifyClaimed(w http.ResponseWriter, r *http.Request, handle, lease string, claimed discoveryAction, token string) error {
	secrets, err := s.unseal(handle, claimed.Sealed)
	if err != nil {
		return err
	}
	if claimed.Mode == "signup" && !s.signup {
		return errDiscoveryDisabled
	}
	if !validDiscoveryToken(token) {
		return errDiscoveryInvalid
	}
	if !discoveryOldBrowser(r, secrets) {
		return errDiscoveryAuthentication
	}
	ctx := r.Context()
	verification, err := s.provider.AuthenticateDiscovery(ctx, token, secrets.Verifier)
	if err != nil {
		return err
	}
	if claimed.Mode == "switch" {
		var binding struct {
			Organization string `json:"organization"`
			Member       string `json:"member"`
		}
		database, dbErr := s.store.repository.nativeIdentityDatabase()
		if dbErr != nil {
			return errDiscoveryUnavailable
		}
		_, dbErr = database.identityTransaction(ctx, identityDiscoverySwitchBinding, []any{secrets.OldOrg, secrets.OldPrincipal, shaDiscovery(secrets.OldToken)}, func(raw json.RawMessage) error {
			if json.Unmarshal(raw, &binding) != nil || !validExactStytchReference(binding.Organization, "organization-") ||
				!validExactStytchReference(binding.Member, "member-") {
				return errDiscoveryAuthentication
			}
			return nil
		})
		if dbErr != nil {
			return errDiscoveryAuthentication
		}
		address, lookupErr := s.provider.VerifiedMemberAddress(ctx, binding.Organization, binding.Member)
		if lookupErr != nil {
			return lookupErr
		}
		if address != verification.Email {
			return errDiscoveryAuthentication
		}
	}
	secrets.Verifier = ""
	secrets.Intermediate, secrets.Email = verification.Intermediate, verification.Email
	sealed, err := s.seal(handle, secrets)
	if err != nil {
		return err
	}
	memberships, err := json.Marshal(verification.Memberships)
	if err != nil {
		return errDiscoveryUnavailable
	}
	flow, err := s.store.call(ctx, identityDiscoveryFinishVerify, handle, lease, verification.ExpiresAt, sealed,
		hex.EncodeToString(s.derive("signup-fingerprint", verification.Email)), string(memberships))
	if err != nil {
		return err
	}
	s.writeFlow(w, r, flow.discoveryFlow)
	return nil
}

func discoveryOldBrowser(r *http.Request, secrets discoverySecrets) bool {
	if secrets.OldToken == "" {
		return true
	}
	cookie, err := r.Cookie(browserSessionCookie)
	return err == nil && hmac.Equal([]byte(cookie.Value), []byte(secrets.OldToken))
}

func (s *DiscoverySessions) flow(w http.ResponseWriter, r *http.Request) error {
	handle, err := browserDiscoveryHandle(r)
	if err != nil {
		return err
	}
	flow, err := s.store.call(r.Context(), identityDiscoveryFlow, handle)
	if err != nil {
		return err
	}
	s.writeFlow(w, r, flow.discoveryFlow)
	return nil
}

func (s *DiscoverySessions) writeFlow(w http.ResponseWriter, r *http.Request, flow discoveryFlow) {
	flow.CanCreate = flow.CanCreate && s.signup
	if flow.Organizations == nil {
		flow.Organizations = []discoveryOrganization{}
	}
	if flow.Status == "provisioning" {
		flow.RetryAfterSeconds = discoveryWaitSeconds
	}
	writeJSONValue(w, r, http.StatusOK, flow, nil)
}

type discoveryCreate struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
}
type discoveryCompletionInput struct {
	OrganizationID string           `json:"organization_id,omitempty"`
	Create         *discoveryCreate `json:"create,omitempty"`
}

func (s *DiscoverySessions) complete(w http.ResponseWriter, r *http.Request) error {
	handle, err := browserDiscoveryHandle(r)
	if err != nil {
		return err
	}
	keyValues := r.Header.Values("Idempotency-Key")
	var shape map[string]json.RawMessage
	if len(keyValues) != 1 || len(keyValues[0]) < 16 || len(keyValues[0]) > 128 || !workflowKeyPattern.MatchString(keyValues[0]) ||
		decodeProductionJSON(r, &shape) != nil || len(shape) != 1 {
		return errDiscoveryInvalid
	}
	var input discoveryCompletionInput
	if organization, ok := shape["organization_id"]; ok {
		if json.Unmarshal(organization, &input.OrganizationID) != nil || !validProductID(input.OrganizationID) {
			return errDiscoveryInvalid
		}
	} else if create, ok := shape["create"]; ok {
		if decodeStrictIdentityAdministration(create, &input.Create) != nil || input.Create == nil {
			return errDiscoveryInvalid
		}
	} else {
		return errDiscoveryInvalid
	}
	if input.Create != nil {
		if !s.signup {
			return errDiscoveryDisabled
		}
		if input.Create.Kind == "personal" && input.Create.Name == "" {
			input.Create.Name = "Personal"
		}
		if !stringIn(input.Create.Kind, "personal", "team") || !validStytchName(input.Create.Name) {
			return errDiscoveryInvalid
		}
	}
	payload, err := json.Marshal(input)
	if err != nil {
		return errDiscoveryInvalid
	}
	lease, err := discoveryLease()
	if err != nil {
		return err
	}
	ctx := r.Context()
	claimed, err := s.store.call(ctx, identityDiscoveryClaimCompletion, handle, lease, shaDiscovery(keyValues[0]), shaDiscovery(string(payload)), input.OrganizationID, input.Create != nil, s.signup)
	if err != nil {
		return err
	}
	if claimed.Status == "provisioning" {
		writeDiscoveryProvisioning(w, r)
		return nil
	}
	secrets, err := s.unseal(handle, claimed.Sealed)
	if err != nil {
		return err
	}
	if !discoveryOldBrowser(r, secrets) {
		return errDiscoveryAuthentication
	}
	if claimed.Status == "issued" {
		if !validDiscoveryHandle(secrets.IssuedToken) {
			return errDiscoveryAuthentication
		}
		writeDiscoveryIssued(w, r, secrets.IssuedToken, claimed.ReturnPath)
		return nil
	}
	completionErr := s.finishCompletion(w, r, handle, lease, claimed, input, secrets)
	if completionErr != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_, _ = s.store.call(cleanup, identityDiscoveryDefer, handle, lease, nil, nil, nil, nil)
	}
	return completionErr
}

func (s *DiscoverySessions) finishCompletion(w http.ResponseWriter, r *http.Request, handle, lease string, claimed discoveryAction, input discoveryCompletionInput, secrets discoverySecrets) error {
	ctx := r.Context()
	reservation := claimed.discoveryReservation
	if input.Create != nil {
		id, err := newWorkflowProductID()
		if err != nil {
			return errDiscoveryUnavailable
		}
		nonce, err := discoveryLease()
		if err != nil {
			return err
		}
		reserved, err := s.store.call(ctx, identityDiscoveryReserve, handle, lease, id, input.Create.Name, input.Create.Kind, nonce)
		if err != nil {
			return err
		}
		if reserved.Status == "provisioning" {
			_, err = s.store.call(ctx, identityDiscoveryDefer, handle, lease, nil, nil, nil, nil)
			if err != nil {
				return err
			}
			writeDiscoveryProvisioning(w, r)
			return nil
		}
		reservation = reserved.discoveryReservation
	}

	verified, err := s.completeProvider(ctx, reservation, input.Create != nil, secrets)
	if err != nil {
		return err
	}
	secrets.JWT, secrets.ProviderOrg, secrets.ProviderUser = verified.JWT, verified.Principal.OrganizationReference(), verified.Principal.MemberReference()
	sealedProof, err := s.seal(handle, secrets)
	if err != nil {
		return err
	}
	// Persist the independently verified proof before a product write. The
	// next replica can revalidate it if this request loses its response.
	_, err = s.store.call(ctx, identityDiscoveryRemember, handle, lease, sealedProof)
	if err != nil {
		return err
	}

	state, err := s.issuer.repository.BeginIdentity(ctx, claimed.ReturnPath)
	if err != nil {
		return errDiscoveryUnavailable
	}
	attempt, err := s.issuer.repository.consumeIdentityAttempt(ctx, state)
	if err != nil {
		return errDiscoveryUnavailable
	}
	_, err = s.store.call(ctx, identityDiscoveryBindAttempt, handle, lease, attempt.AttemptID)
	if err != nil {
		return err
	}
	prepared, err := s.issuer.prepare(ctx, verified.Principal, attempt)
	if err != nil {
		return errDiscoveryAuthentication
	}

	org := reservation.OrganizationID
	if input.Create != nil {
		provisioned, provisionErr := s.store.call(ctx, identitySignupFinalize, handle, lease, claimed.Fingerprint, secrets.ProviderOrg, secrets.ProviderUser, string(prepared.envelope), s.storeID, s.modelID)
		if provisionErr != nil {
			return provisionErr
		}
		if provisioned.OrganizationID != org {
			return errDiscoveryAuthentication
		}
		if !provisioned.Ready {
			return s.deferProvisioning(w, r, handle, lease, sealedProof, org, secrets)
		}
	}

	resolverContext := context.WithValue(ctx, identityAdmissionContextKey{}, prepared)
	grant, err := s.issuer.repository.ResolveIdentity(resolverContext, verified.Principal)
	if err != nil || grant.Scope.OrganizationID().String() != org {
		return errDiscoveryAuthentication
	}
	issued, err := s.seal(handle, discoverySecrets{IssuedToken: prepared.token, OldToken: secrets.OldToken})
	if err != nil {
		return err
	}
	result, err := s.store.call(ctx, identityDiscoveryIssue, handle, lease, org, string(prepared.envelope), prepared.token, prepared.csrf, secrets.OldToken, secrets.OldCSRF, issued)
	if err != nil {
		return err
	}
	if result.Status == "provisioning" {
		return s.deferProvisioning(w, r, handle, lease, sealedProof, org, secrets)
	}
	if result.Status != "issued" || result.OrganizationID != org || result.PrincipalID != grant.PrincipalID.String() {
		return errDiscoveryAuthentication
	}
	writeDiscoveryIssued(w, r, prepared.token, claimed.ReturnPath)
	return nil
}

func (s *DiscoverySessions) deferProvisioning(w http.ResponseWriter, r *http.Request, handle, lease, sealedProof, org string, secrets discoverySecrets) error {
	_, err := s.store.call(r.Context(), identityDiscoveryDefer, handle, lease, sealedProof, org, secrets.ProviderOrg, secrets.ProviderUser)
	if err != nil {
		return err
	}
	writeDiscoveryProvisioning(w, r)
	return nil
}

func (s *DiscoverySessions) completeProvider(ctx context.Context, reservation discoveryReservation, create bool, secrets discoverySecrets) (discoveryProviderSession, error) {
	if secrets.JWT != "" {
		if reservation.ProviderOrganization != "" && (reservation.ProviderOrganization != secrets.ProviderOrg || reservation.ProviderMember != secrets.ProviderUser) {
			return discoveryProviderSession{}, errDiscoveryAuthentication
		}
		principal, err := s.provider.VerifySession(ctx, secrets.JWT, secrets.ProviderOrg, secrets.ProviderUser, secrets.Email)
		return discoveryProviderSession{Principal: principal, JWT: secrets.JWT}, err
	}
	if !create {
		return s.provider.ExchangeOrganization(ctx, secrets.Intermediate, reservation.ProviderOrganization, reservation.ProviderMember, secrets.Email)
	}
	organization, found, err := s.provider.FindReservedOrganization(ctx, reservation)
	if err != nil {
		return discoveryProviderSession{}, err
	}
	if reservation.ProviderOrganization != "" && (!found || organization != reservation.ProviderOrganization) {
		return discoveryProviderSession{}, errDiscoveryAuthentication
	}
	if found {
		return s.provider.ExchangeOrganization(ctx, secrets.Intermediate, organization, reservation.ProviderMember, secrets.Email)
	}
	return s.provider.CreateOrganization(ctx, secrets.Intermediate, reservation, secrets.Email)
}

func writeDiscoveryProvisioning(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "2")
	writeJSONValue(w, r, http.StatusAccepted, map[string]any{"status": "provisioning", "retry_after_seconds": discoveryWaitSeconds}, nil)
}

func writeDiscoveryIssued(w http.ResponseWriter, r *http.Request, token, path string) {
	http.SetCookie(w, &http.Cookie{Name: browserSessionCookie, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	clearDiscoveryCookie(w)
	writeJSONValue(w, r, http.StatusOK, map[string]string{"status": "ready", "next_path": path}, nil)
}

func writeDiscoveryError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errDiscoveryDisabled), errors.Is(err, ErrRepositoryNotFound):
		writeProductionError(w, r, ErrRepositoryNotFound)
	case errors.Is(err, errDiscoveryExpired):
		writeRouterError(w, r, http.StatusGone, "discovery_expired", "Verification expired. Start again.")
	case errors.Is(err, errDiscoveryInvalid):
		writeRouterError(w, r, http.StatusBadRequest, "discovery_invalid", "Verification could not be completed. Start again.")
	case errors.Is(err, errDiscoveryAuthentication):
		writeRouterError(w, r, http.StatusForbidden, "discovery_authentication_required", "Use the Organization’s approved sign-in method or start a separate sign-in.")
	case errors.Is(err, errDiscoveryRateLimited):
		if r.URL.Path == "/api/v1/session/discovery/verify" {
			clearDiscoveryCookie(w)
			writeRouterError(w, r, http.StatusTooManyRequests, "discovery_rate_limited", "Too many verification attempts. Start a new verification.")
			return
		}
		w.Header().Set("Retry-After", "900")
		writeRouterRetryableError(w, r, http.StatusTooManyRequests, "discovery_rate_limited", "Too many attempts. Wait before starting again.")
	case errors.Is(err, ErrRepositoryConflict):
		writeProductionError(w, r, ErrRepositoryConflict)
	default:
		writeRouterRetryableError(w, r, http.StatusServiceUnavailable, "discovery_unavailable", "Sign-in is temporarily unavailable. Try again.")
	}
}

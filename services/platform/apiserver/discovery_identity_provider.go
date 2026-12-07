package apiserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	platformidentity "github.com/zasp-ai/zasp-sec/services/platform/identity"
)

var (
	errDiscoveryInvalid        = errors.New("discovery proof rejected")
	errDiscoveryExpired        = errors.New("discovery attempt expired")
	errDiscoveryAuthentication = errors.New("discovery requires authentication")
	errDiscoveryUnavailable    = errors.New("discovery unavailable")
)

type discoveryProviderMembership struct {
	Organization string `json:"organization"`
	Member       string `json:"member"`
}

type discoveryProviderVerification struct {
	Intermediate string
	Email        string
	Memberships  []discoveryProviderMembership
	ExpiresAt    time.Time
}

type discoveryProviderSession struct {
	Principal platformidentity.ExternalPrincipal
	JWT       string
}

type discoveryIdentityProvider interface {
	StartURL(string, string) (string, error)
	AuthenticateDiscovery(context.Context, string, string) (discoveryProviderVerification, error)
	ExchangeOrganization(context.Context, string, string, string, string) (discoveryProviderSession, error)
	CreateOrganization(context.Context, string, discoveryReservation, string) (discoveryProviderSession, error)
	FindReservedOrganization(context.Context, discoveryReservation) (string, bool, error)
	VerifySession(context.Context, string, string, string, string) (platformidentity.ExternalPrincipal, error)
	VerifiedMemberAddress(context.Context, string, string) (string, error)
}

type StytchDiscoveryProvider struct {
	auth     *StytchOAuthAuthenticator
	start    url.URL
	callback url.URL
	public   string
}

func NewStytchDiscoveryProvider(auth *StytchOAuthAuthenticator, authorizeURL, publicToken, origin string) (*StytchDiscoveryProvider, error) {
	start, err := url.Parse(authorizeURL)
	callback, callbackErr := url.Parse(origin + "/auth/discovery/callback")
	if auth == nil || auth.client == nil || auth.adapter == nil || !boundedSecret(publicToken) ||
		err != nil || !validIdentityURL(start, "") || !validStytchAuthorizePath(start.Path) ||
		callbackErr != nil || !validIdentityURL(callback, "/auth/discovery/callback") {
		return nil, ErrRepositoryConfiguration
	}
	start.Path = "/v1/b2b/public/oauth/google/discovery/start"
	start.RawPath = ""
	return &StytchDiscoveryProvider{auth: auth, start: *start, callback: *callback, public: publicToken}, nil
}

func (provider *StytchDiscoveryProvider) StartURL(state, verifier string) (string, error) {
	if !validDiscoveryHandle(state) || !validDiscoveryHandle(verifier) {
		return "", errDiscoveryInvalid
	}
	target, callback := provider.start, provider.callback
	callback.RawQuery = url.Values{"state": {state}}.Encode()
	challenge := sha256.Sum256([]byte(verifier))
	target.RawQuery = url.Values{
		"public_token":           {provider.public},
		"discovery_redirect_url": {callback.String()},
		"pkce_code_challenge":    {base64.RawURLEncoding.EncodeToString(challenge[:])},
	}.Encode()
	return target.String(), nil
}

func validDiscoveryHandle(value string) bool {
	if len(value) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32
}

func validDiscoveryToken(value string) bool {
	return len(value) > 0 && len(value) <= 4096 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\r\n")
}

func discoveryEmail(value string) string {
	if len(value) == 0 || len(value) > 254 || strings.TrimSpace(value) != value {
		return ""
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || address.Name != "" {
		return ""
	}
	return strings.ToLower(value)
}

type stytchDiscoveryMember struct {
	ID            string `json:"member_id"`
	Organization  string `json:"organization_id"`
	Email         string `json:"email_address"`
	Status        string `json:"status"`
	EmailVerified bool   `json:"email_address_verified"`
}

func (member stytchDiscoveryMember) verified(organization, expectedEmail string) bool {
	email := discoveryEmail(member.Email)
	return validExactStytchReference(member.ID, "member-") && member.Organization == organization &&
		member.Status == "active" && member.EmailVerified && email != "" && (expectedEmail == "" || email == expectedEmail)
}

type stytchDiscoveryOrganization struct {
	ID             string         `json:"organization_id"`
	ExternalID     string         `json:"organization_external_id"`
	Slug           string         `json:"organization_slug"`
	Metadata       map[string]any `json:"trusted_metadata"`
	EmailJIT       string         `json:"email_jit_provisioning"`
	OAuthTenantJIT string         `json:"oauth_tenant_jit_provisioning"`
	SSOJIT         string         `json:"sso_jit_provisioning"`
}

func (provider *StytchDiscoveryProvider) AuthenticateDiscovery(ctx context.Context, token, verifier string) (discoveryProviderVerification, error) {
	if !validDiscoveryToken(token) || !validDiscoveryHandle(verifier) {
		return discoveryProviderVerification{}, errDiscoveryInvalid
	}
	var response struct {
		Status        int       `json:"status_code"`
		Intermediate  string    `json:"intermediate_session_token"`
		ExpiresAt     time.Time `json:"intermediate_session_token_expires_at"`
		Email         string    `json:"email_address"`
		ProviderType  string    `json:"provider_type"`
		Organizations []struct {
			Authenticated bool                        `json:"member_authenticated"`
			Organization  stytchDiscoveryOrganization `json:"organization"`
			Membership    struct {
				Type   string                `json:"type"`
				Member stytchDiscoveryMember `json:"member"`
			} `json:"membership"`
		} `json:"discovered_organizations"`
	}
	if err := provider.request(ctx, http.MethodPost, "/v1/b2b/oauth/discovery/authenticate", map[string]string{"discovery_oauth_token": token, "pkce_code_verifier": verifier}, &response); err != nil {
		return discoveryProviderVerification{}, err
	}
	email := discoveryEmail(response.Email)
	now := time.Now()
	if response.Status != http.StatusOK || !strings.EqualFold(response.ProviderType, "google") ||
		email == "" || !validDiscoveryToken(response.Intermediate) || !response.ExpiresAt.After(now) {
		return discoveryProviderVerification{}, errDiscoveryAuthentication
	}
	memberships := make([]discoveryProviderMembership, 0, len(response.Organizations))
	for _, candidate := range response.Organizations {
		org, member := candidate.Organization.ID, candidate.Membership.Member
		if candidate.Authenticated && candidate.Membership.Type == "active_member" &&
			validExactStytchReference(org, "organization-") && member.verified(org, email) {
			memberships = append(memberships, discoveryProviderMembership{Organization: org, Member: member.ID})
		}
	}
	return discoveryProviderVerification{Intermediate: response.Intermediate, Email: email, ExpiresAt: response.ExpiresAt, Memberships: memberships}, nil
}

type stytchDiscoverySession struct {
	Status        int                         `json:"status_code"`
	Authenticated bool                        `json:"member_authenticated"`
	Intermediate  string                      `json:"intermediate_session_token"`
	JWT           string                      `json:"session_jwt"`
	MemberID      string                      `json:"member_id"`
	Member        stytchDiscoveryMember       `json:"member"`
	Organization  stytchDiscoveryOrganization `json:"organization"`
}

func (provider *StytchDiscoveryProvider) ExchangeOrganization(ctx context.Context, intermediate, organization, member, email string) (discoveryProviderSession, error) {
	if !validDiscoveryToken(intermediate) || !validExactStytchReference(organization, "organization-") || discoveryEmail(email) != email || email == "" {
		return discoveryProviderSession{}, errDiscoveryInvalid
	}
	var response stytchDiscoverySession
	if err := provider.request(ctx, http.MethodPost, "/v1/b2b/discovery/intermediate_sessions/exchange", map[string]any{
		"intermediate_session_token": intermediate, "organization_id": organization, "session_duration_minutes": 60,
	}, &response); err != nil {
		return discoveryProviderSession{}, err
	}
	return provider.authenticateSession(ctx, response, organization, member, email)
}

func (provider *StytchDiscoveryProvider) CreateOrganization(ctx context.Context, intermediate string, reservation discoveryReservation, email string) (discoveryProviderSession, error) {
	if !validDiscoveryToken(intermediate) || !validProductID(reservation.OrganizationID) || !validStytchName(reservation.Name) || !validDiscoveryDigest(reservation.Nonce) ||
		discoveryEmail(email) != email || email == "" {
		return discoveryProviderSession{}, errDiscoveryInvalid
	}
	var response stytchDiscoverySession
	if err := provider.request(ctx, http.MethodPost, "/v1/b2b/discovery/organizations/create", map[string]any{
		"intermediate_session_token": intermediate, "session_duration_minutes": 60,
		"organization_name": reservation.Name, "organization_external_id": reservation.OrganizationID,
		"organization_slug": reservation.slug(), "trusted_metadata": map[string]string{"zasp_signup_nonce": reservation.Nonce},
		"email_jit_provisioning": "NOT_ALLOWED", "oauth_tenant_jit_provisioning": "NOT_ALLOWED", "sso_jit_provisioning": "NOT_ALLOWED",
	}, &response); err != nil {
		return discoveryProviderSession{}, err
	}
	if !response.Organization.matchesReservation(reservation) {
		return discoveryProviderSession{}, errDiscoveryAuthentication
	}
	return provider.authenticateSession(ctx, response, response.Organization.ID, "", email)
}

func (organization stytchDiscoveryOrganization) matchesReservation(reservation discoveryReservation) bool {
	return validExactStytchReference(organization.ID, "organization-") &&
		organization.ExternalID == reservation.OrganizationID && organization.Slug == reservation.slug() &&
		organization.Metadata["zasp_signup_nonce"] == reservation.Nonce &&
		organization.EmailJIT == "NOT_ALLOWED" && organization.OAuthTenantJIT == "NOT_ALLOWED" && organization.SSOJIT == "NOT_ALLOWED"
}

func (provider *StytchDiscoveryProvider) FindReservedOrganization(ctx context.Context, reservation discoveryReservation) (string, bool, error) {
	if !validProductID(reservation.OrganizationID) || !validDiscoveryDigest(reservation.Nonce) {
		return "", false, errDiscoveryInvalid
	}
	var response struct {
		Status       int                         `json:"status_code"`
		Organization stytchDiscoveryOrganization `json:"organization"`
	}
	err := provider.request(ctx, http.MethodGet, "/v1/b2b/organizations/"+reservation.OrganizationID, nil, &response)
	if errors.Is(err, ErrRepositoryNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if response.Status != http.StatusOK || !response.Organization.matchesReservation(reservation) {
		return "", false, errDiscoveryAuthentication
	}
	return response.Organization.ID, true, nil
}

func (provider *StytchDiscoveryProvider) authenticateSession(ctx context.Context, value stytchDiscoverySession, organization, member, email string) (discoveryProviderSession, error) {
	if value.Status != http.StatusOK || !value.Authenticated || value.Intermediate != "" ||
		value.Organization.ID != organization || value.MemberID != value.Member.ID ||
		(member != "" && value.MemberID != member) || !value.Member.verified(organization, email) {
		return discoveryProviderSession{}, errDiscoveryAuthentication
	}
	principal, err := provider.VerifySession(ctx, value.JWT, organization, value.MemberID, email)
	if err != nil {
		return discoveryProviderSession{}, err
	}
	return discoveryProviderSession{Principal: principal, JWT: value.JWT}, nil
}

type discoverySessionCheck struct {
	Organization string
	Member       string
	Email        string
	Unavailable  bool
}

type discoverySessionCheckKey struct{}

func (provider *StytchDiscoveryProvider) VerifySession(ctx context.Context, jwt, organization, member, email string) (platformidentity.ExternalPrincipal, error) {
	check := &discoverySessionCheck{Organization: organization, Member: member, Email: email}
	ctx = context.WithValue(ctx, discoverySessionCheckKey{}, check)
	principal, err := provider.auth.adapter.Authenticate(ctx, jwt)
	if check.Unavailable {
		return platformidentity.ExternalPrincipal{}, errDiscoveryUnavailable
	}
	if err != nil || principal.OrganizationReference() != organization || principal.MemberReference() != member {
		return platformidentity.ExternalPrincipal{}, errDiscoveryAuthentication
	}
	return principal, nil
}

func (provider *StytchDiscoveryProvider) VerifiedMemberAddress(ctx context.Context, organization, member string) (string, error) {
	if !validExactStytchReference(organization, "organization-") || !validExactStytchReference(member, "member-") {
		return "", errDiscoveryAuthentication
	}
	var response struct {
		Status int                   `json:"status_code"`
		Member stytchDiscoveryMember `json:"member"`
	}
	if err := provider.request(ctx, http.MethodGet, "/v1/b2b/organizations/"+organization+"/members/"+member, nil, &response); err != nil {
		return "", err
	}
	if response.Status != http.StatusOK || response.Member.ID != member || !response.Member.verified(organization, "") {
		return "", errDiscoveryAuthentication
	}
	return discoveryEmail(response.Member.Email), nil
}

func (provider *StytchDiscoveryProvider) request(ctx context.Context, method, path string, body any, target any) error {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return errDiscoveryUnavailable
		}
	}
	request, err := provider.auth.request(ctx, path, payload)
	if err != nil {
		return errDiscoveryUnavailable
	}
	request.Method = method
	response, err := provider.auth.client.Do(request)
	if err != nil {
		return errDiscoveryUnavailable
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound && method == http.MethodGet:
		return ErrRepositoryNotFound
	case response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError:
		return errDiscoveryUnavailable
	case response.StatusCode == http.StatusBadRequest || response.StatusCode == http.StatusUnauthorized ||
		response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusConflict:
		return errDiscoveryAuthentication
	case response.StatusCode != http.StatusOK || !jsonResponse(response) || decodeBoundedJSON(response.Body, target) != nil:
		return errDiscoveryUnavailable
	}
	return nil
}

package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
	"github.com/zasp-ai/zasp-sec/services/platform/mcpserver"
)

const browserSessionCookie = "__Host-zasp_session"

var (
	ErrInvalidProductSecurity = errors.New("invalid product security configuration")
	ErrAuthenticationRequired = errors.New("authentication required")
)

type CredentialKind uint8

const (
	CredentialBrowserSession CredentialKind = iota + 1
	CredentialBearerToken
)

type Credential struct {
	Kind  CredentialKind
	Value string
}

type RequestIdentity struct {
	PrincipalID        domain.ProductID
	Scope              domain.Scope
	Permissions        []string
	CSRFToken          string
	CredentialKind     CredentialKind
	FreshAuthenticated bool
	FreshAuthExpiresAt time.Time
	credentialBinding  CredentialBinding
}

type Authenticator func(context.Context, Credential) (RequestIdentity, error)

const complianceImportBodyLimit = 512 << 10

type ProductSecurity struct {
	PublicOrigin     string
	MaximumBodyBytes int64
	// GatewayMaximumBodyBytes, when positive, is the limit of a request of
	// the hosted gateway's traffic routes (a prompt with its conversation,
	// a tool call). Zero leaves them at MaximumBodyBytes.
	GatewayMaximumBodyBytes int64
	Authenticate            Authenticator
	GenerateCorrelationID   func() string
}

type identityContextKey struct{}
type correlationContextKey struct{}
type browserSecurityContextKey struct{}
type browserSecurityContext struct{ publicOrigin string }

func NewProductMiddleware(security ProductSecurity, next http.Handler) (http.Handler, error) {
	if next == nil || security.Authenticate == nil || security.GenerateCorrelationID == nil || security.MaximumBodyBytes < 1 {
		return nil, ErrInvalidProductSecurity
	}
	origin, err := url.Parse(security.PublicOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, ErrInvalidProductSecurity
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		correlationID := security.GenerateCorrelationID()
		if _, err := domain.ParseProductID(correlationID); err != nil {
			writeProductError(writer, http.StatusInternalServerError, "operation_rejected", "Operation rejected", fallbackCorrelationID)
			return
		}
		writer.Header().Set("X-Correlation-ID", correlationID)
		request = request.WithContext(context.WithValue(request.Context(), correlationContextKey{}, correlationID))
		request.Header.Del("X-Zasp-Organization-ID")
		request.Header.Del("X-Zasp-Principal-ID")

		defer func() {
			if recover() != nil {
				writeProductError(writer, http.StatusInternalServerError, "operation_rejected", "Operation rejected", correlationID)
			}
		}()

		maximumBody := security.MaximumBodyBytes
		if request.URL != nil {
			path := request.URL.Path
			if request.Method == http.MethodPost && (path == endpointprotocol.ManagedEnrollmentPath || path == endpointprotocol.ManagedEnrollmentChallengePath) {
				maximumBody = max(maximumBody, endpointprotocol.ManagedEnrollmentLimit)
			}
			deployments := endpointprotocol.ManagedEnrollmentPath + "/deployments"
			id, onDeployment := strings.CutPrefix(path, deployments+"/")
			deployment, onRoster := strings.CutSuffix(id, "/roster")
			if (request.Method == http.MethodPost && path == deployments) ||
				(request.Method == http.MethodPut && onDeployment && onRoster && validProductID(deployment)) {
				maximumBody = max(maximumBody, managedEndpointAdminLimit)
			}
		}
		// A guardrail decision carries up to 32768 bytes of text, which JSON
		// may escape to several times that: this one route takes the body
		// its handler reads.
		if maximumBody < guardrailMaxBodyBytes && request.URL != nil && request.URL.Path == guardrailDecisionPath && request.Method == http.MethodPost {
			maximumBody = guardrailMaxBodyBytes
		}
		if request.URL != nil && request.Method == http.MethodPost {
			if request.URL.Path == "/api/v1/compliance/editions" {
				maximumBody = complianceImportBodyLimit
			}
			if request.URL.Path == assessmentReportPath {
				maximumBody = assessmentReportBodyLimit
			}
			path, prefix := strings.CutPrefix(request.URL.Path, "/api/v1/devices/")
			device, suffix := strings.CutSuffix(path, "/inventory-snapshots")
			if prefix && suffix && validProductID(device) {
				maximumBody = endpointInventoryBodyLimit
			}
			if device, suffix = strings.CutSuffix(path, "/mcp-observations"); prefix && suffix && validProductID(device) {
				maximumBody = endpointprotocol.MCPRequestMaxBytes
			}
		}
		gateway := security.GatewayMaximumBodyBytes > maximumBody && request.URL != nil && HostedGatewayTrafficPath(request.URL.Path)
		mcp := request.URL != nil && request.URL.Path == "/mcp"
		if gateway {
			maximumBody = security.GatewayMaximumBodyBytes
		}
		if mcp {
			maximumBody = min(maximumBody, mcpserver.MaximumRequestBytes)
		}
		if gateway || mcp || request.URL != nil && request.URL.Path == assessmentReportPath && request.Method == http.MethodPost {
			// SDKs may identify UTF-8 explicitly on these public wire protocols.
			if mediaType, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type")); err == nil && mediaType == "application/json" && (len(parameters) == 0 || len(parameters) == 1 && strings.EqualFold(parameters["charset"], "utf-8")) {
				request.Header.Set("Content-Type", "application/json")
			}
		}
		if err := validateBody(request, maximumBody); err != nil {
			if errors.Is(err, errUnsupportedMediaType) {
				writeProductError(writer, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content type rejected", correlationID)
			} else {
				writeProductError(writer, http.StatusRequestEntityTooLarge, "request_too_large", "Request body too large", correlationID)
			}
			return
		}

		if request.Method == http.MethodPost && (request.URL.Path == "/api/v1/cli/auth/start" || request.URL.Path == "/api/v1/cli/auth/exchange") {
			// Native public clients present no ambient browser or bearer credentials.
			if len(request.Header.Values("Origin")) != 0 || len(request.Header.Values("Cookie")) != 0 || len(request.Header.Values("Authorization")) != 0 {
				writeProductError(writer, http.StatusForbidden, "request_forbidden", "Request forbidden", correlationID)
				return
			}
			next.ServeHTTP(writer, request)
			return
		}
		if request.URL.Path == "/api/v1/session/start" && request.Method == http.MethodGet {
			next.ServeHTTP(writer, request)
			return
		}
		if request.URL.Path == "/api/v1/session/callback" && request.Method == http.MethodPost {
			if request.Header.Get("Origin") != security.PublicOrigin {
				writeProductError(writer, http.StatusForbidden, "request_forbidden", "Request forbidden", correlationID)
				return
			}
			next.ServeHTTP(writer, request)
			return
		}

		if discoveryPreAuthRoute(request.Method, request.URL.Path) {
			next.ServeHTTP(writer, request)
			return
		}

		credential, browser, valid := requestCredential(request)
		if !valid {
			writeProductError(writer, http.StatusUnauthorized, "authentication_required", "Authentication required", correlationID)
			return
		}
		identity, err := security.Authenticate(request.Context(), credential)
		if browser && errors.Is(err, ErrRepositoryUnavailable) {
			writeProductionError(writer, request, ErrRepositoryUnavailable)
			return
		}
		if err != nil || !validRequestIdentity(identity, browser) {
			writeProductError(writer, http.StatusUnauthorized, "authentication_required", "Authentication required", correlationID)
			return
		}
		identity.CredentialKind = credential.Kind
		request = request.WithContext(context.WithValue(request.Context(), identityContextKey{}, identity))
		request = request.WithContext(context.WithValue(request.Context(), browserSecurityContextKey{}, browserSecurityContext{publicOrigin: security.PublicOrigin}))
		next.ServeHTTP(writer, request)
	}), nil
}

func IdentityFromRequest(request *http.Request) (RequestIdentity, bool) {
	if request == nil {
		return RequestIdentity{}, false
	}
	identity, ok := request.Context().Value(identityContextKey{}).(RequestIdentity)
	return identity, ok && validRequestIdentity(identity, false)
}

func correlationIDFromContext(ctx context.Context) string {
	if ctx != nil {
		if value, ok := ctx.Value(correlationContextKey{}).(string); ok {
			if _, err := domain.ParseProductID(value); err == nil {
				return value
			}
		}
	}
	return fallbackCorrelationID
}

func requestCredential(request *http.Request) (Credential, bool, bool) {
	cookie, cookieErr := request.Cookie(browserSessionCookie)
	authorization := request.Header.Get("Authorization")
	hasCookie := cookieErr == nil && cookie.Value != ""
	hasBearer := strings.HasPrefix(authorization, "Bearer ") && len(authorization) > len("Bearer ")
	if hasCookie == hasBearer {
		return Credential{}, false, false
	}
	if hasCookie {
		return Credential{Kind: CredentialBrowserSession, Value: cookie.Value}, true, true
	}
	return Credential{Kind: CredentialBearerToken, Value: strings.TrimPrefix(authorization, "Bearer ")}, false, true
}

func validRequestIdentity(identity RequestIdentity, requireCSRF bool) bool {
	if identity.PrincipalID.IsZero() || identity.Scope.Validate() != nil || !validPermissions(identity.Permissions) {
		return false
	}
	if requireCSRF && (len(identity.CSRFToken) < 32 || len(identity.CSRFToken) > 256) {
		return false
	}
	return true
}

// PermissionDecideGuardrails is the permission of the guardrail decision API
// (POST /guardrails/decisions) and of nothing else. It is a permission of an
// API token only: no role holds it and no browser session carries it. A token
// that holds it alone can ask for decisions and cannot read anything.
const PermissionDecideGuardrails = "decide_guardrails"

func validPermissions(values []string) bool {
	if len(values) > 32 {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		switch value {
		case "view", "manage_findings", "manage_workflows", "manage_identity", "manage_api_tokens", "view_audit", "investigate_sessions", "revoke_sessions", "view_compliance", "manage_data_controls", "run_tests":
		case permissionBrowserUsage:
		case "sync_endpoint":
		case permissionSubmitAddonScans, permissionSubmitAssessmentReports:
		case permissionDecideActions:
		case PermissionDecideGuardrails, PermissionUseGateway:
		default:
			return false
		}
		if _, duplicate := seen[value]; duplicate {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func isMutation(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

var errUnsupportedMediaType = errors.New("unsupported media type")
var errBodyTooLarge = errors.New("body too large")

func validateBody(request *http.Request, maximum int64) error {
	if request.Body == nil || request.ContentLength == 0 {
		return nil
	}
	if request.Header.Get("Content-Type") != "application/json" {
		return errUnsupportedMediaType
	}
	limited := io.LimitReader(request.Body, maximum+1)
	payload, err := io.ReadAll(limited)
	if err != nil || int64(len(payload)) > maximum {
		return errBodyTooLarge
	}
	request.Body = io.NopCloser(bytes.NewReader(payload))
	request.ContentLength = int64(len(payload))
	return nil
}

func writeProductError(writer http.ResponseWriter, status int, code string, message string, correlationID string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]any{
		"code": code, "message": message, "correlation_id": correlationID, "retryable": false,
	})
}

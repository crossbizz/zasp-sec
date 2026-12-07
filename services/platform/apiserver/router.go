package apiserver

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const fallbackCorrelationID = "pid_ffffffff-ffff-4fff-8fff-ffffffffffff"

const (
	expectedScopeHeader = "X-Zasp-Expected-Scope"
	scopeStaleCode      = "scope_stale"
	scopeStaleMessage   = "Session scope changed; rebootstrap required"
)

var (
	ErrInvalidOperation   = errors.New("invalid API operation")
	ErrDuplicateOperation = errors.New("duplicate API operation")
	sessionIDPattern      = regexp.MustCompile(`^session-[a-z0-9][a-z0-9-]*$`)
)

type Operation struct {
	Method           string
	Pattern          string
	OperationID      string
	Permission       string
	Security         []CredentialKind
	RequireCSRF      bool
	RequireFreshAuth bool
	Handler          http.Handler
}

type operationRouter struct {
	operations         []registeredOperation
	authorizer         RequestAuthorizer
	operationTelemetry operationTelemetry
}

type registeredOperation struct {
	method           string
	pattern          string
	operationID      string
	permission       string
	security         []CredentialKind
	requireCSRF      bool
	requireFreshAuth bool
	segments         []routeSegment
	handler          http.Handler
}

type routeSegment struct {
	literal   string
	parameter bool
	name      string
}

type RoutedOperation struct {
	OperationID    string
	PathParameters map[string]string
}

type routedOperationContextKey struct{}

func NewRouter(operations []Operation) (http.Handler, error) {
	if len(operations) == 0 {
		return nil, ErrInvalidOperation
	}
	registered := make([]registeredOperation, 0, len(operations))
	seen := make(map[string]struct{}, len(operations))
	for _, operation := range operations {
		segments, err := parsePattern(operation.Pattern)
		if err != nil || !validMethod(operation.Method) || operation.Handler == nil {
			return nil, ErrInvalidOperation
		}
		key := operation.Method + " " + operation.Pattern
		if _, exists := seen[key]; exists {
			return nil, ErrDuplicateOperation
		}
		seen[key] = struct{}{}
		for _, existing := range registered {
			if existing.method == operation.Method && overlappingRouteShape(existing.operationID, existing.segments, operation.OperationID, segments) {
				return nil, ErrDuplicateOperation
			}
		}
		registered = append(registered, registeredOperation{
			method: operation.Method, pattern: operation.Pattern, operationID: operation.OperationID, permission: operation.Permission, security: append([]CredentialKind(nil), operation.Security...), requireCSRF: operation.RequireCSRF, requireFreshAuth: operation.RequireFreshAuth, segments: segments, handler: operation.Handler,
		})
	}
	return &operationRouter{operations: registered}, nil
}

func (router *operationRouter) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.URL == nil || request.URL.Path == "" ||
		request.URL.EscapedPath() != request.URL.Path || strings.HasSuffix(request.URL.Path, "/") {
		writeRouterError(writer, request, http.StatusNotFound, "not_found", "Product route not found")
		return
	}
	pathSegments := splitPath(request.URL.Path)
	pathMatched := false
	for _, operation := range router.operations {
		parameters, matched := matchSegments(operation.segments, pathSegments)
		if !matched || !validRouteParameters(operation.operationID, parameters) {
			continue
		}
		pathMatched = true
		if operation.method == request.Method {
			if capture := newOperationCapture(writer, request, operation, router.operationTelemetry); capture != nil {
				writer = capture
				defer capture.finish()
			}
			if len(operation.security) > 0 && !requestHasCredentialKind(request, operation.security) {
				writeRouterError(writer, request, http.StatusUnauthorized, "authentication_required", "Authentication required")
				return
			}
			if operationRequiresBrowserScope(operation.operationID, operation.security) && !requestHasExpectedBrowserScope(request) {
				writeRouterRetryableError(writer, request, http.StatusConflict, scopeStaleCode, scopeStaleMessage)
				return
			}
			if operation.requireCSRF && !requestHasValidCSRF(request) {
				writeRouterError(writer, request, http.StatusForbidden, "request_forbidden", "Request forbidden")
				return
			}
			if operation.requireFreshAuth && !requestHasFreshAuthentication(request) {
				writeRouterError(writer, request, http.StatusForbidden, "fresh_auth_required", "Fresh authentication required")
				return
			}
			routed := RoutedOperation{OperationID: operation.operationID, PathParameters: parameters}
			if postLoginOperation(operation.operationID) && router.authorizer != nil {
				preparer, supported := router.authorizer.(postLoginPreparer)
				if !supported {
					writePostLoginError(writer, request, authorization.ErrUnavailable)
					return
				}
				identity, _ := IdentityFromRequest(request)
				grant, err := preparer.preparePostLogin(request.Context(), identity, routed)
				if err != nil {
					writePostLoginError(writer, request, err)
					return
				}
				request = request.WithContext(context.WithValue(request.Context(), postLoginContextKey{}, grant))
			}
			if operation.permission != "" && router.authorizer != nil {
				identity, _ := IdentityFromRequest(request)
				authorizationContext := context.WithValue(request.Context(), authorizationQueryContextKey{}, request.URL.Query())
				authorizationContext = withCollectionPageAuthorization(authorizationContext, request, routed.OperationID, operation.handler)
				grant, err := router.authorizer.Authorize(authorizationContext, identity, identity.credentialBinding, routed)
				if err != nil {
					switch {
					case errors.Is(err, ErrRepositoryOperation) && (routed.OperationID == "listAgents" || routed.OperationID == "listFindings"):
						writeProductionError(writer, request, err)
					case errors.Is(err, ErrRepositoryNotFound):
						writeRouterError(writer, request, http.StatusNotFound, "not_found", "Resource not found")
					case errors.Is(err, ErrAuthorizationDenied):
						writeRouterError(writer, request, http.StatusForbidden, "request_forbidden", "Request forbidden")
					case authorization.RetryableConflict(err):
						writeRouterRetryableError(writer, request, http.StatusConflict, "authorization_changed", "Authorization changed; retry from a fresh request")
					default:
						writeRouterRetryableError(writer, request, http.StatusServiceUnavailable, "authorization_unavailable", "Authorization unavailable")
					}
					return
				}
				request = request.WithContext(context.WithValue(context.WithValue(request.Context(), requestAuthorizationContextKey{}, grant), requestAuthorizerContextKey{}, router.authorizer))
			} else if operation.permission != "" && !requestHasPermission(request, operation.permission) {
				writeRouterError(writer, request, http.StatusForbidden, "request_forbidden", "Request forbidden")
				return
			}
			request = request.WithContext(context.WithValue(request.Context(), routedOperationContextKey{}, routed))
			if operation.operationID == "getAgentEvidencePack" || operation.operationID == "callZaspMCP" || operation.operationID == "streamAnalystThread" {
				// The evidence pack reads other operations through this router,
				// each as a request of its own.
				request = request.WithContext(context.WithValue(request.Context(), productRouterContextKey{}, http.Handler(router)))
			}
			operation.handler.ServeHTTP(writer, request)
			return
		}
	}
	if pathMatched {
		writeRouterError(writer, request, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	writeRouterError(writer, request, http.StatusNotFound, "not_found", "Product route not found")
}

func writePostLoginError(writer http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, authorization.ErrPending):
		writeRouterRetryableError(writer, request, http.StatusConflict, "authorization_pending", "Authorization projection pending")
	case authorization.RetryableConflict(err):
		writeRouterRetryableError(writer, request, http.StatusConflict, "authorization_changed", "Authorization changed; retry from a fresh request")
	default:
		writeRouterRetryableError(writer, request, http.StatusServiceUnavailable, "authorization_unavailable", "Authorization unavailable")
	}
}

func requestHasFreshAuthentication(request *http.Request) bool {
	identity, ok := IdentityFromRequest(request)
	return ok && (identity.CredentialKind == CredentialBearerToken || identity.CredentialKind == CredentialBrowserSession && identity.FreshAuthenticated)
}

func operationRequiresBrowserScope(operationID string, security []CredentialKind) bool {
	if operationID == "" || operationID == "startSession" || operationID == "bootstrapSession" || operationID == "completeSessionCallback" || operationID == "completeIntegrationOAuthCallback" || operationID == "signOutSession" {
		return false
	}
	for _, kind := range security {
		if kind == CredentialBrowserSession {
			return true
		}
	}
	return false
}

func requestHasExpectedBrowserScope(request *http.Request) bool {
	identity, ok := IdentityFromRequest(request)
	if !ok || identity.CredentialKind != CredentialBrowserSession {
		return true
	}
	values := request.Header.Values(expectedScopeHeader)
	if len(values) != 1 {
		return false
	}
	expected := expectedScopeValue(identity.Scope)
	provided := values[0]
	return len(provided) == len(expected) && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func expectedScopeValue(scope domain.Scope) string {
	return scope.OrganizationID().String() + "/" + scope.WorkspaceID().String() + "/" + scope.EnvironmentID().String()
}

func requestHasCredentialKind(request *http.Request, allowed []CredentialKind) bool {
	identity, ok := IdentityFromRequest(request)
	if !ok {
		return false
	}
	for _, kind := range allowed {
		if identity.CredentialKind == kind {
			return true
		}
	}
	return false
}

func requestHasValidCSRF(request *http.Request) bool {
	identity, ok := IdentityFromRequest(request)
	if ok && identity.CredentialKind == CredentialBearerToken {
		return true
	}
	security, securityOK := request.Context().Value(browserSecurityContextKey{}).(browserSecurityContext)
	if !ok || !securityOK || identity.CredentialKind != CredentialBrowserSession {
		return false
	}
	csrf := request.Header.Get("X-CSRF-Token")
	return request.Header.Get("Origin") == security.publicOrigin && len(csrf) == len(identity.CSRFToken) && subtle.ConstantTimeCompare([]byte(csrf), []byte(identity.CSRFToken)) == 1
}

func parsePattern(pattern string) ([]routeSegment, error) {
	if pattern == "" || !strings.HasPrefix(pattern, "/") || pattern == "/" || strings.HasSuffix(pattern, "/") || strings.Contains(pattern, "//") {
		return nil, ErrInvalidOperation
	}
	parts := splitPath(pattern)
	segments := make([]routeSegment, len(parts))
	parameters := make(map[string]struct{})
	for index, part := range parts {
		if strings.HasPrefix(part, "{") || strings.HasSuffix(part, "}") {
			if len(part) < 3 || part[0] != '{' || part[len(part)-1] != '}' {
				return nil, ErrInvalidOperation
			}
			name := part[1 : len(part)-1]
			if !validParameterName(name) {
				return nil, ErrInvalidOperation
			}
			if _, exists := parameters[name]; exists {
				return nil, ErrInvalidOperation
			}
			parameters[name] = struct{}{}
			segments[index] = routeSegment{parameter: true, name: name}
			continue
		}
		if strings.ContainsAny(part, "{}") {
			return nil, ErrInvalidOperation
		}
		segments[index] = routeSegment{literal: part}
	}
	return segments, nil
}

func splitPath(path string) []string {
	return strings.Split(strings.TrimPrefix(path, "/"), "/")
}

func matchSegments(pattern []routeSegment, path []string) (map[string]string, bool) {
	if len(pattern) != len(path) {
		return nil, false
	}
	parameters := make(map[string]string)
	for index, segment := range pattern {
		if path[index] == "" || (!segment.parameter && segment.literal != path[index]) {
			return nil, false
		}
		if segment.parameter {
			parameters[segment.name] = path[index]
		}
	}
	return parameters, true
}

func validRouteParameters(operationID string, parameters map[string]string) bool {
	if operationID == "recordWorkloadActionOutcome" {
		return len(parameters) == 1 && workloadLabel.MatchString(parameters["actionId"])
	}
	if operationID == "getComplianceEvidence" {
		return len(parameters) == 2 && validComplianceTarget(ComplianceTarget{SourceKind: parameters["sourceKind"], SourceID: parameters["id"]}, false)
	}
	if operationID == "getSessionEvent" {
		return len(parameters) == 2 && runtimeSessionTarget(parameters["id"]) && validAdministrationProductID(parameters["eventId"])
	}
	for name, value := range parameters {
		if name == "id" && stringIn(operationID, "deleteSSOConnection", "testSSOConnection", "deleteSCIMConnection") {
			if operationID == "deleteSCIMConnection" && !validIdentitySCIMReference(value) || operationID != "deleteSCIMConnection" && !validIdentitySSOReference(value) {
				return false
			}
			continue
		}
		if name == "id" && (operationID == "getSession" || operationID == "listSessionEvents" || operationID == "revokeSession") {
			if operationID != "revokeSession" && runtimeSessionTarget(value) {
				continue
			}
			if len(value) > 128 || !sessionIDPattern.MatchString(value) {
				return false
			}
			continue
		}
		if name == "id" && strings.Contains(operationID, "Policy") {
			if !policyIDPattern.MatchString(value) {
				return false
			}
			continue
		}
		if name == "id" || name == "syncId" {
			if _, err := domain.ParseProductID(value); err != nil {
				return false
			}
		}
	}
	return true
}

// A literal and a validated one-parameter operation cannot collide when the
// exact dispatch validator rejects that literal. Keep unnamed and composite
// parameter routes conservative because one segment cannot establish validity.
func literalMatchesRoute(operationID string, segments []routeSegment, parameter, literal string) bool {
	if operationID == "" {
		return true
	}
	for _, segment := range segments {
		if segment.parameter && segment.name != parameter {
			return true
		}
	}
	return validRouteParameters(operationID, map[string]string{parameter: literal})
}

func overlappingRouteShape(leftID string, left []routeSegment, rightID string, right []routeSegment) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		l, r := left[index], right[index]
		switch {
		case !l.parameter && !r.parameter && l.literal != r.literal:
			return false
		case l.parameter && !r.parameter && !literalMatchesRoute(leftID, left, l.name, r.literal):
			return false
		case r.parameter && !l.parameter && !literalMatchesRoute(rightID, right, r.name, l.literal):
			return false
		}
	}
	return true
}

func requestHasPermission(request *http.Request, permission string) bool {
	identity, ok := IdentityFromRequest(request)
	if !ok {
		return false
	}
	for _, granted := range identity.Permissions {
		if granted == permission {
			return true
		}
	}
	return false
}

func RoutedOperationFromRequest(request *http.Request) (RoutedOperation, bool) {
	if request == nil {
		return RoutedOperation{}, false
	}
	routed, ok := request.Context().Value(routedOperationContextKey{}).(RoutedOperation)
	if !ok || routed.PathParameters == nil {
		return RoutedOperation{}, false
	}
	copyParameters := make(map[string]string, len(routed.PathParameters))
	for name, value := range routed.PathParameters {
		copyParameters[name] = value
	}
	routed.PathParameters = copyParameters
	return routed, true
}

func validMethod(method string) bool {
	if method == "" {
		return false
	}
	for _, character := range method {
		if character < 'A' || character > 'Z' {
			return false
		}
	}
	return true
}

func validParameterName(name string) bool {
	for index, character := range name {
		if (character >= 'a' && character <= 'z') || (index > 0 && character >= 'A' && character <= 'Z') || (index > 0 && character >= '0' && character <= '9') || (index > 0 && character == '_') {
			continue
		}
		return false
	}
	return name != ""
}

func writeRouterError(writer http.ResponseWriter, request *http.Request, status int, code string, message string) {
	correlationID := fallbackCorrelationID
	if request != nil {
		correlationID = correlationIDFromContext(request.Context())
	}
	writeProductError(writer, status, code, message, correlationID)
}

func writeRouterRetryableError(writer http.ResponseWriter, request *http.Request, status int, code string, message string) {
	correlationID := fallbackCorrelationID
	if request != nil {
		correlationID = correlationIDFromContext(request.Context())
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(`{"code":"` + code + `","message":"` + message + `","correlation_id":"` + correlationID + `","retryable":true}` + "\n"))
}

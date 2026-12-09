package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/producttelemetry"
)

type operationTelemetry interface {
	TryTrackOperation(domain.Scope, domain.ProductID, producttelemetry.Operation)
}

const analyticsConsentCookie = "zasp_analytics_consent"

func browserAnalyticsAllowed(request *http.Request, tracker any) bool {
	policy, ok := tracker.(interface{ RequiresBrowserAnalyticsConsent() bool })
	if !ok || !policy.RequiresBrowserAnalyticsConsent() {
		return true
	}
	preferences := request.CookiesNamed(analyticsConsentCookie)
	return len(preferences) == 1 && preferences[0].Value == "accepted"
}

type operationCapture struct {
	http.ResponseWriter
	tracker   operationTelemetry
	ctx       context.Context
	identity  RequestIdentity
	operation producttelemetry.Operation
	started   time.Time
}

func newOperationCapture(writer http.ResponseWriter, request *http.Request, operation registeredOperation, tracker operationTelemetry) *operationCapture {
	if tracker == nil || len(operation.security) == 0 || request.Context().Value(productRouterContextKey{}) != nil || prefetchedWorkflow(request) {
		return nil
	}
	if discoveryPreAuthRoute(operation.method, operation.pattern) || operation.operationID == "startOrganizationSwitch" {
		// Identity verification and pre-auth organization selection use operational metrics.
		return nil
	}
	switch operation.permission {
	case PermissionDecideGuardrails, PermissionUseGateway, "decide_actions", "sync_endpoint", "report_browser_usage", "submit_addon_scans":
		// Machine ingestion and real-time security decisions have their own
		// operational metrics and are outside product usage analytics.
		return nil
	}
	identity, ok := IdentityFromRequest(request)
	if !ok {
		return nil
	}
	var surface string
	switch identity.CredentialKind {
	case CredentialBrowserSession:
		if !browserAnalyticsAllowed(request, tracker) {
			return nil
		}
		surface = "web"
	case CredentialBearerToken:
		surface = "api"
	default:
		return nil
	}
	return &operationCapture{
		ResponseWriter: writer, ctx: request.Context(), tracker: tracker, identity: identity, started: time.Now(),
		operation: producttelemetry.Operation{Name: operation.operationID, Method: operation.method, Surface: surface},
	}
}

func (capture *operationCapture) Unwrap() http.ResponseWriter { return capture.ResponseWriter }

func (capture *operationCapture) WriteHeader(status int) {
	if status >= 200 && capture.operation.Status == 0 {
		capture.operation.Status = status
	}
	capture.ResponseWriter.WriteHeader(status)
}

func (capture *operationCapture) Write(payload []byte) (int, error) {
	if capture.operation.Status == 0 {
		capture.operation.Status = http.StatusOK
	}
	return capture.ResponseWriter.Write(payload)
}

func (capture *operationCapture) FlushError() error {
	err := http.NewResponseController(capture.ResponseWriter).Flush()
	if err == nil && capture.operation.Status == 0 {
		capture.operation.Status = http.StatusOK
	}
	return err
}

func (capture *operationCapture) finish() {
	panicValue := recover()
	switch {
	case panicValue != nil:
		capture.operation.Status = http.StatusInternalServerError
	case capture.operation.Status == 0 && capture.ctx.Err() == context.DeadlineExceeded:
		capture.operation.Status = http.StatusGatewayTimeout
	case capture.operation.Status == 0:
		capture.operation.Status = http.StatusOK
	}
	capture.operation.Duration = time.Since(capture.started)
	capture.tracker.TryTrackOperation(capture.identity.Scope, capture.identity.PrincipalID, capture.operation)
	if panicValue != nil {
		panic(panicValue)
	}
}

func setBrowserAnalyticsHeader(writer http.ResponseWriter, identity RequestIdentity, tracker WorkflowTelemetry) {
	provider, ok := tracker.(interface {
		BrowserConfig(domain.Scope, domain.ProductID) (producttelemetry.BrowserConfig, bool)
	})
	if !ok {
		return
	}
	config, enabled := provider.BrowserConfig(identity.Scope, identity.PrincipalID)
	if !enabled {
		return
	}
	if value, err := json.Marshal(config); err == nil {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Zasp-Analytics", string(value))
	}
}

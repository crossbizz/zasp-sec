package producttelemetry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type PostHogOptions struct {
	IdentityKey      []byte
	BrowserEnabled   bool
	ReplaySampleRate float64
	ErrorTracking    bool
	FeatureFlags     bool
}

type BrowserConfig struct {
	Token            string  `json:"token"`
	Host             string  `json:"host"`
	DistinctID       string  `json:"distinctId"`
	ReplaySampleRate float64 `json:"replaySampleRate"`
	ErrorTracking    bool    `json:"errorTracking"`
	FeatureFlags     bool    `json:"featureFlags"`
}

// Operation is the outcome of a registered product API operation. The router
// supplies its canonical operation name and classifies the credential.
type Operation struct {
	Name     string
	Method   string
	Surface  string
	Status   int
	Duration time.Duration
}

var apiOperationName = regexp.MustCompile(`^[a-z][a-zA-Z0-9]{0,95}$`)

type operationProperties struct {
	DistinctID           string `json:"distinct_id"`
	Operation            string `json:"operation"`
	Method               string `json:"method"`
	Surface              string `json:"surface"`
	Status               int    `json:"status"`
	StatusClass          string `json:"status_class"`
	Outcome              string `json:"outcome"`
	DurationMS           int64  `json:"duration_ms"`
	ProcessPersonProfile bool   `json:"$process_person_profile"`
	GeoIPDisable         bool   `json:"$geoip_disable"`
}

type exceptionMechanism struct {
	Handled   bool `json:"handled"`
	Synthetic bool `json:"synthetic"`
}

type exceptionDetail struct {
	Type      string             `json:"type"`
	Value     string             `json:"value"`
	Mechanism exceptionMechanism `json:"mechanism"`
}

type exceptionProperties struct {
	operationProperties
	IssueName            string            `json:"$issue_name"`
	ExceptionFingerprint string            `json:"$exception_fingerprint"`
	ExceptionList        []exceptionDetail `json:"$exception_list"`
}

func NewPostHogWithOptions(endpoint, projectKey string, options PostHogOptions) (*PostHog, error) {
	if len(options.IdentityKey) < 32 || !(0 <= options.ReplaySampleRate && options.ReplaySampleRate <= 1) {
		return nil, ErrConfiguration
	}
	p, err := NewPostHog(endpoint, projectKey)
	if err != nil {
		return nil, err
	}
	options.IdentityKey = append([]byte(nil), options.IdentityKey...)
	p.options = options
	return p, nil
}

func (p *PostHog) RequiresBrowserAnalyticsConsent() bool {
	return p != nil && p.options.BrowserEnabled
}

func (p *PostHog) BrowserConfig(scope domain.Scope, principal domain.ProductID) (BrowserConfig, bool) {
	if !p.RequiresBrowserAnalyticsConsent() {
		return BrowserConfig{}, false
	}
	id := p.distinctPrincipal(scope, principal)
	if id == "" {
		return BrowserConfig{}, false
	}
	return BrowserConfig{
		Token: p.projectKey, Host: p.host, DistinctID: id,
		ReplaySampleRate: p.options.ReplaySampleRate, ErrorTracking: p.options.ErrorTracking, FeatureFlags: p.options.FeatureFlags,
	}, true
}

func (p *PostHog) distinctPrincipal(scope domain.Scope, principal domain.ProductID) string {
	if p == nil || len(p.options.IdentityKey) == 0 || scope.Validate() != nil || principal.IsZero() {
		return ""
	}
	mac := hmac.New(sha256.New, p.options.IdentityKey)
	io.WriteString(mac, "zasp-posthog-principal-v1\x00"+p.projectKey+"\x00"+scope.OrganizationID().String()+"\x00"+principal.String())
	return hex.EncodeToString(mac.Sum(nil))
}

func (p *PostHog) TryTrackOperation(scope domain.Scope, principal domain.ProductID, operation Operation) {
	if !apiOperationName.MatchString(operation.Name) || !validOperationMethod(operation.Method) ||
		(operation.Surface != "web" && operation.Surface != "api") || operation.Status < 200 || operation.Status >= 600 || operation.Duration < 0 {
		return
	}
	id := p.distinctPrincipal(scope, principal)
	if id == "" {
		return
	}
	class := operation.Status / 100
	properties := operationProperties{
		DistinctID: id, Operation: operation.Name, Method: operation.Method, Surface: operation.Surface,
		Status: operation.Status, StatusClass: strconv.Itoa(class) + "xx", Outcome: operationOutcome(class),
		DurationMS: operation.Duration.Milliseconds(), GeoIPDisable: true,
	}
	if class == 5 && p.options.ErrorTracking {
		// PostHog accepts synthetic exceptions. Build them from code-owned data
		// only. Error text, panic values and stack frames stay in the deployment.
		label := "Zasp API " + operation.Name + " returned HTTP " + strconv.Itoa(operation.Status)
		exception := exceptionProperties{
			operationProperties:  properties,
			IssueName:            label,
			ExceptionFingerprint: "zasp-api/" + operation.Name + "/" + strconv.Itoa(operation.Status),
			ExceptionList: []exceptionDetail{{
				Type: "ZaspAPIError", Value: label, Mechanism: exceptionMechanism{Handled: true, Synthetic: true},
			}},
		}
		p.trySend(func() { p.send(postHogCapture{ProjectKey: p.projectKey, Event: "$exception", Properties: exception}) })
	}
	p.trySend(func() {
		p.send(postHogCapture{ProjectKey: p.projectKey, Event: "api_operation", Properties: properties})
	})
}

func validOperationMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func operationOutcome(statusClass int) string {
	switch statusClass {
	case 2:
		return "succeeded"
	case 3:
		return "redirected"
	case 4:
		return "rejected"
	default:
		return "failed"
	}
}

package producttelemetry

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

func TestPostHogOperationAndExceptionUseTheBrowserPseudonym(t *testing.T) {
	received := make(chan map[string]any, 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		received <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	privateKey := strings.Repeat("private-signing-key", 2)
	p, err := NewPostHogWithOptions(server.URL, testProjectKey, PostHogOptions{
		IdentityKey: []byte(privateKey), BrowserEnabled: true, ReplaySampleRate: 0.1, ErrorTracking: true, FeatureFlags: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	p.client.Transport = server.Client().Transport
	scope, principal := telemetryTestScope(t), telemetryTestID(t, 4)
	browser, ok := p.BrowserConfig(scope, principal)
	if !ok || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(browser.DistinctID) || browser.Token != testProjectKey ||
		browser.Host != server.URL || browser.ReplaySampleRate != 0.1 || !browser.ErrorTracking || !browser.FeatureFlags {
		t.Fatalf("incomplete analytics configuration: %#v", browser)
	}
	newScope, err := domain.NewScope(scope.OrganizationID(), telemetryTestID(t, 5), telemetryTestID(t, 6))
	if err != nil {
		t.Fatal(err)
	}
	sameUser, _ := p.BrowserConfig(newScope, principal)
	otherUser, _ := p.BrowserConfig(scope, telemetryTestID(t, 9))
	if sameUser.DistinctID != browser.DistinctID || otherUser.DistinctID == browser.DistinctID {
		t.Fatal("pseudonym did not follow the principal across scope changes")
	}

	p.TryTrackOperation(scope, principal, Operation{Name: "getFinding", Method: "GET", Surface: "web", Status: 503, Duration: 12 * time.Millisecond})
	p.TryTrackOperation(scope, principal, Operation{Name: "/api/v1/findings/sensitive", Method: "GET", Surface: "web", Status: 503})
	p.TryTrackOperation(scope, principal, Operation{Name: "getFinding", Method: "private", Surface: "web", Status: 503})
	p.Close()
	close(received)

	seen := map[string]bool{}
	for body := range received {
		name := body["event"].(string)
		properties := body["properties"].(map[string]any)
		if seen[name] || properties["distinct_id"] != browser.DistinctID || properties["operation"] != "getFinding" || properties["method"] != "GET" ||
			properties["surface"] != "web" || properties["status"] != float64(503) || properties["status_class"] != "5xx" ||
			properties["outcome"] != "failed" || properties["duration_ms"] != float64(12) || properties["$geoip_disable"] != true || properties["$process_person_profile"] != false {
			t.Fatalf("unexpected capture: %#v", body)
		}
		if name == "$exception" {
			if properties["$exception_fingerprint"] == nil || properties["$exception_list"] == nil {
				t.Fatalf("missing error tracking fields: %#v", properties)
			}
		} else if len(properties) != 10 {
			t.Fatalf("unexpected operation properties: %#v", properties)
		}
		payload, _ := json.Marshal(body)
		for _, private := range []string{privateKey, principal.String(), scope.OrganizationID().String()} {
			if strings.Contains(string(payload), private) {
				t.Fatal("capture contained private identity or signing material")
			}
		}
		seen[name] = true
	}
	if len(seen) != 2 || !seen["api_operation"] || !seen["$exception"] {
		t.Fatalf("sent events: %v", seen)
	}
}

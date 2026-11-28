package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/runtimeevent"
	"github.com/zasp-ai/zasp-sec/services/platform/sensor"
)

type coreTestSensorAuthority struct {
	preciseIngestAuthorityStub
	authentications int
}

func (authority *coreTestSensorAuthority) Authenticate(context.Context, *sensor.TokenCredential) (runtimeevent.IngestAuthority, error) {
	authority.authentications++
	return runtimeevent.IngestAuthority{}, runtimeevent.ErrProductionIngestDenied
}

func TestCoreEventIngressPreservesTokenAndScopeChecks(t *testing.T) {
	peers := []netip.Prefix{netip.MustParsePrefix("10.42.2.0/24"), netip.MustParsePrefix("fd00:42::/64")}
	credential, err := sensor.NewTokenCredential(bytes.Repeat([]byte{0x42}, 16), bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer credential.Destroy()
	wire, err := credential.Wire()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, peer, forbiddenHeader string
		proxied, badToken           bool
		want, authentications       int
	}{
		{"direct sensor", "203.0.113.24:443", "", false, false, 403, 1},
		{"private ingress", "10.42.2.17:4444", "", true, false, 403, 1},
		{"IPv6 private ingress", "[fd00:42::8]:4444", "", true, false, 403, 1},
		{"untrusted socket claiming a proxy", "203.0.113.24:443", "", true, false, 400, 0},
		{"malformed peer", "10.42.2.17", "", true, false, 400, 0},
		{"caller scope at trusted ingress", "10.42.2.17:4444", "X-Zasp-Scope", true, false, 400, 0},
		{"forwarded credentials at trusted ingress", "10.42.2.17:4444", "X-Forwarded-Authorization", true, false, 400, 0},
		{"invalid token at trusted ingress", "10.42.2.17:4444", "", true, true, 403, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			authority := &coreTestSensorAuthority{}
			router, err := newVersionedProductionIngestRouter(authority, productionRawArtifactStub{}, 1<<20, func() time.Time { return time.Now().UTC() }, "runtime-event-v2", peers...)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "/internal/v1/runtime/events", strings.NewReader("{}"))
			r.RemoteAddr = test.peer
			r.Header.Set("Authorization", "Bearer "+wire)
			r.Header.Set("Idempotency-Key", "core-ingress-test-request")
			r.Header.Set("X-Zasp-Runtime-Schema", "runtime-event-v1")
			r.Header.Set("Content-Type", "application/json")
			if test.proxied {
				r.Header.Set("Forwarded", "for=10.42.2.17")
				r.Header.Set("X-Forwarded-For", "10.42.2.17")
				r.Header.Set("X-Forwarded-Host", "site.example.test")
				r.Header.Set("X-Forwarded-Proto", "https")
			}
			if test.badToken {
				r.Header.Set("Authorization", "Bearer invalid")
			}
			if test.forbiddenHeader != "" {
				r.Header.Set(test.forbiddenHeader, "caller-assertion")
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if w.Code != test.want || authority.authentications != test.authentications {
				t.Errorf("got status %d and %d token checks, want %d and %d", w.Code, authority.authentications, test.want, test.authentications)
			}
			if test.proxied && r.Header.Get("X-Forwarded-Host") == "" {
				t.Error("ingress adapter modified the original request")
			}
		})
	}
}

func TestCoreEventIngressRequiresExplicitPeerNetworks(t *testing.T) {
	for _, test := range []struct {
		scope, networks string
		allowed         int
	}{
		{"", "", 0}, {"core", "", 0}, {"core", "10.42.1.0/24,fd00:42::/64", 2},
		{"", "10.42.1.0/24", -1}, {"core", "10.42.1.1/24", -1}, {"core", "0.0.0.0/0", -1},
		{"core", "10.42.1.0/24,10.42.1.0/24", -1}, {"core", "site.example.test", -1},
	} {
		env := validProductionIngestEnvironment()
		env["ZASP_RELEASE_SCOPE"] = test.scope
		env["ZASP_EVENT_INGEST_PROXY_CIDRS"] = test.networks
		config, err := loadProductionIngestConfig(func(key string) string { return env[key] })
		if test.allowed < 0 && err == nil || test.allowed >= 0 && (err != nil || len(config.IngressPeers) != test.allowed) {
			t.Errorf("scope %q, peers %q returned %d networks, err %v", test.scope, test.networks, len(config.IngressPeers), err)
		}
	}
}

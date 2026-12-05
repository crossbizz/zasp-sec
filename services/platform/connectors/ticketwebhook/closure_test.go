package ticketwebhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type closureFixture struct {
	binding   Binding
	event     Closure
	digest    string
	loads     int
	keyReads  int
	writes    int
	receipts  int
	available bool
	revoked   bool
}

func (fixture *closureFixture) LoadClosureBinding(_ context.Context, event Closure) (Binding, bool, error) {
	fixture.loads++
	return fixture.binding, fixture.available && event.DeliveryID == closureFixtureDelivery && event.TicketID == "CASE-42", nil
}

func (fixture *closureFixture) ResolveFindingTicketSecret(_ context.Context, reference string) ([]byte, error) {
	fixture.keyReads++
	if reference != fixture.binding.SecretReference {
		return nil, fmt.Errorf("unexpected reference %q", reference)
	}
	return []byte(closureFixtureSecret), nil
}

func (fixture *closureFixture) RecordClosure(_ context.Context, event Closure, binding Binding, digest string) (bool, error) {
	fixture.writes++
	if fixture.revoked || binding != fixture.binding {
		return false, nil
	}
	if fixture.receipts == 0 {
		fixture.receipts++
		fixture.event, fixture.digest = event, digest
	}
	return true, nil
}

const closureFixtureDelivery = "pid_11111111-1111-4111-8111-111111111111"
const closureFixtureSecret = "synthetic closure fixture authenticates these bytes"

func TestTE02SignedClosureRequiresCurrentRouteAndReusesReceipt(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, time.December, 3, 23, 0, 0, 0, time.UTC)
	fixture := &closureFixture{available: true, binding: Binding{RouteID: "pid_22222222-2222-4222-8222-222222222222", RouteVersion: 3, SecretReference: "secret_ref_ticket_prod"}}
	handler, err := NewClosureHandler(fixture, fixture, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"version":1,"event":"finding.ticket.closed","delivery_id":%q,"ticket_id":"CASE-42","closed_at":%q}`, closureFixtureDelivery, now.Format(time.RFC3339))
	send := func(method, path, text, secret string, modify func(*http.Request)) int {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(text))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Zasp-Delivery-ID", closureFixtureDelivery)
		digest := sha256.Sum256([]byte(text))
		request.Header.Set("X-Zasp-Payload-Digest", "sha256:"+hex.EncodeToString(digest[:]))
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(text))
		request.Header.Set("X-Zasp-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		if modify != nil {
			modify(request)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("callback leaked data: %v", response.Result())
		}
		return response.Code
	}
	for _, test := range []struct {
		name, method, path, text, key string
		modify                        func(*http.Request)
		want                          int
	}{
		{"incorrect method", http.MethodGet, ClosurePath, body, closureFixtureSecret, nil, http.StatusMethodNotAllowed},
		{"sibling path", http.MethodPost, ClosurePath + "/more", body, closureFixtureSecret, nil, http.StatusNotFound},
		{"query path", http.MethodPost, ClosurePath + "?delivery=a", body, closureFixtureSecret, nil, http.StatusNotFound},
		{"oversize payload", http.MethodPost, ClosurePath, strings.Repeat("x", maximumClosureBody+1), closureFixtureSecret, nil, http.StatusRequestEntityTooLarge},
		{"wrong signature", http.MethodPost, ClosurePath, body, "wrong synthetic signing key", nil, http.StatusUnauthorized},
		{"wrong payload digest", http.MethodPost, ClosurePath, body, closureFixtureSecret, func(r *http.Request) { r.Header.Set("X-Zasp-Payload-Digest", "sha256:invalid") }, http.StatusUnauthorized},
		{"unsigned delivery header changed", http.MethodPost, ClosurePath, body, closureFixtureSecret, func(r *http.Request) { r.Header.Set("X-Zasp-Delivery-ID", "pid_99999999-9999-4999-8999-999999999999") }, http.StatusUnauthorized},
		{"duplicate signature header", http.MethodPost, ClosurePath, body, closureFixtureSecret, func(r *http.Request) { r.Header.Add("X-Zasp-Signature", "unexpected") }, http.StatusBadRequest},
		{"duplicate body field", http.MethodPost, ClosurePath, strings.Replace(body, `"version":1`, `"version":1,"version":1`, 1), closureFixtureSecret, nil, http.StatusUnauthorized},
		{"wrong ticket", http.MethodPost, ClosurePath, strings.Replace(body, "CASE-42", "CASE-99", 1), closureFixtureSecret, nil, http.StatusUnauthorized},
		{"wrong event", http.MethodPost, ClosurePath, strings.Replace(body, closureEvent, "finding.ticket.requested", 1), closureFixtureSecret, nil, http.StatusUnauthorized},
		{"future body time", http.MethodPost, ClosurePath, strings.Replace(body, now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339), 1), closureFixtureSecret, nil, http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			if status := send(test.method, test.path, test.text, test.key, test.modify); status != test.want || fixture.writes != 0 {
				t.Fatalf("callback status=%d want=%d writes=%d", status, test.want, fixture.writes)
			}
		})
	}
	if fixture.loads != 2 || fixture.keyReads != 1 {
		t.Fatalf("invalid inputs reached the binding/secret services: %d/%d", fixture.loads, fixture.keyReads)
	}
	for i := 0; i < 2; i++ {
		if status := send(http.MethodPost, ClosurePath, body, closureFixtureSecret, nil); status != http.StatusNoContent {
			t.Fatalf("signed event failed: %d", status)
		}
	}
	if fixture.writes != 2 || fixture.receipts != 1 || fixture.event.ClosedAt != now || fixture.event.DeliveryID != closureFixtureDelivery || fixture.digest == "" {
		t.Fatalf("signed closure created an incorrect receipt: %+v", fixture)
	}
	fixture.revoked = true
	if status := send(http.MethodPost, ClosurePath, body, closureFixtureSecret, nil); status != http.StatusUnauthorized || fixture.receipts != 1 {
		t.Fatalf("route changed after signature lookup: status=%d receipts=%d", status, fixture.receipts)
	}
	fixture.available = false
	if status := send(http.MethodPost, ClosurePath, body, closureFixtureSecret, nil); status != http.StatusUnauthorized || fixture.writes != 3 {
		t.Fatalf("removed route admitted write: status=%d writes=%d", status, fixture.writes)
	}
}

package lineartracker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/ticketwebhook"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	org       = "pid_10000001-0000-4000-8000-000000000001"
	work      = "pid_10000001-0000-4000-8000-000000000002"
	env       = "pid_10000001-0000-4000-8000-000000000003"
	finding   = "pid_10000001-0000-4000-8000-000000000004"
	actor     = "pid_10000001-0000-4000-8000-000000000005"
	id        = "pid_10000001-0000-4000-8000-000000000006"
	team      = "20000001-0000-4000-8000-000000000001"
	project   = "20000001-0000-4000-8000-000000000002"
	linear    = "20000001-0000-4000-8000-000000000003"
	owner     = "20000001-0000-4000-8000-000000000004"
	nextOwner = "20000001-0000-4000-8000-000000000005"
	receipt   = "https://linear.app/security/issue/SEC-12"
)

var fixtureNow = time.Date(2026, 12, 3, 19, 0, 0, 0, time.UTC)

type fixture struct {
	t                                                         *testing.T
	config                                                    Config
	ticket                                                    map[string]any
	created, requests                                         int
	providerRevoked, loseAcknowledgement, callbackUnavailable bool
	returnedOrganization                                      string
	closure                                                   http.Handler
	closureDigest                                             string
	closures                                                  int
}

func setup(t *testing.T) (*fixture, http.Handler) {
	t.Helper()
	productID := func(value string) domain.ProductID {
		t.Helper()
		parsed, err := domain.ParseProductID(value)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	scope, err := domain.NewScope(productID(org), productID(work), productID(env))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, returnedOrganization: linear, config: Config{
		Scope: scope, ProductOrigin: "https://zasp.example.test", LinearWorkspace: "security", LinearOrganizationID: linear,
		LinearTeamID: team, LinearProjectID: project, LinearAssigneeID: owner, LinearAccessToken: "test-only-linear-authorization",
		ProductWebhookSecret: []byte(strings.Repeat("a", 32)), LinearWebhookSecret: []byte(strings.Repeat("b", 32)),
	}}
	f.closure, err = ticketwebhook.NewClosureHandler(f, f, func() time.Time { return fixtureNow })
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newBridge(f.config, f, func() time.Time { return fixtureNow })
	if err != nil {
		t.Fatal(err)
	}
	return f, handler
}

func (f *fixture) RoundTrip(request *http.Request) (*http.Response, error) {
	f.t.Helper()
	if request.URL.String() == f.config.ProductOrigin+ticketwebhook.ClosurePath {
		if request.Header.Get("Authorization") != "" {
			f.t.Error("Linear credential crossed the product boundary")
		}
		w := httptest.NewRecorder()
		if f.callbackUnavailable {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			f.closure.ServeHTTP(w, request)
		}
		return w.Result(), nil
	}
	if request.URL.String() != endpoint || request.Method != http.MethodPost || request.Header.Get("Authorization") != "Bearer "+f.config.LinearAccessToken {
		f.t.Errorf("unexpected provider target or credentials: %s", request.URL.Host)
		return response(http.StatusBadRequest, nil), nil
	}
	f.requests++
	if f.providerRevoked {
		return response(http.StatusUnauthorized, nil), nil
	}
	var wire struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if json.NewDecoder(request.Body).Decode(&wire) != nil {
		return response(http.StatusBadRequest, nil), nil
	}
	nativeID := strings.TrimPrefix(id, "pid_")
	switch {
	case strings.HasPrefix(wire.Query, "query ZaspFindIssue($id: ID!)") && wire.Variables["id"] == nativeID:
		nodes := make([]map[string]any, 0, 1)
		if f.ticket != nil {
			nodes = append(nodes, f.ticket)
		}
		return response(http.StatusOK, map[string]any{"data": map[string]any{
			"organization": objectID(f.returnedOrganization), "issues": map[string]any{"nodes": nodes},
		}}), nil
	case strings.HasPrefix(wire.Query, "mutation ZaspCreateIssue"):
		input, ok := wire.Variables["input"].(map[string]any)
		if !ok || input["id"] != nativeID || input["teamId"] != team || input["projectId"] != project || input["assigneeId"] != owner ||
			input["title"] != "Review Zasp finding "+finding || len(input) != 6 || !strings.Contains(input["description"].(string), "entity_id="+finding) {
			f.t.Error("creation did not preserve exact provider scope and redaction")
			return response(http.StatusBadRequest, nil), nil
		}
		f.created++
		f.ticket = map[string]any{
			"id": nativeID, "identifier": "SEC-12", "url": receipt + "/review-zasp-finding", "description": input["description"],
			"team": objectID(team), "project": objectID(project), "assignee": objectID(owner), "state": map[string]string{"type": "started"}, "completedAt": nil,
		}
		if f.loseAcknowledgement {
			f.loseAcknowledgement = false
			return response(http.StatusServiceUnavailable, nil), nil
		}
		return response(http.StatusOK, map[string]any{"data": map[string]any{"issueCreate": map[string]any{"success": true, "issue": f.ticket}}}), nil
	default:
		f.t.Error("bridge invoked an unreviewed Linear operation")
		return response(http.StatusBadRequest, nil), nil
	}
}

func (f *fixture) ResolveFindingTicketSecret(_ context.Context, reference string) ([]byte, error) {
	if reference != "fixture-route" {
		return nil, errUnavailable
	}
	return bytes.Clone(f.config.ProductWebhookSecret), nil
}

func (f *fixture) LoadClosureBinding(_ context.Context, event ticketwebhook.Closure) (ticketwebhook.Binding, bool, error) {
	return ticketwebhook.Binding{RouteID: "fixture-route", RouteVersion: 1, SecretReference: "fixture-route"}, event.DeliveryID == id && event.TicketID == receipt, nil
}

func (f *fixture) RecordClosure(_ context.Context, event ticketwebhook.Closure, _ ticketwebhook.Binding, digest string) (bool, error) {
	if !event.ClosedAt.Equal(fixtureNow.Add(-time.Second)) || f.closures != 0 && f.closureDigest != digest {
		f.t.Error("closure identity or exact replay changed")
		return false, nil
	}
	if f.closures == 0 {
		f.closures++
		f.closureDigest = digest
	}
	return true, nil
}

func objectID(value string) map[string]string { return map[string]string{"id": value} }

func response(status int, body any) *http.Response {
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
	return w.Result()
}

func scopeJSON() map[string]string {
	return map[string]string{"organization_id": org, "workspace_id": work, "environment_id": env}
}

func zaspDelivery() map[string]any {
	return map[string]any{"delivery_id": id, "scope": scopeJSON(), "event": "finding.ticket.requested", "version": 1,
		"requested_by": actor, "requested_at": fixtureNow.Add(-time.Minute),
		"finding": map[string]any{"id": finding, "version": 1, "title": "confidential fixture title", "severity": "high"},
	}
}

func linearEvent(timestamp time.Time, organization string) map[string]any {
	return map[string]any{"action": "update", "type": "Issue", "organizationId": organization,
		"webhookTimestamp": timestamp.UnixMilli(), "data": map[string]any{"id": strings.TrimPrefix(id, "pid_"), "assigneeId": "changed-outside-zasp"}}
}

func (f *fixture) send(handler http.Handler, path string, payload map[string]any, alter func(*http.Request)) (int, string) {
	f.t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://bridge.example.test"+path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if path == DeliveryPath {
		request.Header.Set("X-Zasp-Delivery-ID", id)
		request.Header.Set("X-Zasp-Payload-Digest", payloadDigest(body))
		request.Header.Set("X-Zasp-Signature", "sha256="+signature(f.config.ProductWebhookSecret, body))
		if payload["event"] == "integration.webhook.test" {
			request.Header.Set("X-Zasp-Event", "integration.webhook.test")
		}
	} else {
		request.Header.Set("Linear-Signature", signature(f.config.LinearWebhookSecret, body))
	}
	if alter != nil {
		alter(request)
	}
	recorded := httptest.NewRecorder()
	handler.ServeHTTP(recorded, request)
	actual := recorded.Result()
	defer actual.Body.Close()
	data, err := io.ReadAll(actual.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return actual.StatusCode, strings.TrimSpace(string(data))
}

func TestTE05ScopedLinearCreateReassignReconnectAndClosure(t *testing.T) {
	f, server := setup(t)
	f.loseAcknowledgement = true
	for range 2 {
		status, body := f.send(server, DeliveryPath, zaspDelivery(), nil)
		if status != http.StatusCreated || body != `{"ticket_id":"`+receipt+`"}` || f.created != 1 || f.ticket["assignee"].(map[string]string)["id"] != owner {
			t.Fatalf("create and exact receipt recovery = %d %s, writes=%d", status, body, f.created)
		}
	}
	// The Linear owner can change on the existing issue. Delivery replay must
	// preserve that reassignment while reading the same provider identity.
	f.ticket["assignee"] = objectID(nextOwner)
	if status, _ := f.send(server, StatusPath, linearEvent(fixtureNow, linear), nil); status != http.StatusNoContent || f.closures != 0 {
		t.Fatalf("owner update was mistaken for completion: %d", status)
	}
	f.providerRevoked = true
	if status, _ := f.send(server, DeliveryPath, zaspDelivery(), nil); status != http.StatusServiceUnavailable || f.created != 1 {
		t.Fatalf("revoked provider access = %d, writes=%d", status, f.created)
	}
	f.providerRevoked = false
	if status, body := f.send(server, DeliveryPath, zaspDelivery(), nil); status != http.StatusCreated || !strings.Contains(body, receipt) || f.created != 1 || f.ticket["assignee"].(map[string]string)["id"] != nextOwner {
		t.Fatalf("reconnect replay = %d %s, writes=%d", status, body, f.created)
	}
	f.ticket["state"] = map[string]string{"type": "completed"}
	f.ticket["completedAt"] = fixtureNow.Add(-time.Second)
	f.callbackUnavailable = true
	if status, _ := f.send(server, StatusPath, linearEvent(fixtureNow, linear), nil); status != http.StatusServiceUnavailable || f.closures != 0 {
		t.Fatalf("temporary callback unavailability = %d", status)
	}
	f.callbackUnavailable = false
	for range 2 {
		if status, _ := f.send(server, StatusPath, linearEvent(fixtureNow, linear), nil); status != http.StatusNoContent || f.closures != 1 {
			t.Fatalf("authenticated closure and exact replay = %d, closures=%d", status, f.closures)
		}
	}
}

func TestTE05LinearRejectsCrossScopeAndAmbiguousIdentityBeforeEffects(t *testing.T) {
	f, server := setup(t)
	foreign := zaspDelivery()
	foreign["scope"] = map[string]string{"organization_id": org, "workspace_id": work, "environment_id": actor}
	cases := []struct {
		name, path string
		payload    map[string]any
		alter      func(*http.Request)
	}{
		{"foreign Zasp scope", DeliveryPath, foreign, nil},
		{"wrong product signature", DeliveryPath, zaspDelivery(), func(r *http.Request) { r.Header.Set("X-Zasp-Signature", "sha256=invalid") }},
		{"wrong product digest", DeliveryPath, zaspDelivery(), func(r *http.Request) { r.Header.Set("X-Zasp-Payload-Digest", "sha256:invalid") }},
		{"foreign Linear organization", StatusPath, linearEvent(fixtureNow, project), nil},
		{"expired Linear signature", StatusPath, linearEvent(fixtureNow.Add(-2*time.Minute), linear), nil},
	}
	for _, candidate := range cases {
		t.Run(candidate.name, func(t *testing.T) {
			if status, _ := f.send(server, candidate.path, candidate.payload, candidate.alter); status != http.StatusUnauthorized || f.requests != 0 {
				t.Fatalf("boundary failed with status %d, %d provider calls", status, f.requests)
			}
		})
	}
	testDelivery := map[string]any{"delivery_id": id, "scope": scopeJSON(), "event": "integration.webhook.test", "version": 1,
		"sent_at": fixtureNow, "integration": map[string]any{"id": finding, "version": 1}}
	if status, _ := f.send(server, DeliveryPath, testDelivery, nil); status != http.StatusNoContent || f.requests != 0 {
		t.Fatalf("signed delivery probe = %d, %d provider requests", status, f.requests)
	}
	f.returnedOrganization = project
	if status, _ := f.send(server, DeliveryPath, zaspDelivery(), nil); status != http.StatusServiceUnavailable || f.created != 0 {
		t.Fatalf("provider token crossed organization boundary: %d", status)
	}
	f.returnedOrganization = linear
	if status, _ := f.send(server, DeliveryPath, zaspDelivery(), nil); status != http.StatusCreated {
		t.Fatal(status)
	}
	f.ticket["project"] = objectID(team)
	if status, _ := f.send(server, DeliveryPath, zaspDelivery(), nil); status != http.StatusConflict || f.created != 1 {
		t.Fatalf("moved issue was recreated or disclosed: %d", status)
	}
	f.ticket["state"] = map[string]string{"type": "completed"}
	f.ticket["completedAt"] = fixtureNow.Add(-time.Second)
	if status, _ := f.send(server, StatusPath, linearEvent(fixtureNow, linear), nil); status != http.StatusNoContent || f.closures != 0 {
		t.Fatalf("moved issue generated a closure: %d", status)
	}
}

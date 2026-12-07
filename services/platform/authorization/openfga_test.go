package authorization

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/openfga/go-sdk"
	fga "github.com/openfga/go-sdk/client"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeservices"
)

const storeID = "01K00000000000000000000001"
const modelID = "01K00000000000000000000002"

func testConfig(url string) runtimeservices.Config {
	return runtimeservices.Config{Enabled: true, Environment: "test", TemporalAddress: "127.0.0.1:7233", Namespace: "zasp-dev", TaskQueue: "zasp-security", DiscoveryTaskQueue: "zasp-discovery", FGAURL: url, StoreID: storeID, ModelID: modelID, FGATokenFile: "/test/token", Timeout: time.Second}
}

// Exercises our SDK boundary against HTTP responses: wrong model/store or
// consistency must never get an allow; service errors cannot leak response data.
func TestOpenFGACheck(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		allowed    bool
		wantErr    error
	}{
		{"allow", `{"allowed":true}`, 200, true, nil}, {"deny", `{"allowed":false}`, 200, false, nil},
		{"outage", `{"message":"secret response"}`, 503, false, ErrUnavailable},
		{"malformed", `not-json`, 200, false, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Model       string                                  `json:"authorization_model_id"`
					Consistency string                                  `json:"consistency"`
					Tuple       struct{ User, Relation, Object string } `json:"tuple_key"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if r.URL.Path != "/stores/"+storeID+"/check" || body.Model != modelID || body.Consistency != "HIGHER_CONSISTENCY" || body.Tuple.User != "user:"+principal || body.Tuple.Relation != "view" {
					t.Errorf("wrong authorization boundary: %s %#v", r.URL.Path, body)
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client, err := fga.NewSdkClient(&fga.ClientConfiguration{ApiUrl: server.URL, StoreId: "01K00000000000000000000003", AuthorizationModelId: "01K00000000000000000000004"})
			if err != nil {
				t.Fatal(err)
			}
			checker, err := NewOpenFGA(client, testConfig(server.URL))
			if err != nil {
				t.Fatal(err)
			}
			decision, err := checker.Check(context.Background(), exampleRequest())
			if decision.Allowed != tc.allowed || decision.ModelID != modelID || !errors.Is(err, tc.wantErr) {
				t.Fatalf("decision %#v error %v", decision, err)
			}
		})
	}
}

func TestOpenFGARejectsUntrustedInput(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; t.Error("invalid input reached dependency") }))
	defer server.Close()
	client, _ := fga.NewSdkClient(&fga.ClientConfiguration{ApiUrl: server.URL})
	checker, err := NewOpenFGA(client, testConfig(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	r := exampleRequest()
	r.Permission = "organization_admin"
	d, err := checker.Check(context.Background(), r)
	if d.Allowed || !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid relation: %#v %v", d, err)
	}
	d, err = checker.Check(nil, exampleRequest())
	if d.Allowed || !errors.Is(err, ErrInvalid) || calls != 0 {
		t.Fatalf("nil context: %#v %v calls=%d", d, err, calls)
	}
	if _, err := NewOpenFGA(nil, testConfig(server.URL)); err == nil {
		t.Fatal("nil client accepted")
	}
	config := testConfig(server.URL)
	config.ModelID = ""
	if _, err := NewOpenFGA(client, config); err == nil {
		t.Fatal("unpinned model accepted")
	}
}

func TestOpenFGACollectionBatchChecks(t *testing.T) {
	ctx := context.Background()
	requests := make([]CheckRequest, 65)
	bindings := make(map[string]bool, len(requests))
	for i := range requests {
		request := exampleRequest()
		request.ResourceID = fmt.Sprintf("pid_50000000-0000-4000-8000-%012d", i+1)
		if i%2 == 0 {
			request.Permission = "manage_findings"
		}
		binding, err := Map(request)
		if err != nil {
			t.Fatal(err)
		}
		requests[i] = request
		bindings[binding.Object+"/"+binding.Relation] = i%2 == 0
	}
	var calls, checked atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body sdk.BatchCheckRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/stores/"+storeID+"/batch-check" ||
			body.GetAuthorizationModelId() != modelID || body.GetConsistency() != sdk.CONSISTENCYPREFERENCE_HIGHER_CONSISTENCY ||
			len(body.Checks) == 0 || len(body.Checks) > 50 {
			t.Errorf("wrong batch boundary, path=%s size=%d", r.URL.Path, len(body.Checks))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		checked.Add(int64(len(body.Checks)))
		results := map[string]map[string]bool{}
		for _, item := range body.Checks {
			allowed, known := bindings[item.TupleKey.Object+"/"+item.TupleKey.Relation]
			if _, seen := results[item.CorrelationId]; seen || !known || item.CorrelationId == "" || item.TupleKey.User != "user:"+principal {
				t.Error("invalid binding or repeated correlation ID")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results[item.CorrelationId] = map[string]bool{"allowed": allowed}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": results})
	}))
	defer server.Close()
	checker := newBatchTestChecker(t, server.URL)
	decisions, err := checker.CheckBatch(ctx, requests)
	if err != nil || len(decisions) != len(requests) || calls.Load() != 2 || checked.Load() != int64(len(requests)) {
		t.Fatalf("batch calls=%d checks=%d decisions=%d error=%v", calls.Load(), checked.Load(), len(decisions), err)
	}
	for i, decision := range decisions {
		if decision.ModelID != modelID || decision.Allowed != (i%2 == 0) {
			t.Fatalf("incorrect decision %d: %+v", i, decision)
		}
	}
	requests[len(requests)-1].Permission = "invalid"
	if decisions, err := checker.CheckBatch(ctx, requests); !errors.Is(err, ErrInvalid) || decisions != nil || calls.Load() != 2 {
		t.Fatalf("invalid input reached transport: calls=%d decisions=%d error=%v", calls.Load(), len(decisions), err)
	}
}

func TestOpenFGACollectionBatchRejectsIncompleteDecisions(t *testing.T) {
	for _, kind := range []string{"missing", "unknown", "error", "absent decision", "transport failure"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body sdk.BatchCheckRequest
				if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Checks) != 2 {
					t.Error("expected two exact checks")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				first, second := body.Checks[0].CorrelationId, body.Checks[1].CorrelationId
				result := map[string]any{first: map[string]bool{"allowed": true}, second: map[string]bool{"allowed": true}}
				switch kind {
				case "missing":
					delete(result, second)
				case "unknown":
					delete(result, second)
					result["another-check"] = map[string]bool{"allowed": true}
				case "error":
					result[second] = map[string]any{"allowed": true, "error": map[string]string{"input_error": "validation_error", "message": "untrusted detail"}}
				case "absent decision":
					result[second] = map[string]any{}
				case "transport failure":
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
			}))
			defer server.Close()
			checker := newBatchTestChecker(t, server.URL)
			decisions, err := checker.CheckBatch(context.Background(), []CheckRequest{exampleRequest(), exampleRequest()})
			if !errors.Is(err, ErrUnavailable) || decisions != nil {
				t.Fatalf("partial authorization escaped the request: decisions=%+v error=%v", decisions, err)
			}
		})
	}
}

func newBatchTestChecker(t *testing.T, url string) BatchChecker {
	t.Helper()
	client, err := fga.NewSdkClient(&fga.ClientConfiguration{ApiUrl: url, StoreId: "01K00000000000000000000003", AuthorizationModelId: "01K00000000000000000000004"})
	if err != nil {
		t.Fatal(err)
	}
	checker, err := NewOpenFGA(client, testConfig(url))
	if err != nil {
		t.Fatal(err)
	}
	return checker
}

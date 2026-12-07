//go:build !siteworker

package authorization

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/openfga/go-sdk"
)

func TestOpenFGAViewCollectionKeepsExactDecisions(t *testing.T) {
	requests, objects := viewCollectionFixture(t)
	foreign := requests[1]
	foreign.OrganizationID = "pid_90000000-0000-4000-8000-000000000001"
	foreignObject, err := Map(foreign)
	if err != nil {
		t.Fatal(err)
	}
	streamResult := func(object string) string { return fmt.Sprintf("{\"result\":{\"object\":%q}}\n", object) }
	var completeStream strings.Builder
	for _, object := range objects[:len(objects)-2] {
		completeStream.WriteString(streamResult(object))
	}
	for _, scenario := range []struct {
		name         string
		streamBody   string
		streamStatus int
		truncated    bool
		acceptFirst  bool
		acceptAll    bool
		failExact    bool
	}{
		{name: "clean partial EOF with duplicate and foreign object", streamBody: streamResult(objects[0]) + streamResult(objects[0]) + streamResult(foreignObject.Object), acceptFirst: true},
		{name: "complete stream still checks scoped metadata exactly", streamBody: completeStream.String(), acceptAll: true},
		{name: "late decoding failure", streamBody: streamResult(objects[0]) + "broken json\n"},
		{name: "invalid streamed object", streamBody: streamResult(objects[0]) + streamResult("")},
		{name: "late gateway error", streamBody: streamResult(objects[0]) + `{"error":{"code":13,"message":"aborted"}}` + "\n"},
		{name: "truncated transport", streamBody: streamResult(objects[0]), truncated: true},
		{name: "unavailable endpoint", streamStatus: http.StatusNotFound},
		{name: "exact fallback fails closed", streamBody: completeStream.String(), failExact: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var streamCalls, exactChecks atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/stores/" + storeID + "/streamed-list-objects":
					streamCalls.Add(1)
					var request sdk.ListObjectsRequest
					if json.NewDecoder(r.Body).Decode(&request) != nil || request.GetAuthorizationModelId() != modelID ||
						request.GetConsistency() != sdk.CONSISTENCYPREFERENCE_HIGHER_CONSISTENCY ||
						request.User != "user:"+principal || request.Relation != "view" || request.Type != "resource" {
						t.Error("stream did not use the same exact user, relation, store, model and consistency")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if scenario.streamStatus != 0 {
						w.WriteHeader(scenario.streamStatus)
						return
					}
					w.Header().Set("Content-Type", "application/x-ndjson")
					if scenario.truncated {
						w.Header().Set("Content-Length", fmt.Sprint(len(scenario.streamBody)+24))
					}
					_, _ = w.Write([]byte(scenario.streamBody))
				case "/stores/" + storeID + "/batch-check":
					var request sdk.BatchCheckRequest
					if json.NewDecoder(r.Body).Decode(&request) != nil || request.GetAuthorizationModelId() != modelID || request.GetConsistency() != sdk.CONSISTENCYPREFERENCE_HIGHER_CONSISTENCY {
						t.Error("fallback did not use exact batch transport")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					exactChecks.Add(int64(len(request.Checks)))
					results := map[string]map[string]bool{}
					for _, item := range request.Checks {
						if !scenario.failExact {
							results[item.CorrelationId] = map[string]bool{"allowed": item.TupleKey.Object == objects[2] || item.TupleKey.Object == objects[len(objects)-1]}
						}
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"result": results})
				default:
					t.Errorf("unexpected endpoint %s", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			checker := newBatchTestChecker(t, server.URL).(*OpenFGA)
			decisions, err := checker.CheckViewCollection(context.Background(), requests)
			if scenario.failExact {
				if !errors.Is(err, ErrUnavailable) || decisions != nil || streamCalls.Load() != 1 || exactChecks.Load() != 1 {
					t.Fatalf("exact failure returned partial decisions: count=%d, error=%v", len(decisions), err)
				}
				return
			}
			expectedExact := len(requests)
			if scenario.acceptFirst {
				expectedExact -= 2 // The same candidate appears twice in the request.
			}
			if scenario.acceptAll {
				expectedExact = 1 // The environment is a separate OpenFGA object type.
			}
			if err != nil || streamCalls.Load() != 1 || exactChecks.Load() != int64(expectedExact) || len(decisions) != len(requests) {
				t.Fatalf("stream calls=%d, exact checks=%d, decisions=%d, error=%v", streamCalls.Load(), exactChecks.Load(), len(decisions), err)
			}
			for i, decision := range decisions {
				want := scenario.acceptAll || i == 2 || i == len(requests)-1 || scenario.acceptFirst && objects[i] == objects[0]
				if decision.ModelID != modelID || decision.Allowed != want {
					t.Fatalf("decision %d=%+v, allowed should be %t", i, decision, want)
				}
			}
		})
	}
}

func TestOpenFGAViewCollectionKeepsIncompatibleChecksOnBatch(t *testing.T) {
	requests, _ := viewCollectionFixture(t)
	requests[len(requests)-1].Permission = "view_audit"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request sdk.BatchCheckRequest
		if !strings.HasSuffix(r.URL.Path, "/batch-check") || json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("incompatible requests must use batch")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := map[string]map[string]bool{}
		for _, item := range request.Checks {
			results[item.CorrelationId] = map[string]bool{"allowed": item.TupleKey.Relation == "view_audit"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": results})
	}))
	defer server.Close()
	checker := newBatchTestChecker(t, server.URL).(*OpenFGA)
	decisions, err := checker.CheckViewCollection(context.Background(), requests)
	if err != nil || len(decisions) != len(requests) {
		t.Fatalf("decisions=%d, error=%v", len(decisions), err)
	}
	for i, decision := range decisions {
		if decision.Allowed != (i == len(requests)-1) {
			t.Fatalf("unexpected exact decision %d=%+v", i, decision)
		}
	}
}

func TestOpenFGAViewCollectionBoundsCandidateCount(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("oversized checks reached OpenFGA")
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	checker := newBatchTestChecker(t, server.URL).(*OpenFGA)
	decisions, err := checker.CheckViewCollection(context.Background(), make([]CheckRequest, 10_001))
	if !errors.Is(err, ErrUnavailable) || decisions != nil {
		t.Fatalf("oversized collection decisions=%d, error=%v", len(decisions), err)
	}
}

func viewCollectionFixture(t *testing.T) ([]CheckRequest, []string) {
	t.Helper()
	requests := make([]CheckRequest, 260)
	for i := range requests {
		requests[i] = exampleRequest()
		requests[i].ResourceID = fmt.Sprintf("pid_50000000-0000-4000-8000-%012d", i+1)
		if i%3 == 0 {
			requests[i].ResourceType = "agent"
		}
	}
	metadata := exampleRequest()
	metadata.ResourceType, metadata.ResourceID = "environment", metadata.EnvironmentID
	requests = append(requests, requests[0], metadata)
	objects := make([]string, len(requests))
	for i, request := range requests {
		binding, err := Map(request)
		if err != nil {
			t.Fatal(err)
		}
		objects[i] = binding.Object
	}
	return requests, objects
}

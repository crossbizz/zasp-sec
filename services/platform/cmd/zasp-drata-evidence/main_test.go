package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type drataFixture func(*http.Request) (*http.Response, error)

func (fixture drataFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	return fixture(r)
}

func TestTE09DrataPeriodUpsertsSameEvidenceAfterReconnect(t *testing.T) {
	now := time.Date(2026, 11, 22, 2, 0, 0, 0, time.UTC)
	settings := config{
		Organization:       "pid_10000001-0000-4000-8000-000000000001",
		Workspace:          "pid_10000001-0000-4000-8000-000000000002",
		Environment:        "pid_10000001-0000-4000-8000-000000000003",
		Actor:              "pid_10000001-0000-4000-8000-000000000004",
		ProductOrigin:      "https://zasp.example.test",
		ProductSessionFile: filepath.Join(t.TempDir(), "private-session"),
		DrataWorkspace:     10, DrataControl: 20, DrataTest: 30, Connection: 40, Resource: 50,
	}
	raw := fmt.Sprintf(`{
		"schema":"code-cloud-period.v1","id":"pid_10000001-0000-4000-8000-000000000005",
		"organization_id":%q,"workspace_id":%q,"environment_id":%q,"export_actor":%q,
		"period_start":"2026-11-01T00:00:00Z","period_end":"2026-11-21T00:00:00Z",
		"captured_at":"2026-11-22T01:00:00Z","expires_at":"2026-11-29T01:00:00Z",
		"eligible_assets":4,"assessed_assets":1,"unknown_assets":3,"scoped_exceptions":2,
		"control_review":{"framework":"soc2_security","control_id":"soc2_security-findings",
		"evidence_scope":"assessment_coverage_for_finding_review","as_of":"2026-11-21T00:00:00Z"},
		"assets":[{"title":"PRIVATE-USER-DETAIL"}],"occurrences":[{"file":"PRIVATE-REPOSITORY"}]
	}`, settings.Organization, settings.Workspace, settings.Environment, settings.Actor)
	const fixtureSession = "fixture-current-product-session"
	if err := os.WriteFile(settings.ProductSessionFile, []byte(fixtureSession), 0600); err != nil {
		t.Fatal(err)
	}
	var report snapshot
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		t.Fatal(err)
	}
	const recordID = "43b0c5fd-8d49-4c48-aed4-397907ff92e7"
	var loggedRequests, writes, productReads, revokedAt, driftAt int
	authorizedBody := raw
	var sent []byte
	mapped := true
	response := func(status int, value string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(value))}, nil
	}
	publisher := drata{config: settings, token: "original-grant-value", client: &http.Client{Transport: drataFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "zasp.example.test" {
			productReads++
			if r.Method != http.MethodGet || r.URL.Path != "/api/v1/code-cloud/evidence-exports/"+report.ID ||
				r.Header.Get("X-Zasp-Expected-Scope") != settings.Organization+"/"+settings.Workspace+"/"+settings.Environment ||
				r.Header.Get("Cookie") != "__Host-zasp_session="+fixtureSession || r.Header.Get("Authorization") != "" {
				t.Fatal("evidence read did not use exact current product session and scope")
			}
			if productReads == revokedAt {
				return response(http.StatusNotFound, `{"code":"not_found"}`)
			}
			if productReads == driftAt {
				return response(http.StatusOK, strings.Replace(raw, "PRIVATE-REPOSITORY", "CHANGED", 1))
			}
			return response(http.StatusOK, authorizedBody)
		}
		loggedRequests++
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Zasp-Expected-Scope") != "" {
			t.Fatal("product credential or scope header reached Drata")
		}
		if r.URL.Scheme != "https" || r.URL.Host != "public-api.drata.com" {
			t.Fatalf("unexpected destination %s", r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer restored-grant-value" && writes > 0 {
			return response(401, `{"error":"PRIVATE-PROVIDER-ERROR"}`)
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /public/v2/custom-connections/40":
			if len(r.URL.Query()["expand[]"]) != 2 {
				t.Fatal("missing connection scope expansion")
			}
			return response(200, `{"id":40,"providerTypes":["CUSTOM"],"customResources":[{"id":50}],"workspaces":[{"id":10}]}`)
		case "GET /public/v2/workspaces/10/monitoring-tests/30":
			if r.URL.Query().Get("expand[]") != "controls" {
				t.Fatal("missing monitor control mapping expansion")
			}
			if !mapped {
				return response(200, `{"id":61,"testId":30,"testSource":"CUSTOM","checkStatus":"ENABLED","draft":false,"controls":[{"id":21}]}`)
			}
			return response(200, `{"id":61,"testId":30,"testSource":"CUSTOM","checkStatus":"ENABLED","draft":false,"controls":[{"id":20}]}`)
		case "POST /public/v2/custom-connections/40/resources/50/records":
			writes++
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(body, []byte("PRIVATE-")) || bytes.Contains(body, []byte(settings.Actor)) || !bytes.Contains(body, []byte(`"unknown_assets":3`)) {
				t.Fatalf("unexpected projection %s", body)
			}
			if sent == nil {
				sent = body
				return nil, errors.New("connection lost after provider committed")
			}
			if !bytes.Equal(sent, body) {
				t.Fatalf("retry changed the period or payload %s", body)
			}
			record := strings.TrimSuffix(strings.TrimPrefix(string(body), `{"data":`), "}")
			return response(200, fmt.Sprintf(`{"id":%q,"statusCode":200,"data":%s}`, recordID, record))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
			return nil, nil
		}
	})}}
	foreignSettings := settings
	foreignSettings.ProductOrigin = "https://public-api.drata.com"
	if _, err := foreignSettings.snapshotSource(publisher.client); !errors.Is(err, errSnapshot) {
		t.Fatal("provider host accepted for product session")
	}
	var err error
	publisher.source, err = settings.snapshotSource(publisher.client)
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.source.Close()
	authorizedBody = strings.Replace(raw, settings.Environment, settings.Workspace, 1)
	if _, err := publisher.publish(t.Context(), report.ID, now); !errors.Is(err, errSnapshot) || loggedRequests != 0 {
		t.Fatalf("foreign export reached provider, error %v", err)
	}
	authorizedBody = strings.Replace(raw, control, "other", 1)
	if _, err := publisher.publish(t.Context(), report.ID, now); !errors.Is(err, errSnapshot) || loggedRequests != 0 {
		t.Fatalf("unmapped local control reached provider, error %v", err)
	}
	authorizedBody = raw
	if _, err := publisher.publish(t.Context(), report.ID, report.Expires); !errors.Is(err, errSnapshot) || loggedRequests != 0 {
		t.Fatalf("expired export reached provider, error %v", err)
	}
	revokedAt = productReads + 2
	if _, err := publisher.publish(t.Context(), report.ID, now); !errors.Is(err, errSnapshot) || writes != 0 || loggedRequests != 2 {
		t.Fatalf("revoked export reached Drata upsert after mapping, error %v", err)
	}
	driftAt = productReads + 2
	if _, err := publisher.publish(t.Context(), report.ID, now); !errors.Is(err, errSnapshot) || writes != 0 || loggedRequests != 4 {
		t.Fatalf("changed export reached Drata upsert after mapping, error %v", err)
	}
	if _, err := publisher.publish(t.Context(), report.ID, now); !errors.Is(err, errReceipt) || writes != 1 {
		t.Fatalf("lost acknowledgement was skipped, calls %d and error %v", writes, err)
	}
	if _, err := publisher.publish(t.Context(), report.ID, now); !errors.Is(err, errGrant) || writes != 1 {
		t.Fatalf("grant revocation was not enforced, calls %d and error %v", writes, err)
	}
	publisher.token = "restored-grant-value"
	mapped = false
	if _, err := publisher.publish(t.Context(), report.ID, now); !errors.Is(err, errMapping) || writes != 1 {
		t.Fatalf("unmapped control was not enforced, calls %d and error %v", writes, err)
	}
	mapped = true
	first, err := publisher.publish(t.Context(), report.ID, now)
	if err != nil || first.Record != recordID || first.Snapshot != report.ID || !first.End.Equal(report.End) {
		t.Fatalf("invalid receipt %+v, error %v", first, err)
	}
	replay, err := publisher.publish(t.Context(), report.ID, now)
	if err != nil || replay != first || writes != 3 {
		t.Fatalf("replay diverged %+v, calls %d and error %v", replay, writes, err)
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/cmd/internal/periodsnapshot"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	testOrg     = "pid_10000001-0000-4000-8000-000000000001"
	testWS      = "pid_10000001-0000-4000-8000-000000000002"
	testEnv     = "pid_10000001-0000-4000-8000-000000000003"
	testActor   = "pid_10000001-0000-4000-8000-000000000004"
	testExport  = "pid_10000001-0000-4000-8000-000000000005"
	testFinding = "pid_10000001-0000-4000-8000-000000000006"
	badFinding  = "pid_10000001-0000-4000-8000-000000000007"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTE08RedactedFindingEventsRetainExactReceiptsAcrossLostAcknowledgement(t *testing.T) {
	const confidential = "could contain a confidential source title"
	now := time.Date(2026, 12, 3, 19, 0, 0, 0, time.UTC)
	org, _ := domain.ParseProductID(testOrg)
	workspace, _ := domain.ParseProductID(testWS)
	environment, _ := domain.ParseProductID(testEnv)
	scope, err := domain.NewScope(org, workspace, environment)
	if err != nil {
		t.Fatal(err)
	}
	p := publisher{Scope: scope, ExportActor: testActor, Origin: "https://zasp.example.test",
		Destination: "https://siem.example.test/intake", Key: []byte(strings.Repeat("k", 32))}
	rows := []map[string]any{{"finding_id": testFinding, "name": confidential}, {"finding_id": testFinding, "owner": confidential}, {"finding_id": badFinding, "title": confidential}}
	snapshot := map[string]any{
		"schema": "code-cloud-period.v1", "id": testExport, "organization_id": testOrg, "workspace_id": testWS, "environment_id": testEnv,
		"export_actor": testActor, "captured_at": now.Add(-time.Minute), "expires_at": now.Add(time.Hour), "occurrences": rows,
	}
	data, _ := json.Marshal(snapshot)
	spool := filepath.Join(t.TempDir(), "private")
	lock, err := lockDirectory(spool)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if concurrent, err := lockDirectory(spool); err == nil {
		concurrent.Close()
		t.Fatal("second publisher acquired the same receipt directory")
	}
	accepted := map[string][]byte{}
	requests := map[string]int{}
	const fixtureSession = "fixture-current-product-session"
	snapshotStatus, findingStatus := http.StatusOK, http.StatusOK
	productCalls := 0
	p.Client = &http.Client{Transport: transportFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "zasp.example.test" {
			productCalls++
			if request.Method != http.MethodGet || request.Header.Get("X-Zasp-Expected-Scope") != testOrg+"/"+testWS+"/"+testEnv ||
				request.Header.Get("Cookie") != "__Host-zasp_session="+fixtureSession || request.Header.Get("X-Zasp-Signature") != "" {
				t.Fatal("evidence read did not use exact current product session and scope")
			}
			status, body := 0, ""
			switch request.URL.Path {
			case "/api/v1/code-cloud/evidence-exports/" + testExport:
				status, body = snapshotStatus, string(data)
			case "/api/v1/findings/" + testFinding, "/api/v1/findings/" + badFinding:
				status, body = findingStatus, `{"id":"`+strings.TrimPrefix(request.URL.Path, "/api/v1/findings/")+`"}`
			default:
				t.Fatalf("unexpected product read %s", request.URL.Path)
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		if request.Header.Get("Cookie") != "" || request.Header.Get("X-Zasp-Expected-Scope") != "" {
			t.Fatal("product credential or scope header reached provider")
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		var delivered event
		if request.URL.String() != p.Destination || request.Method != http.MethodPost || json.Unmarshal(body, &delivered) != nil ||
			strings.Contains(string(body), confidential) || strings.Contains(string(body), "export_actor") ||
			delivered.EnvironmentID != testEnv || !strings.Contains(delivered.Link, "entity_id="+delivered.FindingID) ||
			request.Header.Get("Idempotency-Key") != delivered.EventID {
			t.Fatal("unstable, unredacted or cross-scope delivery")
		}
		mac := hmac.New(sha256.New, p.Key)
		_, _ = mac.Write(body)
		if request.Header.Get("X-Zasp-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Fatal("signature mismatch")
		}
		requests[delivered.EventID]++
		status, answer := http.StatusOK, ""
		if delivered.FindingID == badFinding {
			status, answer = http.StatusUnprocessableEntity, confidential
		} else if previous, found := accepted[delivered.EventID]; !found {
			accepted[delivered.EventID] = body
			return nil, errors.New("lost response after receiver accepted")
		} else if !bytes.Equal(previous, body) {
			t.Fatal("retry changed accepted event bytes")
		} else if requests[delivered.EventID] == 2 {
			status = http.StatusAccepted
		} else {
			encoded, _ := json.Marshal(map[string]string{"event_id": delivered.EventID, "receipt_id": "fixture-siem-42"})
			answer = string(encoded)
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(answer))}, nil
	})}
	sessionFile := filepath.Join(t.TempDir(), "private-session")
	if err := os.WriteFile(sessionFile, []byte(fixtureSession), 0600); err != nil {
		t.Fatal(err)
	}
	p.Source, err = periodsnapshot.Open(p.Origin, p.ExportActor, sessionFile, scope, p.Client)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Source.Close()
	snapshotStatus = http.StatusNotFound
	if entries, err := p.currentSnapshot(t.Context(), testExport, now); err == nil || len(entries) != 0 || len(requests) != 0 {
		t.Fatalf("revoked snapshot produced events: %v, %v", entries, err)
	}
	snapshotStatus = http.StatusOK
	entries, err := p.currentSnapshot(t.Context(), testExport, now)
	if err != nil || len(entries) != 2 {
		t.Fatalf("snapshot groups = %d, %v", len(entries), err)
	}
	var good, rejected receipt
	for _, entry := range entries {
		if entry.Event.FindingID == testFinding {
			good = entry
		} else {
			rejected = entry
		}
	}
	findingStatus = http.StatusForbidden
	current, err := p.run(t.Context(), spool, good, now)
	if err != nil || current.State != "queued" || current.Attempts != 0 || current.Error != "source_access_unconfirmed" || len(requests) != 0 {
		t.Fatalf("revoked finding reached provider: %+v, %v", current, err)
	}
	findingStatus = http.StatusOK
	for index, state := range []string{"queued", "sent", "acknowledged", "acknowledged"} {
		current, err := p.run(context.Background(), spool, good, now)
		if err != nil || current.State != state || (index >= 2) != (current.Ack == "fixture-siem-42") {
			t.Fatalf("same logical event attempt %d = %+v, %v", index, current, err)
		}
	}
	if len(accepted) != 1 || requests[good.Event.EventID] != 3 {
		t.Fatal("receiver correlated more than one finding event")
	}
	for range 2 {
		current, err := p.run(context.Background(), spool, rejected, now)
		if err != nil || current.State != "failed" || current.Ack != "" || current.Error != "http_422" {
			t.Fatalf("permanent outcome = %+v, %v", current, err)
		}
	}
	if requests[rejected.Event.EventID] != 1 || productCalls != 7 {
		t.Fatal("permanently rejected payload retried")
	}
	retained, err := os.ReadFile(filepath.Join(spool, rejected.Event.EventID+".json"))
	if err != nil || strings.Contains(string(retained), confidential) {
		t.Fatalf("provider detail persisted: %v", err)
	}

	snapshot["environment_id"] = testActor
	foreign, _ := json.Marshal(snapshot)
	if _, err := p.readSnapshot(foreign, now); err == nil {
		t.Fatal("foreign snapshot admitted")
	}
	if _, err := p.readSnapshot(data, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired snapshot admitted")
	}
}

func TestTE08ProductSessionAndProviderEndpointHaveDistinctOrigins(t *testing.T) {
	const origin = "https://zasp.example.test"
	if validDestination(origin+"/intake", origin) {
		t.Fatal("SIEM intake must have a distinct origin from the product session")
	}
	if !validDestination("https://siem.example.test/intake", origin) {
		t.Fatal("approved distinct provider endpoint rejected")
	}
}

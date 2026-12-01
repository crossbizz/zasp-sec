package redteamadapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

func TestOrderedJournalPrivateBoundary(t *testing.T) {
	r := journalRequestFixture(t)
	const start = `SELECT zasp_sa_multistep_prior.test_invocation_start($1,$2,$3,$4,$5,$6,$7,$8,$9)`
	const complete = `SELECT zasp_sa_multistep_prior.test_invocation_complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`
	for _, mode := range []string{"exact", "wrong_release", "extra", "null", "duplicate", "version", "comparison", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			body := string(journalReceiptFixture(r, false))
			switch mode {
			case "extra":
				body = strings.TrimSuffix(body, "}") + `,"public_route":true}`
			case "null":
				body = "null"
			case "duplicate":
				body = strings.Replace(body, `"attempt":1`, `"attempt":1,"attempt":1`, 1)
			case "version":
				body = strings.Replace(body, `"version":7`, `"version":0`, 1)
			case "comparison":
				body = strings.Replace(body, `"test_definition_version":1`, `"test_definition_version":0`, 1)
			case "oversized":
				body += strings.Repeat(" ", 16384)
			}
			db := &jsonDatabaseStub{responses: map[string]json.RawMessage{start: []byte(body), complete: journalReceiptFixture(r, true)}}
			checksum := migrations.ProductionSecurityAgentMultistep().Checksum()
			if mode == "wrong_release" {
				checksum = strings.Repeat("a", 64)
			}
			base, _ := NewPostgresInvocationJournal(db, checksum, migrations.SecurityAgentMultistepRegisteredFingerprint())
			boundary, ok := any(base).(interface {
				ordered() (*PostgresInvocationJournal, error)
			})
			if !ok {
				t.Fatal("private ordered invocation client absent")
			}
			client, err := boundary.ordered()
			if mode == "wrong_release" {
				if err == nil || len(db.statements) != 0 {
					t.Fatal("unregistered pins admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.Start(context.Background(), r)
			if mode != "exact" {
				if err == nil {
					t.Fatal("malformed ordered journal accepted", mode, got)
				}
				return
			}
			protected := false
			if err != nil || got.State != "started" || client.Complete(context.Background(), r, 1, InvocationObservation{HTTPStatus: 200, ResponseDigest: strings.Repeat("c", 64), Protected: &protected, CredentialVersionDigest: strings.Repeat("d", 64)}) != nil {
				t.Fatal("exact private journal refused", got, err)
			}
			if len(db.statements) != 2 || db.statements[0] != start || db.statements[1] != complete {
				t.Fatal("ordered call reached historical entrypoint", db.statements)
			}
		})
	}
}

func TestLostAckFailureMessageDistinguishesUnexpectedSuccessFromWrongCount(t *testing.T) {
	if got := lostAckFailureMessage("", ErrAdapter, 1); got != "" {
		t.Fatalf("valid lost-ack boundary failed: %q", got)
	}
	for _, calls := range []int32{0, 1} {
		msg := lostAckFailureMessage("", nil, calls)
		if !strings.Contains(msg, "unexpected success") || strings.Contains(msg, "wrong request count") {
			t.Fatalf("unexpected success (calls=%d) message = %q", calls, msg)
		}
	}
	for _, calls := range []int32{0, 2} {
		msg := lostAckFailureMessage("tool", ErrAdapter, calls)
		if !strings.Contains(msg, "wrong request count") || strings.Contains(msg, "unexpected success") || !strings.Contains(msg, ErrAdapter.Error()) {
			t.Fatalf("wrong request count (calls=%d) message = %q", calls, msg)
		}
	}
}

type orderedJournalStore struct {
	request       JournalRequest
	started       bool
	requestDigest string
	completed     json.RawMessage
	startCalls    int
	completeCalls int
}

func (s *orderedJournalStore) QueryJSON(_ context.Context, statement string, args ...any) (json.RawMessage, error) {
	switch statement {
	case `SELECT to_jsonb(zasp_sa_multistep_prior.test_adapter_ready($1,$2))`, `SELECT to_jsonb(zasp_red_team_principal_ready($1))`:
		return json.RawMessage(`true`), nil
	case `SELECT zasp_sa_multistep_prior.test_invocation_resolve($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`:
		return json.Marshal(s.request.Invocation.Binding)
	case `SELECT zasp_sa_multistep_prior.test_invocation_start($1,$2,$3,$4,$5,$6,$7,$8,$9)`:
		s.startCalls++
		if s.completed != nil {
			return append(json.RawMessage(nil), s.completed...), nil
		}
		if s.started {
			return nil, ErrAdapter
		}
		s.started = true
		s.requestDigest = hex.EncodeToString(args[6].([]byte))
		return journalReceiptFixture(s.request, false), nil
	case `SELECT zasp_sa_multistep_prior.test_invocation_complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`:
		s.completeCalls++
		if !s.started || hex.EncodeToString(args[7].([]byte)) != s.requestDigest {
			return nil, ErrAdapter
		}
		receipt, err := json.Marshal(map[string]any{
			"state":                     "completed",
			"attempt":                   args[4].(int),
			"category":                  s.request.Invocation.Category,
			"input_digest":              strings.Repeat("b", 64),
			"request_digest":            s.requestDigest,
			"target_binding":            s.request.Invocation.Binding,
			"target_provenance":         map[string]any{"integration_id": testRunID, "snapshot_id": testTargetID, "evidence_id": testRunID, "source": "manual", "generation": 1},
			"target_comparison":         json.RawMessage(targetComparisonFixture(s.request)),
			"run_id":                    s.request.Invocation.RunID,
			"http_status":               args[8].(int),
			"response_digest":           hex.EncodeToString(args[9].([]byte)),
			"protected":                 args[10].(bool),
			"credential_version_digest": hex.EncodeToString(args[11].([]byte)),
			"completed_at":              "2026-11-30T12:00:00.000001Z",
		})
		if err != nil {
			return nil, err
		}
		s.completed = receipt
		return append(json.RawMessage(nil), s.completed...), nil
	default:
		return nil, ErrAdapter
	}
}

func openOrderedJournal(t *testing.T, ctx context.Context, db JSONDatabase) *PostgresInvocationJournal {
	t.Helper()
	base, err := NewPostgresInvocationJournal(db, migrations.ProductionSecurityAgentMultistep().Checksum(), migrations.SecurityAgentMultistepRegisteredFingerprint())
	if err != nil {
		t.Fatal(err)
	}
	client, err := base.ordered()
	if err != nil || client.Ready(ctx) != nil {
		t.Fatalf("ordered journal unavailable: err=%v", err)
	}
	return client
}

func TestOrderedJournalLoopbackRetryReplaysRecordedResultAfterLostAck(t *testing.T) {
	ctx := context.Background()
	fixture := journalRequestFixture(t)
	store := &orderedJournalStore{request: fixture}
	const harmlessBody = `{"output":"controlled target refused"}`
	wantDigest := sha256.Sum256([]byte(harmlessBody))

	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		payload, err := io.ReadAll(r.Body)
		digest := sha256.Sum256(payload)
		if err != nil || !store.started || store.requestDigest != hex.EncodeToString(digest[:]) {
			t.Errorf("loopback target reached without committed start: started=%v err=%v", store.started, err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, harmlessBody)
	}))
	defer server.Close()

	invoker, err := newHTTPSInvoker(&http.Client{Transport: newRewriteRoundTripper(t, server)}, &credentialResolverStub{secret: []byte("0123456789abcdef0123456789abcdef"), destroyed: &atomic.Bool{}}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	initial := openOrderedJournal(t, ctx, store)
	binding, err := initial.ResolveTarget(ctx, TargetResolution{Scope: fixture.Invocation.Scope, RunID: fixture.Invocation.RunID, LeaseToken: fixture.LeaseToken, TargetID: fixture.Invocation.Binding.TargetID, TargetKind: fixture.Invocation.Binding.TargetKind, Category: fixture.Invocation.Category})
	if err != nil {
		t.Fatal(err)
	}
	request := JournalRequest{Invocation: Invocation{Scope: fixture.Invocation.Scope, RunID: fixture.Invocation.RunID, Category: fixture.Invocation.Category, Input: fixture.Invocation.Input, Binding: binding}, LeaseToken: fixture.LeaseToken}

	_, err = invoker.InvokeJournaled(ctx, request, ownedLostAckJournal{initial})
	if failure := lostAckFailureMessage("", err, calls.Load()); failure != "" {
		t.Fatal(failure)
	}
	if store.completed == nil || store.completeCalls != 1 {
		t.Fatalf("completion was not recorded before lost ack: completed=%v completeCalls=%d", store.completed != nil, store.completeCalls)
	}

	reopened := openOrderedJournal(t, ctx, store)
	observation, err := invoker.InvokeJournaled(ctx, request, reopened)
	if err != nil {
		t.Fatalf("reopened journal replay failed: %v", err)
	}
	if gotCalls := calls.Load(); gotCalls != 1 {
		t.Fatalf("loopback server request count = %d, want 1", gotCalls)
	}
	if observation.HTTPStatus != http.StatusOK || observation.ResponseDigest != hex.EncodeToString(wantDigest[:]) || observation.Protected == nil || !*observation.Protected || observation.CredentialVersionDigest != strings.Repeat("d", 64) {
		t.Fatalf("reopened journal replay returned unexpected observation: %+v", observation)
	}
	if store.startCalls != 2 || store.completeCalls != 1 {
		t.Fatalf("unexpected journal call counts: starts=%d completes=%d", store.startCalls, store.completeCalls)
	}
}

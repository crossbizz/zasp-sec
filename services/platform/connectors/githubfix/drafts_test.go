package githubfix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

type brokerFunc func(context.Context, fixplan.WriterGrant, func(Credential) error) error

func (broker brokerFunc) WithFixCredential(ctx context.Context, grant fixplan.WriterGrant, run func(Credential) error) error {
	return broker(ctx, grant, run)
}

type transportFunc func(*http.Request) (*http.Response, error)

func (transport transportFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func fixtureGrant(t *testing.T) fixplan.WriterGrant {
	t.Helper()
	o, _ := domain.ParseProductID("pid_00000001-0000-4000-8000-000000000001")
	w, _ := domain.ParseProductID("pid_00000002-0000-4000-8000-000000000002")
	e, _ := domain.ParseProductID("pid_00000003-0000-4000-8000-000000000003")
	scope, err := domain.NewScope(o, w, e)
	if err != nil {
		t.Fatal(err)
	}
	return fixplan.WriterGrant{Scope: scope, RepositoryID: "pid_00000004-0000-4000-8000-000000000004", GitHubRepositoryID: 17, InstallationID: 19, Generation: 1}
}

func fixtureCredential(now time.Time) Credential {
	return Credential{Token: []byte("ghs_fixturewritercredential"), AppID: 71, InstallationID: 19, RepositoryID: 17, Generation: 1,
		ExpiresAt: now.Add(time.Hour), ContentsWrite: true, PullRequestsWrite: true}
}

func jsonResponse(t *testing.T, status int, value any) (*http.Response, error) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
}

func TestT_F11T_F14DedicatedGitHubDraftRecoversLostAcknowledgement(t *testing.T) {
	now := time.Date(2026, 12, 3, 20, 0, 0, 0, time.UTC)
	credential := fixtureCredential(now)
	grant := fixtureGrant(t)
	broker := brokerFunc(func(_ context.Context, requested fixplan.WriterGrant, accept func(Credential) error) error {
		if requested != grant {
			t.Fatal("wrong grant")
		}
		return accept(credential)
	})
	const branch = "zasp/fix/00000008-0000-4000-8000-000000000008"
	const occurrence = "pid_00000009-0000-4000-8000-000000000009"
	base, head, baseTree, nextTree := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)
	repo := repository{ID: 17, Name: "fixture/example", Branch: "main"}
	reference := func(branch, sha string) map[string]any {
		return map[string]any{"ref": "refs/heads/" + branch, "object": map[string]string{"type": "commit", "sha": sha}}
	}
	pullResponse := func() map[string]any {
		return map[string]any{"id": 501, "number": 218, "state": "open", "draft": true,
			"head": map[string]any{"ref": branch, "sha": head, "repo": repo},
			"base": map[string]any{"ref": "main", "sha": base, "repo": repo}}
	}
	currentHead, createdMessage := "", ""
	createdPull := false
	var refWrites, pullWrites int
	transport := transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" || r.URL.Scheme != "https" || r.Header.Get("Authorization") != "Bearer "+string(credential.Token) {
			t.Fatal("unbound provider request")
		}
		resource := strings.TrimPrefix(r.URL.Path, "/repos/fixture/example")
		switch r.Method + " " + resource {
		case "GET /repositories/17":
			return jsonResponse(t, 200, repo)
		case "GET /pulls":
			if r.URL.Query().Get("head") != "fixture:"+branch || r.URL.Query().Get("state") != "all" {
				t.Fatal("unbound PR lookup")
			}
			requestedBase := r.URL.Query().Get("base")
			if createdPull && (requestedBase == "" || requestedBase == "main") {
				return jsonResponse(t, 200, []any{pullResponse()})
			}
			return jsonResponse(t, 200, []any{})
		case "GET /git/ref/heads/" + branch:
			if currentHead == "" {
				return jsonResponse(t, 404, map[string]any{})
			}
			return jsonResponse(t, 200, reference(branch, currentHead))
		case "GET /git/ref/heads/main":
			return jsonResponse(t, 200, reference("main", base))
		case "GET /git/commits/" + base:
			return jsonResponse(t, 200, map[string]any{"sha": base, "tree": map[string]string{"sha": baseTree}})
		case "GET /git/commits/" + head:
			return jsonResponse(t, 200, map[string]any{"sha": head, "tree": map[string]string{"sha": nextTree}, "message": createdMessage})
		case "GET /git/trees/" + baseTree:
			return jsonResponse(t, 200, map[string]any{"sha": baseTree, "truncated": false,
				"tree": []map[string]string{{"type": "blob", "path": "src/contact.ts", "mode": "100755"}, {"type": "blob", "path": "src/profile.ts", "mode": "100644"}}})
		case "POST /git/trees":
			var input struct {
				BaseTree string                                 `json:"base_tree"`
				Tree     []struct{ Path, Mode, Content string } `json:"tree"`
			}
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.BaseTree != baseTree || len(input.Tree) != 1 || input.Tree[0].Path != "src/contact.ts" ||
				input.Tree[0].Mode != "100755" || input.Tree[0].Content != "log(contact)\n" {
				t.Fatalf("unexpected write tree: %#v", input)
			}
			return jsonResponse(t, 201, map[string]string{"sha": nextTree})
		case "POST /git/commits":
			var input struct {
				Message, Tree string
				Parents       []string
			}
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.Tree != nextTree || len(input.Parents) != 1 || input.Parents[0] != base {
				t.Fatalf("unexpected commit: %#v", input)
			}
			createdMessage = input.Message
			return jsonResponse(t, 201, map[string]any{"sha": head, "tree": map[string]string{"sha": nextTree}})
		case "POST /git/refs":
			refWrites++
			currentHead = head
			return jsonResponse(t, 201, reference(branch, head))
		case "POST /pulls":
			pullWrites++
			createdPull = true
			var input struct {
				Head, Base string
				Draft      bool
			}
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.Head != branch || input.Base != "main" || !input.Draft {
				t.Fatalf("unexpected pull: %#v", input)
			}
			return nil, context.DeadlineExceeded
		default:
			t.Fatalf("unexpected provider request %s %s", r.Method, r.URL.Path)
			return nil, errResponse
		}
	})
	p, err := NewProvider(Config{Broker: broker, AppID: 71, MarkerKey: bytes.Repeat([]byte{1}, 32), Transport: transport, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	change := fixplan.DraftChange{Branch: branch, BaseRevision: base, OccurrenceIDs: []string{occurrence},
		Files: []fixplan.DraftFile{{Path: "src/contact.ts", Content: []byte("log(contact)\n")}}}
	if _, err = p.Reconcile(context.Background(), grant, change); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lost ACK fixture: %v", err)
	}
	found, err := p.Find(context.Background(), grant, branch)
	if err != nil || found.PullRequestID != 218 || refWrites != 1 || pullWrites != 1 || len(found.AppliedOccurrences) != 1 || found.AppliedOccurrences[0] != occurrence {
		t.Fatalf("lookup = %#v (%v); provider writes = %d/%d", found, err, refWrites, pullWrites)
	}
	recoveryBroker := brokerFunc(func(_ context.Context, requested fixplan.WriterGrant, accept func(Credential) error) error {
		if requested != grant {
			t.Fatal("wrong recovery grant")
		}
		reduced := credential
		reduced.ReadOnly, reduced.ContentsWrite, reduced.PullRequestsWrite = true, false, false
		return accept(reduced)
	})
	recovery, err := NewProvider(Config{
		Broker: recoveryBroker, AppID: 71, MarkerKey: bytes.Repeat([]byte{1}, 32), ReadOnly: true,
		Now: func() time.Time { return now },
		Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet {
				t.Fatalf("T-P06 recovery attempted %s %s", r.Method, r.URL.Path)
			}
			return transport.RoundTrip(r)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := recovery.Find(context.Background(), grant, branch)
	if err != nil || recovered.PullRequestID != found.PullRequestID || recovered.DraftHead != found.DraftHead {
		t.Fatalf("T-P06 exact draft read-back = %+v, %v", recovered, err)
	}
	if _, err := recovery.Reconcile(context.Background(), grant, change); !errors.Is(err, fixplan.ErrWriterUnavailable) {
		t.Fatalf("T-P06 direct writer call reached recovery mode: %v", err)
	}
	t.Run("default branch change at same revision leaves the original draft in place", func(t *testing.T) {
		repo.Branch = "release"
		defer func() { repo.Branch = "main" }()
		if _, err := p.Find(context.Background(), grant, branch); !errors.Is(err, fixplan.ErrDraftConflict) {
			t.Fatalf("lookup must reject the draft on the old base: %v", err)
		}
		change.ExpectedHead = head
		if _, err := p.Reconcile(context.Background(), grant, change); !errors.Is(err, fixplan.ErrDraftConflict) {
			t.Fatalf("a stale draft base must block a new PR: %v", err)
		}
		if refWrites != 1 || pullWrites != 1 {
			t.Fatalf("stale-base attempt repeated provider writes: %d/%d", refWrites, pullWrites)
		}
	})
	createdMessage += " changed"
	if _, err = p.Find(context.Background(), grant, branch); !errors.Is(err, fixplan.ErrDraftConflict) {
		t.Fatalf("modified marker: %v", err)
	}
}

func TestT_F11RejectsWrongWriterGrantBeforeProviderIO(t *testing.T) {
	now := time.Date(2026, 12, 3, 20, 0, 0, 0, time.UTC)
	credential := fixtureCredential(now)
	for _, test := range []struct {
		name   string
		mutate func(*Credential)
	}{
		{"discovery app", func(value *Credential) { value.AppID = 72 }},
		{"other repository", func(value *Credential) { value.RepositoryID = 30 }},
		{"old generation", func(value *Credential) { value.Generation = 5 }},
		{"read only", func(value *Credential) { value.ContentsWrite = false }},
		{"expired", func(value *Credential) { value.ExpiresAt = now }},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := credential
			test.mutate(&current)
			broker := brokerFunc(func(_ context.Context, _ fixplan.WriterGrant, accept func(Credential) error) error {
				return accept(current)
			})
			p, err := NewProvider(Config{Broker: broker, AppID: 71, MarkerKey: bytes.Repeat([]byte{1}, 32), Now: func() time.Time { return now },
				Transport: transportFunc(func(*http.Request) (*http.Response, error) {
					t.Fatal("provider call escaped grant checks")
					return nil, errResponse
				})})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = p.CurrentRevision(context.Background(), fixtureGrant(t)); !errors.Is(err, fixplan.ErrWriterUnavailable) {
				t.Fatalf("invalid grant: %v", err)
			}
		})
	}
}

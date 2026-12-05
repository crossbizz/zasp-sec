package periodsnapshot

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (fixture fixtureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return fixture(request)
}

func TestEvidenceSourceBindsSessionScopeAndSnapshotAndRejectsRedirects(t *testing.T) {
	const (
		origin = "https://zasp.example.test"
		org    = "pid_10000001-0000-4000-8000-000000000001"
		work   = "pid_10000001-0000-4000-8000-000000000002"
		env    = "pid_10000001-0000-4000-8000-000000000003"
		actor  = "pid_10000001-0000-4000-8000-000000000004"
		id     = "pid_10000001-0000-4000-8000-000000000005"
		cookie = "fixture-private-browser-session"
	)
	o, _ := domain.ParseProductID(org)
	w, _ := domain.ParseProductID(work)
	e, _ := domain.ParseProductID(env)
	scope, err := domain.NewScope(o, w, e)
	if err != nil {
		t.Fatal(err)
	}
	privateFile := filepath.Join(t.TempDir(), "session")
	if err := os.WriteFile(privateFile, []byte(cookie), 0600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"schema":"code-cloud-period.v1","id":%q,"organization_id":%q,"workspace_id":%q,"environment_id":%q,"export_actor":%q}`, id, org, work, env, actor)
	for _, test := range []struct {
		name, location, media, body string
		status                      int
		accepted                    bool
	}{
		{name: "pinned authorized response", status: http.StatusOK, media: "application/json", body: body, accepted: true},
		{name: "wrong actor", status: http.StatusOK, media: "application/json", body: strings.Replace(body, actor, id, 1)},
		{name: "wrong snapshot", status: http.StatusOK, media: "application/json", body: strings.Replace(body, id, actor, 1)},
		{name: "revoked scope", status: http.StatusForbidden, media: "application/json", body: body},
		{name: "provider redirect", status: http.StatusFound, location: "https://unapproved.example.test/redirect", media: "application/json"},
		{name: "wrong media", status: http.StatusOK, media: "text/html", body: body},
		{name: "oversize", status: http.StatusOK, media: "application/json", body: strings.Repeat(" ", (3<<20)+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != origin+periodPath+id || r.Method != http.MethodGet || r.Header.Get("Cache-Control") != "no-cache" ||
					r.Header.Get("X-Zasp-Expected-Scope") != org+"/"+work+"/"+env || r.Header.Get("Cookie") != "__Host-zasp_session="+cookie {
					t.Fatal("unbound product request or redirect followed")
				}
				headers := http.Header{"Content-Type": {test.media}}
				if test.location != "" {
					headers.Set("Location", test.location)
				}
				return &http.Response{StatusCode: test.status, Header: headers, Body: io.NopCloser(strings.NewReader(test.body))}, nil
			})}
			source, err := Open(origin, actor, privateFile, scope, client)
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			if _, err := source.Read(t.Context(), "../"+id); err == nil || calls != 0 {
				t.Fatal("invalid snapshot selector reached transport")
			}
			raw, err := source.Read(t.Context(), id)
			if (err == nil) != test.accepted || test.accepted && string(raw) != body || calls != 1 {
				t.Fatalf("read accepted=%v, calls=%d", err == nil, calls)
			}
		})
	}
	linkedFile := filepath.Join(t.TempDir(), "linked-session")
	if err := os.Symlink(privateFile, linkedFile); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(origin, actor, linkedFile, scope, &http.Client{}); err == nil {
		t.Fatal("credential symlink accepted")
	}
	if err := os.Chmod(privateFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(origin, actor, privateFile, scope, &http.Client{}); err == nil {
		t.Fatal("credential readable by others accepted")
	}
}

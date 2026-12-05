package main

import (
	"context"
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

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type fakeHTTP func(*http.Request) (*http.Response, error)

func (f fakeHTTP) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func fixtureID(n int) string { return fmt.Sprintf("pid_10000000-0000-4000-8000-%012d", n) }

type routeFixture struct {
	t                        *testing.T
	route                    route
	snapshot, finding        string
	read, memberships, posts int
	mode                     string
	message                  string
}

func (f *routeFixture) publisher(t *testing.T, number int, mode string) publisher {
	t.Helper()
	parse := func(n int) domain.ProductID { id, _ := domain.ParseProductID(fixtureID(n)); return id }
	scope, err := domain.NewScope(parse(1), parse(2), parse(3))
	if err != nil {
		t.Fatal(err)
	}
	f.t, f.mode = t, mode
	f.route = route{Scope: scope, Actor: fixtureID(20 + number), ProductOrigin: "https://app.example.test", SlackWorkspace: "T12345678", SlackBot: "B12345678",
		SlackChannel: fmt.Sprintf("G%08d", number), SlackUser: fmt.Sprintf("U%08d", number)}
	f.snapshot, f.finding = fixtureID(40+number), fixtureID(60+number)
	return publisher{route: f.route, productSession: []byte("synthetic_" + f.route.Actor), slackToken: []byte("fixture_bot_token"),
		client: &http.Client{Transport: fakeHTTP(f.request)}, now: func() time.Time { return fixtureTime }}
}

var fixtureTime = time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)

func (f *routeFixture) request(request *http.Request) (*http.Response, error) {
	if request.URL.Host == "app.example.test" {
		cookie, err := request.Cookie("__Host-zasp_session")
		if err != nil || cookie.Value != "synthetic_"+f.route.Actor || request.Header.Get("Authorization") != "" || request.Method != http.MethodGet ||
			request.Header.Get("X-Zasp-Expected-Scope") != fixtureID(1)+"/"+fixtureID(2)+"/"+fixtureID(3) {
			f.t.Fatalf("unexpected product proof request %s %s", request.Method, request.URL.Path)
		}
		switch request.URL.Path {
		case periodPath + f.snapshot:
			f.read++
			if f.mode == "product revoked" && f.read > 1 {
				return fixtureResponse(http.StatusForbidden, `{}`), nil
			}
			actor := f.route.Actor
			if f.mode == "wrong actor" {
				actor = fixtureID(99)
			}
			payload := fmt.Sprintf(`{"schema":"code-cloud-period.v1","id":%q,"organization_id":%q,"workspace_id":%q,"environment_id":%q,"export_actor":%q,
"period_start":%q,"period_end":%q,"captured_at":%q,"expires_at":%q,"assets":[{"name":"shared app private asset"}],"occurrences":[{"id":%q,"finding_id":%q,"disposition_at_capture":"active","private_text":"never sent"}]}`,
				f.snapshot, fixtureID(1), fixtureID(2), fixtureID(3), actor, fixtureTime.Add(-48*time.Hour).Format(time.RFC3339), fixtureTime.Add(-24*time.Hour).Format(time.RFC3339),
				fixtureTime.Add(-time.Hour).Format(time.RFC3339), fixtureTime.Add(time.Hour).Format(time.RFC3339), fixtureID(80), f.finding)
			return fixtureResponse(http.StatusOK, payload), nil
		case "/api/v1/findings/" + f.finding:
			if f.mode == "finding hidden" {
				return fixtureResponse(http.StatusForbidden, `{}`), nil
			}
			return fixtureResponse(http.StatusOK, fmt.Sprintf(`{"id":%q}`, f.finding)), nil
		default:
			f.t.Fatalf("unexpected product path %s", request.URL.Path)
		}
	}
	if request.URL.Host != "slack.com" || request.Header.Get("Authorization") != "Bearer fixture_bot_token" || request.Header.Get("Cookie") != "" {
		f.t.Fatalf("unexpected Slack transport %s", request.URL.Path)
	}
	switch request.URL.Path {
	case "/api/auth.test":
		return fixtureResponse(http.StatusOK, `{"ok":true,"team_id":"T12345678","user_id":"U87654321","bot_id":"B12345678"}`), nil
	case "/api/conversations.info":
		return fixtureResponse(http.StatusOK, fmt.Sprintf(`{"ok":true,"channel":{"id":%q,"is_private":true,"is_group":true,"is_archived":false,"is_shared":false}}`, f.route.SlackChannel)), nil
	case "/api/conversations.members":
		f.memberships++
		if f.mode == "wider audience" {
			return fixtureResponse(http.StatusOK, fmt.Sprintf(`{"ok":true,"members":[%q,"U87654321","U00000999"],"response_metadata":{"next_cursor":""}}`, f.route.SlackUser)), nil
		}
		owner := f.route.SlackUser
		if f.mode == "route revoked" && f.memberships > 1 {
			owner = "U00000999"
		}
		return fixtureResponse(http.StatusOK, fmt.Sprintf(`{"ok":true,"members":[%q,"U87654321"],"response_metadata":{"next_cursor":""}}`, owner)), nil
	case "/api/chat.postMessage":
		f.posts++
		var input struct {
			Channel     string `json:"channel"`
			Text        string `json:"text"`
			UnfurlLinks *bool  `json:"unfurl_links"`
			UnfurlMedia *bool  `json:"unfurl_media"`
		}
		if request.Method != http.MethodPost || json.NewDecoder(request.Body).Decode(&input) != nil || input.Channel != f.route.SlackChannel ||
			input.UnfurlLinks == nil || *input.UnfurlLinks || input.UnfurlMedia == nil || *input.UnfurlMedia || f.read != 2 || f.memberships != 2 {
			f.t.Fatal("message was sent without current scoped proof")
		}
		f.message = input.Text
		if f.mode == "lost acknowledgement" {
			return nil, errors.New("synthetic lost response")
		}
		return fixtureResponse(http.StatusOK, fmt.Sprintf(`{"ok":true,"channel":%q,"ts":"1764813600.000021"}`, f.route.SlackChannel)), nil
	default:
		f.t.Fatalf("unexpected Slack operation %s", request.URL.Path)
	}
	return nil, invalidRoute
}

func fixtureResponse(status int, json string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(json))}
}

func TestT_E06OnlyAuthorizedPrincipalRoutesReceiveProtectedGroups(t *testing.T) {
	ctx, directory := context.Background(), filepath.Join(t.TempDir(), "receipts")
	var support, billing routeFixture
	pubA, pubB := support.publisher(t, 1, ""), billing.publisher(t, 2, "")
	for _, pair := range []struct {
		publisher publisher
		fixture   *routeFixture
		foreign   string
	}{
		{pubA, &support, billing.finding},
		{pubB, &billing, support.finding},
	} {
		r, err := pair.publisher.publish(ctx, directory, pair.fixture.snapshot)
		if err != nil || r.Actor != pair.fixture.route.Actor || r.State != "sent" || r.SlackTimestamp == "" || pair.fixture.posts != 1 {
			t.Fatalf("delivery = %#v, %v", r, err)
		}
		message := pair.fixture.message
		if !strings.Contains(message, pair.fixture.finding) || !strings.Contains(message, "/violations?entity_id="+pair.fixture.finding) ||
			!strings.Contains(message, "Finding groups 1 · Occurrences 1 · Active 1") || strings.Contains(message, pair.foreign) || strings.Contains(message, "shared app") || strings.Contains(message, "never sent") {
			t.Fatalf("cross-route digest or wrong counts: %s", message)
		}
		replayed, replayErr := pair.publisher.publish(ctx, directory, pair.fixture.snapshot)
		if replayErr != nil || replayed != r || pair.fixture.posts != 1 {
			t.Fatalf("receipt replay sent twice: %#v, %v", replayed, replayErr)
		}
	}

	var revoked, retained routeFixture
	pubA, pubB = revoked.publisher(t, 1, "route revoked"), retained.publisher(t, 2, "")
	revoked.snapshot, retained.snapshot = fixtureID(93), fixtureID(94)
	a, err := pubA.publish(ctx, directory, revoked.snapshot)
	if err != nil || a.State != "failed" || a.Reason != "route_access_unverified" || a.Actor != revoked.route.Actor || revoked.posts != 0 {
		t.Fatalf("revoked route receipt = %#v, %v", a, err)
	}
	bytes, err := os.ReadFile(filepath.Join(directory, a.ID+".json"))
	if err != nil || strings.Contains(string(bytes), revoked.finding) || !strings.Contains(string(bytes), a.Actor) {
		t.Fatalf("route owner's failure was not durably recorded: %v", err)
	}
	b, err := pubB.publish(ctx, directory, retained.snapshot)
	if err != nil || b.State != "sent" || retained.posts != 1 || strings.Contains(retained.message, revoked.finding) {
		t.Fatalf("independent approved route did not deliver: %#v, %v", b, err)
	}
}

func TestT_E06CurrentAccessAndLostAcknowledgement(t *testing.T) {
	for _, want := range []struct {
		mode, state, reason string
		posts               int
	}{
		{"wrong actor", "failed", "snapshot_unavailable", 0},
		{"wider audience", "failed", "route_access_unverified", 0},
		{"finding hidden", "failed", "finding_access_unverified", 0},
		{"product revoked", "failed", "snapshot_authority_changed", 0},
		{"lost acknowledgement", "unknown", "acknowledgement_unavailable", 1},
	} {
		t.Run(want.mode, func(t *testing.T) {
			var fixture routeFixture
			client := fixture.publisher(t, 1, want.mode)
			directory := filepath.Join(t.TempDir(), "receipts")
			first, err := client.publish(context.Background(), directory, fixture.snapshot)
			second, replayErr := client.publish(context.Background(), directory, fixture.snapshot)
			if err != nil || replayErr != nil || first != second || first.State != want.state || first.Reason != want.reason || fixture.posts != want.posts {
				t.Fatalf("unexpected result or retained replay: %#v, %v / %#v, %v; posts %d", first, err, second, replayErr, fixture.posts)
			}
		})
	}
}

func TestT_E06RejectsSharedCredentialMaterial(t *testing.T) {
	directory := t.TempDir()
	write := func(name, data string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	session := write("product-session", "product-fixture-session\n", 0600)
	token := write("slack-token", "xoxb-fixture-generated-00000000\n", 0600)
	configuration, err := json.Marshal(config{Format: routeFormat, Organization: fixtureID(1), Workspace: fixtureID(2), Environment: fixtureID(3), Actor: fixtureID(4),
		ProductOrigin: "https://app.example.test", ProductSessionFile: session, SlackWorkspace: "T12345678", SlackChannel: "G12345678", SlackUser: "U12345678",
		SlackBot: "B12345678", SlackTokenFile: token, Journal: directory})
	if err != nil {
		t.Fatal(err)
	}
	file := write("route.json", string(configuration), 0600)
	client, journal, err := load(file)
	if err != nil || journal != directory || client.route.Actor != fixtureID(4) || client.route.SlackChannel != "G12345678" || client.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatalf("fixed route configuration failed: %v", err)
	}
	clear(client.productSession)
	clear(client.slackToken)
	if err := os.Chmod(token, 0640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := load(file); err == nil {
		t.Fatal("accepted a group-readable token file")
	}
	shared := filepath.Join(directory, "shared-receipts")
	if err := os.Mkdir(shared, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0750); err != nil {
		t.Fatal(err)
	}
	if lock, err := lockDirectory(shared, strings.Repeat("b", 64)); err == nil {
		lock.Close()
		t.Fatal("accepted a group-readable receipt directory")
	}
}

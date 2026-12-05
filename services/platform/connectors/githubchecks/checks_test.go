package githubchecks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

var fixtureNow = time.Date(2026, time.December, 4, 2, 0, 0, 0, time.UTC)

type transportFunc func(*http.Request) (*http.Response, error)

func (transport transportFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func githubJSON(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func checksFixtureBinding(t *testing.T) Binding {
	t.Helper()
	o, err := domain.NewProductID()
	if err != nil {
		t.Fatal(err)
	}
	w, _ := domain.NewProductID()
	e, _ := domain.NewProductID()
	scope, err := domain.NewScope(o, w, e)
	if err != nil {
		t.Fatal(err)
	}
	return Binding{Scope: scope, RepositoryID: 101, OwnerID: 55, Owner: "fixture-org", Repository: "defensive-demo", DiscoveryAppID: 11,
		FixAppID: 12, ReadAppID: 21, ReadInstallationID: 210, ChecksAppID: 22, ChecksInstallationID: 220, Generation: 4, LockfilePath: "app/package-lock.json"}
}

type fixtureBroker struct {
	calls    []Capability
	override func(Capability, Credential) Credential
}

func (broker *fixtureBroker) WithCredential(_ context.Context, binding Binding, cap Capability, use func(Credential) error) error {
	broker.calls = append(broker.calls, cap)
	credential := fixtureCredential(binding, cap)
	if broker.override != nil {
		credential = broker.override(cap, credential)
	}
	return use(credential)
}

func fixtureCredential(binding Binding, cap Capability) Credential {
	app, installation := binding.ReadAppID, binding.ReadInstallationID
	if cap == ChecksWrite {
		app, installation = binding.ChecksAppID, binding.ChecksInstallationID
	}
	return Credential{Token: []byte("synthetic-fixture-" + string(cap)), Scope: binding.Scope, AppID: app, InstallationID: installation, RepositoryID: binding.RepositoryID,
		Generation: binding.Generation, Permissions: Permissions(cap), ExpiresAt: fixtureNow.Add(time.Hour)}
}

type fixtureJournal struct {
	contexts map[string]PullRequest
	created  map[string]bool
}

func (journal *fixtureJournal) BindCheckContext(_ context.Context, _ Binding, pull PullRequest, id, _ string) error {
	if existing, found := journal.contexts[id]; found && (existing.Number != pull.Number || existing.BaseBranch != pull.BaseBranch) {
		return ErrDenied
	}
	journal.contexts[id] = pull
	return nil
}

func (journal *fixtureJournal) ClaimCheckCreation(_ context.Context, _ Binding, _ PullRequest, id, _ string) (bool, error) {
	if journal.created[id] {
		return false, nil
	}
	journal.created[id] = true
	return true, nil
}

type assessorFunc func(context.Context, []byte, githubdiscovery.SelectedRepositoryAssessment, func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error) (githubdiscovery.NPMAssessment, error)

func (assessor assessorFunc) AssessSelectedNPMLock(ctx context.Context, token []byte, target githubdiscovery.SelectedRepositoryAssessment,
	current func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error, _ githubdiscovery.NPMAdvisorySnapshot) (githubdiscovery.NPMAssessment, error) {
	return assessor(ctx, token, target, current)
}

func TestTP04AdvisoryCheckUsesExactBaseAndHeadAndRecoversLostAcknowledgement(t *testing.T) {
	binding := checksFixtureBinding(t)
	base, firstHead, secondHead := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	head := firstHead
	checks := map[string]providerCheck{}
	var posts, patches int
	var revisions []string
	const path = "/repos/fixture-org/defensive-demo"
	client, err := NewClient(transportFunc(func(request *http.Request) (*http.Response, error) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == path+"/pulls/7":
			if request.Header.Get("Authorization") != "Bearer synthetic-fixture-pull_read" {
				t.Fatal("read did not use independently scoped PR credential")
			}
			repo := `{"id":101,"full_name":"fixture-org/defensive-demo","owner":{"id":55}}`
			return githubJSON(200, fmt.Sprintf(`{"number":7,"state":"open","base":{"sha":%q,"ref":"main","repo":%s},"head":{"sha":%q,"ref":"topic","repo":%s}}`, base, repo, head, repo))
		case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, path+"/commits/"):
			query := request.URL.Query()
			if request.Header.Get("Authorization") != "Bearer synthetic-fixture-checks_write" || query.Get("app_id") != "22" || query.Get("check_name") != CheckName || query.Get("filter") != "all" {
				t.Fatal("wrong check authority or lookup scope")
			}
			revision := strings.TrimSuffix(strings.TrimPrefix(request.URL.Path, path+"/commits/"), "/check-runs")
			if check, found := checks[revision]; found {
				return githubJSON(200, `{"total_count":1,"check_runs":[`+serializeProviderCheck(check)+`]}`)
			}
			return githubJSON(200, `{"total_count":0,"check_runs":[]}`)
		case request.Method == http.MethodPost || request.Method == http.MethodPatch:
			if request.Header.Get("Authorization") != "Bearer synthetic-fixture-checks_write" {
				t.Fatal("check update leaked to a different capability")
			}
			var body struct {
				HeadSHA    string    `json:"head_sha"`
				ExternalID string    `json:"external_id"`
				Name       string    `json:"name"`
				Status     string    `json:"status"`
				Conclusion string    `json:"conclusion"`
				Output     outputDTO `json:"output"`
			}
			if json.NewDecoder(request.Body).Decode(&body) != nil || body.Name != CheckName || body.Status != "completed" || body.Conclusion != "neutral" ||
				!strings.Contains(body.Output.Summary, "GHSA-new") || strings.Contains(body.Output.Summary, "GHSA-inherited") {
				t.Fatalf("incorrect advisory result: %+v", body)
			}
			if request.Method == http.MethodPost {
				posts++
				if request.URL.Path != path+"/check-runs" || body.HeadSHA != head || body.ExternalID != checkExternalID(binding, head, CheckName) {
					t.Fatal("create is not bound to exact head SHA")
				}
				check := providerCheck{ID: int64(posts), HeadSHA: body.HeadSHA, Name: body.Name, ExternalID: body.ExternalID, Status: body.Status, Conclusion: body.Conclusion}
				check.App.ID = binding.ChecksAppID
				checks[body.HeadSHA] = check
				if posts == 1 {
					return nil, errors.New("fixture lost acknowledgement after provider create")
				}
				return githubJSON(201, serializeProviderCheck(check))
			}
			patches++
			if request.URL.Path != path+"/check-runs/1" || body.HeadSHA != "" || body.ExternalID != checkExternalID(binding, firstHead, CheckName) {
				t.Fatal("redelivery did not patch the exact existing check")
			}
			return githubJSON(200, serializeProviderCheck(checks[firstHead]))
		default:
			t.Fatalf("unexpected GitHub operation %s %s", request.Method, request.URL.Path)
			return nil, nil
		}
	}), time.Second, func() time.Time { return fixtureNow })
	if err != nil {
		t.Fatal(err)
	}
	assessor := assessorFunc(func(ctx context.Context, token []byte, target githubdiscovery.SelectedRepositoryAssessment, current func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error) (githubdiscovery.NPMAssessment, error) {
		if !slices.Contains([]string{base, firstHead, secondHead}, target.Revision) || target.LockfilePath != binding.LockfilePath ||
			target.RepositoryID != binding.RepositoryID || target.InstallationID != binding.ReadInstallationID || string(token) != "synthetic-fixture-pull_read" || current(ctx, target) != nil {
			t.Fatal("scanner did not receive the captured immutable scope")
		}
		revisions = append(revisions, target.Revision)
		rows := []githubdiscovery.NPMOccurrence{{NPMAdvisoryMatch: githubdiscovery.NPMAdvisoryMatch{NPMIdentity: githubdiscovery.NPMIdentity{Name: "old-dependency"}, AdvisoryID: "GHSA-inherited"}}}
		if target.Revision != base {
			rows = append(rows, githubdiscovery.NPMOccurrence{NPMAdvisoryMatch: githubdiscovery.NPMAdvisoryMatch{NPMIdentity: githubdiscovery.NPMIdentity{Name: "new-dependency"}, AdvisoryID: "GHSA-new"}})
		}
		return githubdiscovery.NPMAssessment{Subject: target.NPMAssessmentSubject, ScannerVersion: githubdiscovery.NPMLockScannerVersion, AdvisorySnapshot: "sha256:" + strings.Repeat("1", 64), LockfileDigest: "sha256:" + strings.Repeat("2", 64), Coverage: "complete", Occurrences: rows}, nil
	})
	broker := &fixtureBroker{}
	journal := &fixtureJournal{contexts: map[string]PullRequest{}, created: map[string]bool{}}
	allowed := func(_ context.Context, current Binding, _ Capability) error {
		if current != binding {
			return ErrDenied
		}
		return nil
	}
	service, err := NewService(ServiceConfig{Client: client, Assessor: assessor, Advisories: &githubdiscovery.PinnedNPMAdvisories{}, Broker: broker,
		Current: allowed, Journal: journal, AnalysisTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	request := Request{Binding: binding, Number: 7, ExpectedHeadSHA: firstHead, ExpectedBaseBranch: "main"}
	if result, err := service.Run(context.Background(), request); !errors.Is(err, ErrPublicationPending) || result.Receipt != nil || posts != 1 {
		t.Fatalf("first lost acknowledgement produced result=%+v error=%v posts=%d", result, err, posts)
	}
	if result, err := service.Run(context.Background(), request); err != nil || result.Receipt == nil || result.Receipt.ID != 1 || result.Comparison.Coverage != "complete" ||
		len(result.Comparison.New) != 1 || result.Comparison.New[0].AdvisoryID != "GHSA-new" || posts != 1 || patches != 1 {
		t.Fatalf("redelivery produced result=%+v err=%v posts=%d patches=%d", result, err, posts, patches)
	}
	head = secondHead
	if result, err := service.Run(context.Background(), request); !errors.Is(err, ErrRevisionChanged) || result.Receipt != nil || posts != 1 {
		t.Fatalf("old delivery after force push produced result=%+v error=%v", result, err)
	}
	request.ExpectedHeadSHA = secondHead
	result, err := service.Run(context.Background(), request)
	if err != nil || result.Receipt == nil || result.Receipt.ID != 2 || result.Receipt.HeadSHA != secondHead || checks[firstHead].HeadSHA != firstHead ||
		!slices.Equal(revisions, []string{base, firstHead, base, firstHead, base, secondHead}) {
		t.Fatalf("force push didn’t keep per-commit checks: result=%+v err=%v scans=%v", result, err, revisions)
	}
	broker.override = func(cap Capability, credential Credential) Credential {
		if cap == ChecksWrite {
			credential.AppID = binding.DiscoveryAppID
			credential.Permissions = map[string]string{"metadata": "read", "actions": "read", "contents": "read"}
		}
		return credential
	}
	if result, err := service.Run(context.Background(), request); !errors.Is(err, ErrDenied) || result.Receipt != nil || posts != 2 || patches != 1 {
		t.Fatalf("discovery grant wrote a check: result=%+v err=%v posts=%d patches=%d", result, err, posts, patches)
	}
	broker.calls = nil
	service.config.Current = func(_ context.Context, _ Binding, cap Capability) error {
		if cap == PullRead {
			return ErrDenied
		}
		return nil
	}
	if result, err := service.Run(context.Background(), request); !errors.Is(err, ErrDenied) || result.Comparison.Coverage != "partial" || result.Receipt != nil || len(broker.calls) != 0 {
		t.Fatalf("denied PR read advanced to writes: result=%+v err=%v grants=%v", result, err, broker.calls)
	}
}

func serializeProviderCheck(check providerCheck) string {
	body, _ := json.Marshal(check)
	return string(body)
}

func TestTP05RequiredStatusNeedsApplicableRuleAndExactCheckApp(t *testing.T) {
	binding := checksFixtureBinding(t)
	const branch = "release/stable"
	for _, fixture := range []struct {
		name      string
		optedIn   bool
		protected bool
		status    int
		rules     string
		legacy    string
		want      Enforcement
	}{
		{"different branch stays advisory", false, false, 200, `[]`, ``, EnforcementAdvisory},
		{"active rule with exact app", true, true, 200, `[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Zasp required / release/stable","integration_id":22}]}}]`, ``, EnforcementRequired},
		{"same check name on different app", true, true, 200, `[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Zasp required / release/stable","integration_id":23}]}}]`, `{"checks":[]}`, EnforcementDisabled},
		{"advisory context on required branch", true, true, 200, `[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Zasp advisory","integration_id":22}]}}]`, `{"checks":[]}`, EnforcementDisabled},
		{"legacy exact app", true, true, 200, `[]`, `{"checks":[{"context":"Zasp required / release/stable","app_id":22}]}`, EnforcementRequired},
		{"removed rules", true, false, 200, `[]`, ``, EnforcementDisabled},
		{"rule permissions denied", true, true, 403, `{}`, ``, EnforcementUnverified},
		{"posted check with no rule", true, false, 200, `[]`, ``, EnforcementDisabled},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			calls := 0
			client, err := NewClient(transportFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				if request.Method != http.MethodGet || request.Header.Get("Authorization") != "Bearer synthetic-fixture-rules_read" || !strings.Contains(request.URL.EscapedPath(), "release%2Fstable") {
					t.Fatalf("unscoped rule read %s %s", request.Method, request.URL.EscapedPath())
				}
				switch {
				case strings.Contains(request.URL.Path, "/rules/branches/"):
					return githubJSON(fixture.status, fixture.rules)
				case strings.HasSuffix(request.URL.Path, "/protection/required_status_checks"):
					return githubJSON(200, fixture.legacy)
				default:
					return githubJSON(200, fmt.Sprintf(`{"name":%q,"protected":%t}`, branch, fixture.protected))
				}
			}), time.Second, func() time.Time { return fixtureNow })
			if err != nil {
				t.Fatal(err)
			}
			current := func(_ context.Context, _ Binding, cap Capability) error {
				if cap != RulesRead {
					return ErrDenied
				}
				return nil
			}
			got := client.ReadEnforcement(context.Background(), binding, fixtureCredential(binding, RulesRead), branch, fixture.optedIn, current)
			if got != fixture.want || !fixture.optedIn && calls != 0 {
				t.Fatalf("effective state=%q want=%q provider_calls=%d", got, fixture.want, calls)
			}
		})
	}
	comparison := Comparison{Coverage: "complete", New: []Introduction{{Package: "example", AdvisoryID: "GHSA-fixture"}}}
	if _, conclusion, valid := checkOutput(comparison, EnforcementRequired); !valid || conclusion != "failure" {
		t.Fatal("verified required branch did not produce a failing check")
	}
	if _, conclusion, valid := checkOutput(comparison, EnforcementUnverified); !valid || conclusion != "neutral" {
		t.Fatal("unverified branch unexpectedly produced a failing check")
	}
}

func TestTP04IncompleteAndTimedOutAssessmentsCannotPublishCleanResults(t *testing.T) {
	binding := checksFixtureBinding(t)
	pull := PullRequest{Number: 7, BaseSHA: strings.Repeat("a", 40), HeadSHA: strings.Repeat("b", 40), BaseBranch: "main"}
	service := &Service{config: ServiceConfig{AnalysisTimeout: 100 * time.Millisecond, Assessor: assessorFunc(
		func(ctx context.Context, _ []byte, _ githubdiscovery.SelectedRepositoryAssessment, _ func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error) (githubdiscovery.NPMAssessment, error) {
			<-ctx.Done()
			return githubdiscovery.NPMAssessment{}, ctx.Err()
		})}}
	timedOut := service.compare(context.Background(), binding, fixtureCredential(binding, PullRead), pull)
	if timedOut.Coverage != "timed_out" || timedOut.Reason != "analysis_deadline" || len(timedOut.New) != 0 {
		t.Fatalf("analysis deadline was not retained: %+v", timedOut)
	}
	incomplete := Compare(binding, pull, githubdiscovery.NPMAssessment{}, githubdiscovery.NPMAssessment{})
	for _, comparison := range []Comparison{timedOut, incomplete} {
		output, status, valid := checkOutput(comparison, EnforcementAdvisory)
		if !valid || status != "neutral" || !strings.Contains(output.Summary, "remain unknown") {
			t.Fatalf("incomplete evidence falsely claimed clean: %+v status=%q", output, status)
		}
		if _, status, valid := checkOutput(comparison, EnforcementRequired); !valid || status != "action_required" {
			t.Fatalf("incomplete evidence incorrectly passed a verified required check: %q", status)
		}
	}
}

func TestTP01ChecksBrokerMintsOnlyTheScopedCapability(t *testing.T) {
	binding := checksFixtureBinding(t)
	var returnedRepo int64 = binding.RepositoryID
	var extra map[string]string
	var currentCapability Capability
	requests := 0
	client, err := NewClient(transportFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Header.Get("Authorization") != "Bearer synthetic-app-jwt-for-checks" {
			t.Fatal("broker sent a raw installation credential to the app token API")
		}
		permissions := Permissions(currentCapability)
		app, installation := binding.ReadAppID, binding.ReadInstallationID
		if currentCapability == ChecksWrite {
			app, installation = binding.ChecksAppID, binding.ChecksInstallationID
		}
		wantPath := fmt.Sprintf("/app/installations/%d", installation)
		switch request.Method {
		case http.MethodGet:
			if request.URL.Path != wantPath {
				t.Fatal("broker verified a different installation")
			}
			encoded, _ := json.Marshal(permissions)
			return githubJSON(200, fmt.Sprintf(`{"id":%d,"app_id":%d,"target_type":"Organization","account":{"type":"Organization","id":55},"permissions":%s}`, installation, app, encoded))
		case http.MethodPost:
			if request.URL.Path != wantPath+"/access_tokens" {
				t.Fatal("token attempted on a different installation")
			}
			var input struct {
				RepositoryIDs []int64           `json:"repository_ids"`
				Permissions   map[string]string `json:"permissions"`
			}
			if json.NewDecoder(request.Body).Decode(&input) != nil || !slices.Equal(input.RepositoryIDs, []int64{101}) || !maps.Equal(input.Permissions, permissions) {
				t.Fatalf("nonspecific capability token request: %+v", input)
			}
			maps.Copy(permissions, extra)
			encoded, _ := json.Marshal(permissions)
			return githubJSON(201, fmt.Sprintf(`{"token":"synthetic-app-installation-token","expires_at":%q,"permissions":%s,"repositories":[{"id":%d}]}`, fixtureNow.Add(time.Hour).Format(time.RFC3339), encoded, returnedRepo))
		default:
			t.Fatal("unexpected method for capability exchange")
			return nil, nil
		}
	}), time.Second, func() time.Time { return fixtureNow })
	if err != nil {
		t.Fatal(err)
	}
	allow := true
	current := func(_ context.Context, b Binding, c Capability) error {
		if !allow || b != binding || c != currentCapability {
			return ErrDenied
		}
		return nil
	}
	broker, err := NewAppBroker(client, func(_ context.Context, id int64) (string, error) {
		if id == binding.DiscoveryAppID || id == binding.FixAppID {
			t.Fatal("discovery or Fix app key was used for PR checks")
		}
		return "synthetic-app-jwt-for-checks", nil
	}, current)
	if err != nil {
		t.Fatal(err)
	}
	used := 0
	use := func(credential Credential) error {
		used++
		if !binding.credentialMatches(credential, currentCapability, fixtureNow) {
			t.Fatal("wrong credential reached effect")
		}
		return nil
	}
	for _, cap := range []Capability{PullRead, ChecksWrite, RulesRead} {
		currentCapability = cap
		if err := broker.WithCredential(context.Background(), binding, cap, use); err != nil {
			t.Fatal(err)
		}
	}
	currentCapability, returnedRepo = ChecksWrite, 102
	if err := broker.WithCredential(context.Background(), binding, ChecksWrite, use); !errors.Is(err, ErrDenied) {
		t.Fatalf("different token repository accepted: %v", err)
	}
	returnedRepo, extra = 101, map[string]string{"contents": "write"}
	if err := broker.WithCredential(context.Background(), binding, ChecksWrite, use); !errors.Is(err, ErrDenied) {
		t.Fatalf("broader than Checks write accepted: %v", err)
	}
	allow = false
	if err := broker.WithCredential(context.Background(), binding, ChecksWrite, use); !errors.Is(err, ErrDenied) || used != 3 || requests != 10 {
		t.Fatalf("revoked capability minted a token: %v, used=%d calls=%d", err, used, requests)
	}
}

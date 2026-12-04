package githubdiscovery

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	assessmentCommit  = "1111111111111111111111111111111111111111"
	assessmentTree    = "2222222222222222222222222222222222222222"
	assessmentToken   = "ghs_assessment_fixture_value"
	assessmentInstall = `{"id":9001,"app_id":77,"app_slug":"zasp-security","permissions":{"actions":"read","contents":"read","metadata":"read"},"account":{"id":501,"login":"acme","type":"Organization"}}`
	assessmentRepos   = `{"total_count":2,"repositories":[{"id":104,"full_name":"acme/excluded","archived":false,"owner":{"id":501}},{"id":101,"full_name":"acme/alpha","archived":false,"owner":{"id":501}}]}`
	assessmentLock    = `{"lockfileVersion":3,"packages":{"":{},"node_modules/@northstar/request-kit":{"version":"2.4.1"},"node_modules/parent/node_modules/@northstar/request-kit":{"version":"2.4.1"}}}`
)

type npmFixtureFeed struct {
	queries []NPMIdentity
}

type assessmentTimeoutTransport struct{ before *installationRoundTripper }

func (transport assessmentTimeoutTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if strings.Contains(request.URL.Path, "/git/commits/") {
		<-request.Context().Done()
		return nil, request.Context().Err()
	}
	return transport.before.RoundTrip(request)
}

func (feed *npmFixtureFeed) MatchNPMVersions(_ context.Context, queries []NPMIdentity) (string, []NPMAdvisoryMatch, error) {
	feed.queries = append([]NPMIdentity(nil), queries...)
	var matches []NPMAdvisoryMatch
	for _, pkg := range queries {
		if pkg == (NPMIdentity{"@northstar/request-kit", "2.4.1"}) {
			matches = append(matches, NPMAdvisoryMatch{NPMIdentity: pkg, AdvisoryID: "ZADV-026", Severity: "high", FixedVersion: "2.4.2"})
		}
	}
	return "fixture-feed-1", matches, nil
}

func assessmentSubject(t *testing.T) SelectedRepositoryAssessment {
	t.Helper()
	id := func(value string) domain.ProductID {
		parsed, err := domain.ParseProductID(value)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	scope, err := domain.NewScope(id("pid_11111111-1111-4111-8111-111111111111"), id("pid_22222222-2222-4222-8222-222222222222"), id("pid_33333333-3333-4333-8333-333333333333"))
	if err != nil {
		t.Fatal(err)
	}
	return SelectedRepositoryAssessment{NPMAssessmentSubject: NPMAssessmentSubject{scope, 101, assessmentCommit, "apps/support/package-lock.json"}, InstallationID: 9001, OwnerID: 501, Owner: "acme", Repository: "alpha"}
}

func assessmentResponses(run SelectedRepositoryAssessment, lock string) []installationHTTPResponse {
	blobSHA := gitBlobIdentity([]byte(lock))
	return []installationHTTPResponse{
		{status: http.StatusOK, body: assessmentInstall},
		{status: http.StatusOK, body: assessmentRepos},
		{status: http.StatusOK, body: fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q}}`, run.Revision, assessmentTree)},
		{status: http.StatusOK, body: fmt.Sprintf(`{"sha":%q,"truncated":false,"tree":[{"path":%q,"type":"blob","mode":"100644","sha":%q,"size":%d}]}`, assessmentTree, run.LockfilePath, blobSHA, len(lock))},
		{status: http.StatusOK, body: fmt.Sprintf(`{"sha":%q,"encoding":"base64","size":%d,"content":%q}`, blobSHA, len(lock), base64.StdEncoding.EncodeToString([]byte(lock)))},
		{status: http.StatusOK, body: assessmentInstall},
		{status: http.StatusOK, body: assessmentRepos},
	}
}

func TestSelectedAssessmentTR04PinsCommitAndRejectsRevocations(t *testing.T) {
	t.Parallel()
	run := assessmentSubject(t)
	for _, name := range []string{"bound commit", "not selected", "removed while scanning", "local revocation after output", "repository identity changed", "oversized lockfile", "untrusted redirect", "blob digest mismatch"} {
		t.Run(name, func(t *testing.T) {
			responses := assessmentResponses(run, assessmentLock)
			checks := 0
			selectRun := func(_ context.Context, input SelectedRepositoryAssessment) error {
				checks++
				if input != run || name == "not selected" || name == "local revocation after output" && checks == 3 {
					return errors.New("not authorized")
				}
				return nil
			}
			wantReason, wantCalls, wantError := "", 7, false
			switch name {
			case "not selected":
				wantReason, wantCalls, wantError = "scan_selection_unavailable", 0, true
			case "removed while scanning":
				responses[6].body = `{"total_count":1,"repositories":[{"id":104,"full_name":"acme/excluded","archived":false,"owner":{"id":501}}]}`
				wantReason, wantError = "repository_access_unverified", true
			case "local revocation after output":
				wantReason, wantError = "scan_selection_unavailable", true
			case "repository identity changed":
				responses[1].body = strings.ReplaceAll(responses[1].body, `"id":101`, `"id":106`)
				wantReason, wantCalls, wantError = "repository_access_unverified", 2, true
			case "oversized lockfile":
				responses[3].body = strings.ReplaceAll(responses[3].body, fmt.Sprintf(`"size":%d`, len(assessmentLock)), `"size":1048577`)
				responses = append(responses[:4], responses[5:]...)
				wantReason, wantCalls = "lockfile_too_large", 6
			case "untrusted redirect":
				responses[4] = installationHTTPResponse{status: http.StatusFound, header: http.Header{"Location": {"https://other.invalid/blob"}}}
				wantReason = "lockfile_read_incomplete"
			case "blob digest mismatch":
				wrong := strings.ReplaceAll(assessmentLock, "2.4.1", "2.4.2")
				responses[4].body = strings.ReplaceAll(responses[4].body, base64.StdEncoding.EncodeToString([]byte(assessmentLock)), base64.StdEncoding.EncodeToString([]byte(wrong)))
				wantReason = "lockfile_content_unverified"
			}
			transport := &installationRoundTripper{responses: responses}
			api, err := newInstallationCollectionAPI(transport, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			result, err := api.AssessSelectedNPMLock(context.Background(), []byte(assessmentToken), run, selectRun, &npmFixtureFeed{})
			if (err != nil) != wantError || result.Reason != wantReason || len(transport.requests) != wantCalls {
				t.Fatalf("result = %#v / %v with %d calls", result, err, len(transport.requests))
			}
			if name == "bound commit" {
				if result.Subject.Revision != assessmentCommit || result.Coverage != "complete" || len(result.Occurrences) != 2 || checks != 3 {
					t.Fatalf("unexpected result %#v or authorization checks %d", result, checks)
				}
			} else if result.Coverage != "unknown" || len(result.Packages) != 0 || len(result.Occurrences) != 0 {
				t.Fatalf("partial assessment leaked inventory or asserted clean coverage: %#v", result)
			}
			if len(transport.requests) >= 3 && transport.requests[2].URL.Path != "/repos/acme/alpha/git/commits/"+assessmentCommit {
				t.Fatalf("request did not use queued commit: %s", transport.requests[2].URL)
			}
			for _, request := range transport.requests {
				if request.Method != http.MethodGet || request.URL.Host != "api.github.com" || strings.Contains(request.URL.String(), "excluded") {
					t.Fatalf("unexpected request %s %s", request.Method, request.URL)
				}
			}
		})
	}
}

func TestNPMBaselineTR05DistinguishesNoMatchFromUnknownAndReplays(t *testing.T) {
	t.Parallel()
	subject := assessmentSubject(t).NPMAssessmentSubject
	feed := &npmFixtureFeed{}
	first := assessNPMLock(context.Background(), subject, []byte(assessmentLock), feed)
	second := assessNPMLock(context.Background(), subject, []byte(assessmentLock), feed)
	if !reflect.DeepEqual(first, second) || len(first.Occurrences) != 2 || len(feed.queries) != 1 || first.AdvisorySnapshot != "fixture-feed-1" || first.ScannerVersion != NPMLockScannerVersion || !strings.HasPrefix(first.LockfileDigest, "sha256:") {
		t.Fatalf("baseline not stable or complete: %#v / %#v", first, second)
	}
	if first.Occurrences[0].ID == first.Occurrences[1].ID || first.Occurrences[0].Severity != "high" || first.Occurrences[0].FixedVersion != "2.4.2" || first.Occurrences[1].AdvisoryID != "ZADV-026" {
		t.Fatalf("unexpected occurrence identity or advisory mapping: %#v", first.Occurrences)
	}
	for _, want := range []struct {
		name, lock, coverage, reason string
		feed                         NPMAdvisorySnapshot
	}{
		{"patched", strings.ReplaceAll(assessmentLock, "2.4.1", "2.4.2"), "complete", "", feed},
		{"absent", "", "unknown", "missing_lockfile", feed},
		{"unsupported", `{"lockfileVersion":1,"dependencies":{}}`, "unknown", "unsupported_lockfile", feed},
		{"incomplete", `{"lockfileVersion":3,"packages":{}}`, "unknown", "incomplete_lockfile", feed},
		{"local link", `{"lockfileVersion":3,"packages":{"":{},"node_modules/pkg":{"link":true}}}`, "unknown", "unsupported_package_identity", feed},
		{"source fork", `{"lockfileVersion":3,"packages":{"":{},"node_modules/pkg":{"version":"2.4.1","resolved":"git+https://github.com/acme/pkg#v2.4.1"}}}`, "unknown", "unsupported_package_identity", feed},
		{"duplicate", `{"lockfileVersion":3,"packages":{"":{},"node_modules/x":{"version":"1.0.0","version":"1.1.0"}}}`, "unknown", "malformed_lockfile", feed},
		{"no advisory snapshot", assessmentLock, "partial", "advisory_lookup_unavailable", nil},
	} {
		t.Run(want.name, func(t *testing.T) {
			result := assessNPMLock(context.Background(), subject, []byte(want.lock), want.feed)
			if result.Coverage != want.coverage || result.Reason != want.reason || len(result.Occurrences) != 0 {
				t.Fatalf("result = %#v", result)
			}
		})
	}
}

func TestSelectedAssessmentTR04ProviderDeadlineReturnsUnknown(t *testing.T) {
	t.Parallel()
	run := assessmentSubject(t)
	transport := assessmentTimeoutTransport{before: &installationRoundTripper{responses: assessmentResponses(run, assessmentLock)[:2]}}
	api, err := newInstallationCollectionAPI(transport, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	result, err := api.AssessSelectedNPMLock(context.Background(), []byte(assessmentToken), run, func(context.Context, SelectedRepositoryAssessment) error { return nil }, &npmFixtureFeed{})
	if err == nil || result.Coverage != "unknown" || result.Reason != "assessment_deadline" || len(result.Packages)+len(result.Occurrences) != 0 {
		t.Fatalf("timeout = %#v / %v", result, err)
	}
}

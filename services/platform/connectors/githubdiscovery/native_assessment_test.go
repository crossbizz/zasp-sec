//go:build !siteworker

package githubdiscovery

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestT_R12NativeRuleSelectionAndBinaryAdmission(t *testing.T) {
	for _, name := range []string{"vendor/alpha/tls.go", "testdata/Dockerfile", "src/config_test.go", "pkg/node_modules/vendor.go"} {
		if !excludedNativeSource(name) {
			t.Fatalf("included excluded path %q", name)
		}
	}
	for _, name := range []string{"src/config.go", "docker/Dockerfile"} {
		if excludedNativeSource(name) {
			t.Fatalf("excluded first-party path %q", name)
		}
	}
	if _, err := NewNativeScanner("./unknown", "/absolute/unknown", time.Second); err == nil {
		t.Fatal("accepted insufficient scanner provenance")
	}
}

func TestT_R12SelectedRepositoryWithPinnedNativeScanners(t *testing.T) {
	opengrep, trivy := os.Getenv("ZASP_OPENGREP_TEST_BINARY"), os.Getenv("ZASP_TRIVY_TEST_BINARY")
	if opengrep == "" && trivy == "" {
		t.Skip("approved Linux AMD64 scanner binaries are required")
	}
	scanner, err := NewNativeScanner(opengrep, trivy, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	const finding = "package fixture\nimport \"crypto/tls\"\nvar config = tls.Config{InsecureSkipVerify: true}\n"
	const qualified = "package fixture\nimport \"crypto/tls\"\nvar config = tls.Config{\n\tInsecureSkipVerify: true,\n}\n"
	const corrected = "package fixture\nimport \"crypto/tls\"\nvar config = tls.Config{}\n"
	for _, test := range []struct {
		name, goFile, docker, wantCoverage string
		partial                            bool
		wantFix                            bool
		want                               int
	}{
		{"positive", finding, "FROM scratch\nUSER root\n", "complete", false, false, 2},
		{"T-F14 exact source", qualified, "FROM scratch\nUSER root\n", "complete", false, true, 2},
		{"corrected", corrected, "FROM scratch\nUSER 65532\n", "complete", false, false, 0},
		{"partial archive", finding, "FROM scratch\nUSER root\n", "partial", true, false, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			run := assessmentSubject(t)
			files := map[string]string{"service/tls.go": test.goFile, "deploy/Dockerfile": test.docker,
				"vendor/service/tls.go": finding, "testdata/Dockerfile": "FROM scratch\nUSER root\n", "languages/settings.py": "active = True\n"}
			if test.partial {
				files["unsupported.bin"] = "\x00fixture"
			}
			data := testSnapshotArchive(t, run, files)
			location := "https://codeload.github.com/acme/alpha/legacy.tar.gz/" + run.Revision
			responses := assessmentResponses(run, assessmentLock)
			responses = append(responses[:4],
				installationHTTPResponse{status: http.StatusFound, header: http.Header{"Location": {location}}},
				installationHTTPResponse{status: http.StatusOK, body: string(data)}, responses[4])
			transport := &installationRoundTripper{responses: responses}
			api, err := newInstallationCollectionAPI(transport, 20*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			assessment, err := api.AssessSelectedRepository(context.Background(), []byte(assessmentToken), run, func(context.Context, SelectedRepositoryAssessment) error { return nil }, &npmFixtureFeed{}, SelectedRepositoryChecks{Native: scanner})
			if err != nil || assessment.NativeAssessment == nil {
				t.Fatalf("selected checkout missing native result: %v", err)
			}
			result := assessment.NativeAssessment
			if result.Code.Status != test.wantCoverage || result.IaC.Status != test.wantCoverage || result.ArchivePartial != test.partial ||
				result.ExcludedFiles != 2 || result.UnsupportedFiles != 1 || len(result.Occurrences) != test.want || result.Code.Files != 1 || result.IaC.Files != 1 {
				t.Fatalf("unexpected native check evidence: %#v", result)
			}
			if test.want > 0 {
				code, iac := result.Occurrences[0], result.Occurrences[1]
				if code.Rule != goTLSRule || code.Path != "service/tls.go" || code.Line != 3 || code.EngineVersion != OpenGrepVersion || code.RuleVersion != NativeRulePack ||
					iac.Rule != dockerUserRule || iac.Path != "deploy/Dockerfile" || iac.Line != 2 || iac.EngineVersion != TrivyVersion || iac.Applicability != "live_resource_unconfirmed" {
					t.Fatalf("unexpected occurrence metadata: %#v", result.Occurrences)
				}
				if test.wantFix != (code.FixEdit != nil) || iac.FixEdit != nil {
					t.Fatal("incorrect native fix qualification")
				}
				if test.wantFix && (code.FixEdit.Path != code.Path || code.FixEdit.StartLine != 4 || len(code.FixEdit.After) != 0) {
					t.Fatalf("native finding did not preserve the exact edit: %#v", code.FixEdit)
				}
			}
			body, _ := json.Marshal(result)
			if strings.Contains(string(body), "InsecureSkipVerify") || strings.Contains(string(body), "FROM scratch") || len(transport.requests) != 7 || transport.requests[5].Header.Get("Authorization") != "" {
				t.Fatal("retained engine output exposed source or used unauthorized I/O")
			}
		})
	}
}

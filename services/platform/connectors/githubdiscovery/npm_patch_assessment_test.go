package githubdiscovery

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

const manifestFixture = `{
  "scripts": {"test": "fixture-script-is-never-executed-or-retained"},
  "dependencies": {
    "@northstar/request-kit": "2.4.1"
  }
}`

func TestT_F12SelectedAssessmentQualifiesExactPatchEvidence(t *testing.T) {
	run := assessmentSubject(t)
	entry := func(version string) string {
		digest := sha512.Sum512([]byte("fixture-tarball-" + version))
		return fmt.Sprintf(`{
      "version": %q,
      "resolved": "https://registry.npmjs.org/@northstar/request-kit/-/request-kit-%s.tgz",
      "integrity": %q
    }`, version, version, "sha512-"+base64.StdEncoding.EncodeToString(digest[:]))
	}
	oldEntry, newEntry := entry("2.4.1"), entry("2.4.2")
	lock := fmt.Sprintf(`{
  "lockfileVersion": 3,
  "packages": {
    "": {
      "dependencies": {
        "@northstar/request-kit": "2.4.1"
      }
    },
    "node_modules/@northstar/request-kit": %s
  }
}`, oldEntry)
	const advisory = `{"name":"@northstar/request-kit","version":"2.4.1","advisoryId":"ZADV-026","severity":"high","fixedVersion":"2.4.2"}`
	const resolutionPair = `"patches":[{"name":"@northstar/request-kit","version":"2.4.1","advisoryId":"ZADV-026","fixedVersion":"2.4.2","before":%s,"after":%s}]`
	feedRaw := fmt.Sprintf(`{"format":"zasp-npm-advisories-2","matches":[%s],%s}`, advisory, fmt.Sprintf(resolutionPair, oldEntry, newEntry))
	hintOnly := fmt.Sprintf(`{"format":"zasp-npm-advisories-1","matches":[%s]}`, advisory)
	for _, test := range []struct {
		name, feed, manifest, oldLock, mode string
		readManifest, qualified             bool
	}{
		{"exact source", feedRaw, manifestFixture, lock, "100644", true, true},
		{"hint without evidence", hintOnly, manifestFixture, lock, "100644", false, false},
		{"manifest symlink", feedRaw, manifestFixture, lock, "120000", false, false},
		{"non-pinned requirement", feedRaw, strings.ReplaceAll(manifestFixture, `"2.4.1"`, `"^2.4.1"`), lock, "100644", true, false},
		{"different artifact", feedRaw, manifestFixture, strings.ReplaceAll(lock, "sha512-", "sha1-"), "100644", true, false},
		{"manifest with adjacent code", feedRaw, strings.ReplaceAll(manifestFixture, `"2.4.1"`+"\n  }", `"2.4.1" }, "author": "private-fixture"`), lock, "100644", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			feed, err := LoadNPMAdvisorySnapshot(strings.NewReader(test.feed), fmt.Sprintf("%x", sha256.Sum256([]byte(test.feed))))
			if err != nil {
				t.Fatal(err)
			}
			responses := assessmentResponses(run, test.oldLock)
			manifestSHA := gitBlobIdentity([]byte(test.manifest))
			responses[2].body = strings.TrimSuffix(responses[2].body, "]}") + fmt.Sprintf(`,{"path":"apps/support/package.json","type":"blob","mode":%q,"sha":%q,"size":%d}]}`, test.mode, manifestSHA, len(test.manifest))
			if test.readManifest {
				repo := responses[4]
				responses[4] = installationHTTPResponse{status: http.StatusOK, body: fmt.Sprintf(`{"sha":%q,"encoding":"base64","size":%d,"content":%q}`, manifestSHA, len(test.manifest), base64.StdEncoding.EncodeToString([]byte(test.manifest)))}
				responses = append(responses, repo)
			}
			transport := &installationRoundTripper{responses: responses}
			api, err := newInstallationCollectionAPI(transport, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			result, err := api.AssessSelectedNPMLockAndSecrets(context.Background(), []byte(assessmentToken), run, func(context.Context, SelectedRepositoryAssessment) error { return nil }, feed, nil, nil)
			if err != nil || result.Coverage != "complete" || len(result.Occurrences) != 1 {
				t.Fatalf("assessment did not retain the finding: %#v, %v", result, err)
			}
			patch, exists := result.QualifiedPatches[result.Occurrences[0].ID]
			if test.qualified != exists {
				t.Fatalf("patch qualification mismatch: %#v", patch)
			}
			if test.readManifest && transport.requests[4].URL.Path != "/repos/acme/alpha/git/blobs/"+manifestSHA || len(transport.requests) != len(responses) {
				t.Fatalf("wrong source read: %#v", transport.requests)
			}
			if exists {
				if len(patch.Edits) != 5 || len(patch.Dependency.Transitive) != 0 || patch.Dependency.Replacement != "2.4.2" {
					t.Fatalf("incorrect exact source patch: %#v", patch)
				}
				_, err = fixplan.Apply([]byte(test.oldLock), patch.Edits[:4])
				body, _ := json.Marshal(patch)
				if err != nil || strings.Contains(string(body), "fixture-script") || !strings.Contains(string(body), "/request-kit-2.4.2.tgz") {
					t.Fatalf("retained unexpected source or invalid lock edit: %s, %v", body, err)
				}
			}
		})
	}
	conflicts := []string{
		strings.ReplaceAll(feedRaw, `"matches":[`+advisory+`]`, `"matches":[`+advisory+`,`+strings.ReplaceAll(advisory, `"version":"2.4.1"`, `"version":"2.4.2"`)+`]`),
		strings.ReplaceAll(feedRaw, newEntry, strings.ReplaceAll(newEntry, `"version":`, `"hasInstallScript":true,"version":`)),
	}
	for _, value := range conflicts {
		if _, err := LoadNPMAdvisorySnapshot(strings.NewReader(value), fmt.Sprintf("%x", sha256.Sum256([]byte(value)))); err == nil {
			t.Fatal("accepted replacement with recorded advisory or changed package graph")
		}
	}
}

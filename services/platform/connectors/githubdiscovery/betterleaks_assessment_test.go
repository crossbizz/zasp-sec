package githubdiscovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBetterleaksTR06RedactsAtReportBoundary(t *testing.T) {
	t.Parallel()
	const marker = "zasp-synthetic-fixture-only"
	selected := assessmentSubject(t)
	subject := SecretAssessmentSubject{selected.Scope, selected.RepositoryID, selected.Revision, "src/settings.ts"}
	key := bytes.Repeat([]byte{12}, 32)
	if result, err := new(BetterleaksScanner).ScanFile(context.Background(), subject, []byte{0, 1}, key); err != ErrInvalid || result.SourceStatus != "" {
		t.Fatalf("unsupported binary input implied coverage: %#v / %v", result, err)
	}
	fixture := []byte(`[{"RuleID":"generic-api-key","StartLine":2,"Secret":"` + marker + `","Match":"raw ` + marker + `","Fragment":{"Raw":"` + marker + `"}}]`)
	first, err := normalizeSecretReport(subject, fixture, key)
	if err != nil || first.SourceStatus != "detected" || first.Rotation != "unverified" || len(first.Occurrences) != 1 || first.Occurrences[0].Line != 2 || first.Occurrences[0].Path != subject.FilePath {
		t.Fatalf("unexpected normalized result = %#v / %v", first, err)
	}
	encoded, _ := json.Marshal(first)
	if bytes.Contains(encoded, []byte(marker)) {
		t.Fatal("raw secret survived normalization")
	}
	same, err := normalizeSecretReport(subject, fixture, key)
	if err != nil || len(same.Occurrences) != 1 || same.Occurrences[0].Fingerprint != first.Occurrences[0].Fingerprint {
		t.Fatal("rescan did not retain the scoped fingerprint")
	}
	otherRepo := subject
	otherRepo.RepositoryID++
	other, err := normalizeSecretReport(otherRepo, fixture, key)
	if err != nil || len(other.Occurrences) != 1 || other.Occurrences[0].Fingerprint == first.Occurrences[0].Fingerprint {
		t.Fatal("fingerprint crossed repository scope")
	}
	unsafePath := subject
	unsafePath.FilePath = "src/" + marker + "/file.ts"
	redacted, err := normalizeSecretReport(unsafePath, fixture, key)
	if err != nil || len(redacted.Occurrences) != 1 || redacted.Occurrences[0].Path != "" || redacted.Occurrences[0].Line != 0 {
		t.Fatal("secret-bearing path survived normalization")
	}
	removed, err := normalizeSecretReport(subject, []byte("[]"), key)
	if err != nil || removed.SourceStatus != "no_match_in_file" || removed.Rotation != "unverified" || len(removed.Occurrences) != 0 {
		t.Fatalf("removal implied rotation or retained occurrence: %#v / %v", removed, err)
	}
}

func TestBetterleaksTR06PinnedEngineFixture(t *testing.T) {
	executable := os.Getenv("ZASP_BETTERLEAKS_TEST_BINARY")
	if executable == "" {
		t.Skip("set ZASP_BETTERLEAKS_TEST_BINARY to a Betterleaks v1.10.1 build")
	}
	scanner, err := NewBetterleaksScanner(executable, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	selected := assessmentSubject(t)
	subject := SecretAssessmentSubject{selected.Scope, selected.RepositoryID, selected.Revision, "src/settings.ts"}
	key := bytes.Repeat([]byte{12}, 32)
	// Exercise a predefined scanner rule with a deterministic value that
	// has never been issued by a provider.
	digest := sha256.Sum256([]byte("betterleaks integration fixture marker"))
	marker := "ghp_" + hex.EncodeToString(digest[:18])
	content := []byte(`const fixture = "` + marker + `"`)
	first, err := scanner.ScanFile(context.Background(), subject, content, key)
	if err != nil || len(first.Occurrences) == 0 || first.Occurrences[0].Line != 1 || first.Occurrences[0].Path != subject.FilePath {
		t.Fatalf("pinned scanner = %#v / %v", first, err)
	}
	encoded, _ := json.Marshal(first)
	if strings.Contains(string(encoded), marker) {
		t.Fatal("raw fixture marker escaped the scanner boundary")
	}
	second, err := scanner.ScanFile(context.Background(), subject, []byte("const disabled = true"), key)
	if err != nil || second.SourceStatus != "no_match_in_file" || second.Rotation != "unverified" {
		t.Fatalf("cleaned source result = %#v / %v", second, err)
	}
}

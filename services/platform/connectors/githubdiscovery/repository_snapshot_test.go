package githubdiscovery

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testSnapshotArchive(t *testing.T, run SelectedRepositoryAssessment, files map[string]string) []byte {
	t.Helper()
	var output bytes.Buffer
	compressed := gzip.NewWriter(&output)
	archive := tar.NewWriter(compressed)
	root := run.Owner + "-" + run.Repository + "-" + run.Revision[:7]
	for name, value := range files {
		if err := archive.WriteHeader(&tar.Header{Name: root + "/" + name, Mode: 0600, Size: int64(len(value)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestSelectedAssessmentTR04ArchiveRedirectAndPathLimits(t *testing.T) {
	t.Parallel()
	run := assessmentSubject(t)
	data := testSnapshotArchive(t, run, map[string]string{"src/example.js": "const active = true", "image.png": "\x00binary"})
	location := "https://codeload.github.com/acme/alpha/legacy.tar.gz/" + run.Revision + "?token=synthetic_download"
	transport := &installationRoundTripper{responses: []installationHTTPResponse{
		{status: http.StatusFound, header: http.Header{"Location": {location}}},
		{status: http.StatusOK, body: string(data)},
	}}
	api, err := newInstallationCollectionAPI(transport, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := api.fetchRepositorySnapshot(context.Background(), []byte(assessmentToken), run)
	if err != nil || !bytes.Equal(got, data) || len(transport.requests) != 2 || transport.requests[0].Header.Get("Authorization") == "" || transport.requests[1].Header.Get("Authorization") != "" {
		t.Fatal("archive redirect was not correctly scoped")
	}
	if allowedSnapshotRedirect(strings.ReplaceAll(location, "codeload.github.com", "not-github.example"), run) || allowedSnapshotRedirect(strings.ReplaceAll(location, run.Revision, strings.Repeat("b", 40)), run) {
		t.Fatal("archive changed origin or revision")
	}
	destination := t.TempDir()
	files, partial, err := stageRepositorySnapshot(context.Background(), bytes.NewReader(got), destination, run)
	if err != nil || !partial || len(files) != 1 || !files["src/example.js"] {
		t.Fatalf("staging coverage = %#v partial=%v error=%v", files, partial, err)
	}
	malformed := testSnapshotArchive(t, run, map[string]string{"../unscoped.js": "outside"})
	if _, _, err := stageRepositorySnapshot(context.Background(), bytes.NewReader(malformed), destination, run); err == nil {
		t.Fatal("archive traversal accepted")
	}
}

func TestBetterleaksTR06ScansWholeSelectedSnapshotWithPinnedEngine(t *testing.T) {
	executable := os.Getenv("ZASP_BETTERLEAKS_TEST_BINARY")
	if executable == "" {
		t.Skip("set ZASP_BETTERLEAKS_TEST_BINARY to a Betterleaks v1.10.1 build")
	}
	scanner, err := NewBetterleaksScanner(executable, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	run := assessmentSubject(t)
	digest := sha256.Sum256([]byte("betterleaks integration fixture marker"))
	marker := "ghp_" + hex.EncodeToString(digest[:18])
	data := testSnapshotArchive(t, run, map[string]string{"src/settings.ts": "// fixture\nconst test = \"" + marker + "\"", "package-lock.json": assessmentLock})
	scratch := t.TempDir()
	source := filepath.Join(scratch, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	files, partial, err := stageRepositorySnapshot(context.Background(), bytes.NewReader(data), source, run)
	if err != nil || partial || len(files) != 2 {
		t.Fatalf("archive = %#v %v %v", files, partial, err)
	}
	result, err := scanner.scanRepository(context.Background(), run, bytes.Repeat([]byte{7}, 32), scratch, source, files, partial)
	if err != nil || result.Coverage != "complete" || result.Rotation != "unverified" || len(result.Occurrences) == 0 || result.Occurrences[0].Path != "src/settings.ts" || result.Occurrences[0].Line != 2 {
		t.Fatalf("secret snapshot = %#v / %v", result, err)
	}
	encoded, _ := json.Marshal(result)
	if bytes.Contains(encoded, []byte(marker)) {
		t.Fatal("retained result exposed raw secret value")
	}
}

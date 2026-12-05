package githubdiscovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestNPMTR05AdvisorySnapshotRequiresExactDigest(t *testing.T) {
	t.Parallel()
	const document = `{"format":"zasp-npm-advisories-1","matches":[{"name":"@northstar/request-kit","version":"2.4.1","advisoryId":"ZADV-026","severity":"high","fixedVersion":"2.4.2"}]}`
	digest := sha256.Sum256([]byte(document))
	pin := hex.EncodeToString(digest[:])
	if _, err := LoadNPMAdvisorySnapshot(strings.NewReader(document+" "), pin); err == nil {
		t.Fatal("changed snapshot accepted")
	}
	feed, err := LoadNPMAdvisorySnapshot(strings.NewReader(document), pin)
	if err != nil {
		t.Fatal(err)
	}
	version, results, err := feed.MatchNPMVersions(context.Background(), []NPMIdentity{{"@northstar/request-kit", "2.4.1"}, {"@northstar/request-kit", "2.4.2"}})
	if err != nil || version != "sha256:"+pin || len(results) != 1 || results[0].AdvisoryID != "ZADV-026" {
		t.Fatalf("snapshot match = %q %#v / %v", version, results, err)
	}
}

func TestSelectedAssessmentTR09LeavesConflictingCodeownersUnassigned(t *testing.T) {
	t.Parallel()
	if owner := assessedDefaultOwner([]byte("* @acme/support # accepted hint\n")); owner != "@acme/support" {
		t.Fatalf("owner = %q", owner)
	}
	if owner := assessedDefaultOwner([]byte("* @acme/support @acme/billing\n")); owner != "" {
		t.Fatalf("conflicting assignment = %q", owner)
	}
}

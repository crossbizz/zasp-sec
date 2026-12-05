package rolloutreadback

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/ecrdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// T-G08-a. Exact-digest assessments produce three distinct impact results.
func TestTG08AdvisoryImpactOnAuthorizedRunningDigest(t *testing.T) {
	ids := make([]domain.ProductID, 3)
	for i := range ids {
		id, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
	}
	scope, err := domain.NewScope(ids[0], ids[1], ids[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("1", 64)
	now := time.Now().UTC()
	target := deploymentverification.Target{Scope: scope, Ecosystem: "npm", Package: "client", Advisory: "ZADV-026", Freshness: time.Minute}
	manifest := ecrdiscovery.Manifest{Source: ecrdiscovery.Source{Scope: scope}, ImageDigest: digest, ObservedAt: now}
	inventory := ecrdiscovery.NPMInventory{Manifest: manifest, Coverage: "complete", ReportReceipt: "sha256:" + strings.Repeat("a", 64), AssessedAt: &now,
		Packages: []assessmentreport.Package{{Ecosystem: "npm", Name: "client", Version: "2.4.1"}}}
	feed := advisoryFixture(func(_ context.Context, q []githubdiscovery.NPMIdentity) (string, []githubdiscovery.NPMAdvisoryMatch, error) {
		if len(q) == 1 && q[0].Version == "2.4.1" {
			return "feed-42", []githubdiscovery.NPMAdvisoryMatch{{NPMIdentity: q[0], AdvisoryID: "ZADV-026", Severity: "high"}}, nil
		}
		return "feed-42", nil, nil
	})
	check := func(running string, want AdvisoryImpact) {
		t.Helper()
		if got := CheckAdvisoryImpact(t.Context(), target, running, inventory, feed, now); got != want {
			t.Fatalf("advisory impact=%s, want %s", got, want)
		}
	}
	check(digest, ImpactAffected)
	replacement := "sha256:" + strings.Repeat("3", 64)
	inventory.Manifest.ImageDigest = replacement
	inventory.ReportReceipt = "sha256:" + strings.Repeat("b", 64)
	inventory.Packages[0].Version = "2.4.2"
	check(replacement, ImpactNoMatch)
	check(digest, ImpactUnknown)
	check("sha256:"+strings.Repeat("2", 64), ImpactUnknown)
	stale := now.Add(-time.Minute)
	inventory.AssessedAt = &stale
	check(replacement, ImpactUnknown)
	inventory.AssessedAt = &now
	inventory.Coverage = "partial"
	check(replacement, ImpactUnknown)
}

//go:build siteworker

package probes

import "testing"

func TestSiteWorkerHasNoCatalog(t *testing.T) {
	if len(All()) != 0 || len(Categories()) != 0 || len(Summaries()) != 0 {
		t.Fatal("site worker has catalog entries")
	}
	if Version != "" || Digest() != "" || DetectionRule != "" || Canary("fixture") != "" {
		t.Fatal("site worker advertised a catalog")
	}
	if DefaultSampleSize != 0 || MaximumSampleSize != 0 || MaximumRunProbes != 0 {
		t.Fatal("site worker permits a nonempty sample")
	}
	if _, found := Lookup("fixture"); found || ValidCategory("fixture") || len(Sample("fixture", "seed", 1)) != 0 {
		t.Fatal("site worker accepted a catalog lookup")
	}
}

package assessmentreport

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// T-G12-a and T-G12-b. A signature from an authorized issuer still has to
// describe the accepted builder, workflow, repository and platform digest.
func TestTG12BuildProvenance(t *testing.T) {
	grant, subject, privateKey, now := fixture(t, FormatSARIF)
	repo := productID(t)
	trust := BuildTrust{Scope: grant.Scope, RepositoryID: repo, PublicKey: grant.PublicKey, ExpiresAt: grant.ExpiresAt,
		Issuer: "https://ci.example.invalid", Builder: "ci.example.invalid/builders/release-v1", Workflow: "northstar/api/.github/workflows/release.yml@refs/heads/main"}
	claim := BuildProvenance{OrganizationID: subject.OrganizationID, WorkspaceID: subject.WorkspaceID, EnvironmentID: subject.EnvironmentID,
		Kind: BuildProvenanceKind, Issuer: trust.Issuer, Builder: trust.Builder, Workflow: trust.Workflow, RepositoryID: repo.String(),
		Commit: strings.Repeat("a", 40), ImageDigest: "sha256:" + strings.Repeat("b", 64), RunID: "build-42", ObservedAt: subject.ObservedAt}
	verify := func(v BuildProvenance, signature []byte) (string, error) {
		return VerifyBuildProvenance(trust, claim.Commit, claim.ImageDigest, v, signature, now)
	}
	sign := func(v BuildProvenance) []byte { return ed25519.Sign(privateKey, v.SigningMessage()) }
	if receipt, err := verify(claim, sign(claim)); err != nil || !digestPattern.MatchString(receipt) {
		t.Fatalf("trusted origin: %s, %v", receipt, err)
	}
	for name, change := range map[string]func(*BuildProvenance){
		"other issuer":      func(v *BuildProvenance) { v.Issuer = "https://unknown.example.invalid" },
		"other builder":     func(v *BuildProvenance) { v.Builder += "/other" },
		"other workflow":    func(v *BuildProvenance) { v.Workflow = "northstar/api/workflow@refs/heads/feature" },
		"other repository":  func(v *BuildProvenance) { v.RepositoryID = productID(t).String() },
		"other tenant":      func(v *BuildProvenance) { v.EnvironmentID = productID(t).String() },
		"other commit":      func(v *BuildProvenance) { v.Commit = strings.Repeat("b", 40) },
		"other digest":      func(v *BuildProvenance) { v.ImageDigest = "sha256:" + strings.Repeat("c", 64) },
		"mutable image tag": func(v *BuildProvenance) { v.ImageDigest = "support-api:latest" },
		"SBOM claim only":   func(v *BuildProvenance) { v.Kind = "sbom" },
	} {
		t.Run(name, func(t *testing.T) {
			v := claim
			change(&v)
			if receipt, err := verify(v, sign(v)); err == nil || receipt != "" {
				t.Fatalf("untrusted origin: %s, %v", receipt, err)
			}
		})
	}
	if receipt, err := verify(claim, ed25519.Sign(privateKey, subject.SigningMessage())); err == nil || receipt != "" {
		t.Fatalf("report signature established build identity: %s, %v", receipt, err)
	}
}

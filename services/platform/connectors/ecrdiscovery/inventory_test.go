package ecrdiscovery

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// T-G07-a and T-G07-b exercise package evidence for the exact platform image.
func TestTG07DigestBoundNPMInventory(t *testing.T) {
	id := func() domain.ProductID {
		value, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	scope, err := domain.NewScope(id(), id(), id())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 19, 0, 0, 0, time.UTC)
	manifest := Manifest{Source: Source{Scope: scope}, SubjectDigest: "sha256:" + strings.Repeat("1", 64),
		ImageDigest: "sha256:" + strings.Repeat("2", 64), MediaType: ociManifest,
		Platform: Platform{OS: "linux", Architecture: "arm64"}, ObservedAt: now}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	grant := assessmentreport.Grant{Scope: scope, ProducerID: id(), ApplicationID: id(), PublicKey: public, ExpiresAt: now.Add(time.Hour)}
	bind := func(digest, version string) (NPMInventory, error) {
		raw := []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","purl":"pkg:npm/client@%s"}]}`, version))
		grant.Subject.ImageDigest = digest
		claim := assessmentreport.Envelope{OrganizationID: scope.OrganizationID().String(), WorkspaceID: scope.WorkspaceID().String(),
			EnvironmentID: scope.EnvironmentID().String(), ProducerID: grant.ProducerID.String(), ApplicationID: grant.ApplicationID.String(),
			RunID: "image-scan-42", Subject: grant.Subject, Format: assessmentreport.FormatCycloneDX,
			ReportDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), Coverage: "complete", ObservedAt: now}
		return BindNPMInventory(manifest, grant, claim, raw, ed25519.Sign(private, claim.SigningMessage()), now)
	}
	if result, err := BindNPMInventory(manifest, grant, assessmentreport.Envelope{}, nil, nil, now); err != nil ||
		result.Coverage != "unknown" || result.ReportReceipt != "" {
		t.Fatalf("missing SBOM = %#v, %v", result, err)
	}
	for _, other := range []string{manifest.SubjectDigest, "sha256:" + strings.Repeat("3", 64)} {
		if result, err := bind(other, "2.4.2"); err != ErrManifestMismatch || result.Coverage != "unknown" || len(result.Packages) != 0 {
			t.Fatalf("other digest = %#v, %v", result, err)
		}
	}
	result, err := bind(manifest.ImageDigest, "2.4.1")
	if err != nil || result.Coverage != "complete" || result.Manifest.ImageDigest != manifest.ImageDigest ||
		result.ReportReceipt == "" || result.AssessedAt == nil || !result.AssessedAt.Equal(now) ||
		!reflect.DeepEqual(result.Packages, []assessmentreport.Package{{Ecosystem: "npm", Name: "client", Version: "2.4.1"}}) {
		t.Fatalf("platform result = %#v, %v", result, err)
	}
}

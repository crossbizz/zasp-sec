package ecrdiscovery

import (
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
)

// NPMInventory keeps registry and package coverage separate.
type NPMInventory struct {
	Manifest      Manifest
	Coverage      string
	ReportReceipt string
	AssessedAt    *time.Time
	Packages      []assessmentreport.Package
}

// BindNPMInventory accepts a signed CycloneDX report for the resolved platform
// image. An index digest, sibling manifest or another environment's report
// supplies no package coverage for the image.
func BindNPMInventory(manifest Manifest, grant assessmentreport.Grant, claim assessmentreport.Envelope, raw, signature []byte, now time.Time) (NPMInventory, error) {
	if manifest.Source.Scope.Validate() != nil || !digestPattern.MatchString(manifest.ImageDigest) ||
		!isImage(manifest.MediaType) || manifest.ObservedAt.IsZero() {
		return NPMInventory{}, ErrInvalid
	}
	inventory := NPMInventory{Manifest: manifest, Coverage: "unknown"}
	if len(raw) == 0 && len(signature) == 0 {
		return inventory, nil
	}
	if manifest.Source.Scope != grant.Scope || claim.Format != assessmentreport.FormatCycloneDX ||
		grant.Subject.ImageDigest != manifest.ImageDigest {
		return inventory, ErrManifestMismatch
	}
	report, err := assessmentreport.Verify(grant, claim, raw, signature, now)
	if err != nil {
		return inventory, err
	}
	inventory.Coverage, inventory.ReportReceipt = report.Coverage, report.Receipt
	inventory.AssessedAt = &report.Claim.ObservedAt
	inventory.Packages = report.NPMPackages
	return inventory, nil
}

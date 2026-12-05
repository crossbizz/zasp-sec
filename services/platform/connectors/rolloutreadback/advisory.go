package rolloutreadback

import (
	"context"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/ecrdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
)

type AdvisoryImpact = deploymentverification.AdvisoryImpact

const (
	ImpactAffected = deploymentverification.ImpactAffected
	ImpactNoMatch  = deploymentverification.ImpactNoMatch
	ImpactUnknown  = deploymentverification.ImpactUnknown
)

// CheckAdvisoryImpact uses one exact image's signed inventory within the
// caller's scoped workload binding. Repository attribution has no role in
// deciding whether the deployed component matches an advisory.
func CheckAdvisoryImpact(ctx context.Context, target deploymentverification.Target, runningDigest string, inventory ecrdiscovery.NPMInventory, feed githubdiscovery.NPMAdvisorySnapshot, now time.Time) AdvisoryImpact {
	if ctx == nil || target.Scope.Validate() != nil || target.Freshness <= 0 || target.Ecosystem != "npm" || target.Package == "" || target.Advisory == "" ||
		inventory.Manifest.Source.Scope != target.Scope || runningDigest == "" || inventory.Manifest.ImageDigest != runningDigest ||
		inventory.ReportReceipt == "" || inventory.AssessedAt == nil || !evidenceCurrent(*inventory.AssessedAt, now, target.Freshness) ||
		!evidenceCurrent(inventory.Manifest.ObservedAt, now, target.Freshness) {
		return ImpactUnknown
	}
	_, snapshot, affected := classifyNPMImage(ctx, inventory, target, feed)
	if snapshot == "" {
		return ImpactUnknown
	}
	if affected {
		return ImpactAffected
	}
	return ImpactNoMatch
}

func evidenceCurrent(observed, now time.Time, window time.Duration) bool {
	return !observed.IsZero() && !observed.After(now) && now.Before(observed.Add(window))
}

package managedmcp

import "time"

// HookCoverage measures callback activity independently of broker health and
// signed policy acknowledgments. Older state may record a callback without
// preserving its timestamp.
func HookCoverage(now, last time.Time, seen bool) string {
	if last.IsZero() {
		if seen {
			return "degraded"
		}
		return "client_pending"
	}
	if now.Sub(last) > 24*time.Hour {
		return "degraded"
	}
	return "active"
}

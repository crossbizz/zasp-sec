package managedmcp

import (
	"testing"
	"time"
)

func TestHookCoverage(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		last time.Time
		seen bool
		want string
	}{
		{"never observed", time.Time{}, false, "client_pending"},
		{"legacy observation lacks timestamp", time.Time{}, true, "degraded"},
		{"recent", now.Add(-time.Hour), true, "active"},
		{"exactly one day", now.Add(-24 * time.Hour), true, "active"},
		{"older than one day", now.Add(-24*time.Hour - time.Second), true, "degraded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := HookCoverage(now, tc.last, tc.seen); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

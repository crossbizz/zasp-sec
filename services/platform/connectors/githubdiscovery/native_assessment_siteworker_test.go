//go:build siteworker

package githubdiscovery

import (
	"errors"
	"testing"
	"time"
)

func TestTR12SiteWorkerRequiresSeparatelyEnrolledNativeScanner(t *testing.T) {
	scanner, err := NewNativeScanner("/app/opengrep", "/app/trivy", 5*time.Second)
	if scanner != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("restricted native scanner = %v, %v", scanner, err)
	}
}

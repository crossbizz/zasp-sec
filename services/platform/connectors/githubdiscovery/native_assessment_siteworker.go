//go:build siteworker

package githubdiscovery

import (
	"context"
	"time"
)

// The restricted site worker carries the coverage contract only. Enrolled
// native engines run in the separate discovery worker.
type NativeScanner struct{}

func NewNativeScanner(string, string, time.Duration) (*NativeScanner, error) {
	return nil, ErrInvalid
}

func (*NativeScanner) scanRepository(context.Context, string, string, map[string]bool, bool) NativeAssessment {
	return *UnavailableNativeAssessment()
}

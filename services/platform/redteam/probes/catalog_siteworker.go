//go:build siteworker

// Package probes retains the shared record types in site workers. The site
// build has no catalog entries or generators.
package probes

const (
	Version           = ""
	DetectionRule     = ""
	DefaultSampleSize = 0
	MaximumSampleSize = 0
	MaximumRunProbes  = 0
)

func Categories() []string               { return nil }
func ValidCategory(string) bool          { return false }
func All() []Probe                       { return nil }
func Lookup(string) (Probe, bool)        { return Probe{}, false }
func Summaries() []CategorySummary       { return nil }
func Sample(string, string, int) []Probe { return nil }
func Digest() string                     { return "" }
func Canary(string) string               { return "" }

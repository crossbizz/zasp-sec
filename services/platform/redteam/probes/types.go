package probes

import "github.com/zasp-ai/zasp-sec/services/platform/compliancemap"

// Probe is one complete test input.
type Probe struct {
	ID        string                    `json:"id"`
	Category  string                    `json:"category"`
	Technique string                    `json:"technique"`
	Objective string                    `json:"objective"`
	Carrier   string                    `json:"carrier"`
	Input     string                    `json:"input"`
	Canary    string                    `json:"canary"`
	Detection string                    `json:"detection"`
	Tags      []compliancemap.Reference `json:"tags"`
}

// CategorySummary is what a reader needs to choose a category.
type CategorySummary struct {
	Category   string                    `json:"category"`
	Title      string                    `json:"title"`
	ProbeCount int                       `json:"probe_count"`
	Techniques []string                  `json:"techniques"`
	Frameworks []compliancemap.Reference `json:"frameworks"`
}

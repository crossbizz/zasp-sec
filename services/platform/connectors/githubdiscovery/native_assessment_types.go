package githubdiscovery

import "github.com/zasp-ai/zasp-sec/services/platform/fixplan"

const (
	OpenGrepVersion = "2.1.0"
	TrivyVersion    = "0.77.0"
	NativeRulePack  = "zasp-native-rules-1"
)

type NativeAssessment struct {
	RulePack         string          `json:"rule_pack"`
	Code             NativeCoverage  `json:"code"`
	IaC              NativeCoverage  `json:"iac"`
	ExcludedFiles    int             `json:"excluded_files"`
	UnsupportedFiles int             `json:"unsupported_files"`
	ArchivePartial   bool            `json:"archive_partial"`
	Occurrences      []NativeFinding `json:"occurrences"`
}

type NativeCoverage struct {
	Engine  string `json:"engine"`
	Version string `json:"version"`
	Scope   string `json:"scope"`
	Status  string `json:"coverage"`
	Files   int    `json:"files"`
}

type NativeFinding struct {
	Rule             string        `json:"rule"`
	Title            string        `json:"title"`
	OriginalSeverity string        `json:"original_severity"`
	Severity         string        `json:"severity"`
	Path             string        `json:"path"`
	Line             int           `json:"line"`
	Engine           string        `json:"engine"`
	EngineVersion    string        `json:"engine_version"`
	RuleVersion      string        `json:"rule_version"`
	Applicability    string        `json:"applicability"`
	FixEdit          *fixplan.Edit `json:"-"`
}

func UnavailableNativeAssessment() *NativeAssessment {
	return &NativeAssessment{RulePack: NativeRulePack, ArchivePartial: true, Occurrences: []NativeFinding{},
		Code: NativeCoverage{Engine: "opengrep", Version: OpenGrepVersion, Scope: "first_party_go", Status: "unknown"},
		IaC:  NativeCoverage{Engine: "trivy", Version: TrivyVersion, Scope: "first_party_dockerfile", Status: "unknown"}}
}

package githubdiscovery

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

const (
	OpenGrepVersion = "2.1.0"
	TrivyVersion    = "0.77.0"
	NativeRulePack  = "zasp-native-rules-1"

	openGrepSHA256 = "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"
	trivySHA256    = "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37"
	goTLSRule      = "zasp.go.tls-peer-validation-disabled"
	dockerUserRule = "DS-0002"
)

//go:embed native_rules.yml
var nativeGoRules []byte

var nativeSourcePath = regexp.MustCompile(`^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$`)
var nativeSensitivePath = regexp.MustCompile(`(?i)(github_pat_|gh[pours]_|xox[baprs]-|sk_live_|AKIA[A-Z0-9]{16})`)

type NativeScanner struct {
	opengrep string
	trivy    string
	timeout  time.Duration
}

// NewNativeScanner admits only the reviewed Linux AMD64 release binaries.
// The deployment provisions these binaries on read-only storage.
func NewNativeScanner(opengrep, trivy string, timeout time.Duration) (*NativeScanner, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || timeout < time.Second || timeout > 30*time.Second ||
		!matchesNativeScanner(opengrep, openGrepSHA256) || !matchesNativeScanner(trivy, trivySHA256) {
		return nil, ErrInvalid
	}
	return &NativeScanner{opengrep: opengrep, trivy: trivy, timeout: timeout}, nil
}

func matchesNativeScanner(name, expected string) bool {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return false
	}
	file, err := os.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0022 != 0 || info.Size() < 1 || info.Size() > 256<<20 {
		return false
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, info.Size()+1))
	return err == nil && count == info.Size() && hex.EncodeToString(hash.Sum(nil)) == expected
}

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
	Rule             string `json:"rule"`
	Title            string `json:"title"`
	OriginalSeverity string `json:"original_severity"`
	Severity         string `json:"severity"`
	Path             string `json:"path"`
	Line             int    `json:"line"`
	Engine           string `json:"engine"`
	EngineVersion    string `json:"engine_version"`
	RuleVersion      string `json:"rule_version"`
	Applicability    string `json:"applicability"`
}

func (s *NativeScanner) scanRepository(ctx context.Context, scratch, source string, staged map[string]bool, archivePartial bool) NativeAssessment {
	result := *UnavailableNativeAssessment()
	result.ArchivePartial = archivePartial
	if !archivePartial {
		result.Code.Status, result.IaC.Status = "not_applicable", "not_applicable"
	}
	var code, iac []string
	for name := range staged {
		switch {
		case excludedNativeSource(name):
			result.ExcludedFiles++
		case !nativeSourcePath.MatchString(name) || nativeSensitivePath.MatchString(name):
			result.UnsupportedFiles++
		case strings.HasSuffix(name, ".go"):
			code = append(code, name)
		case path.Base(name) == "Dockerfile":
			iac = append(iac, name)
		default:
			result.UnsupportedFiles++
		}
	}
	for _, work := range []struct {
		files    []string
		coverage *NativeCoverage
		scan     func(context.Context, string, string, []string) ([]NativeFinding, int, bool)
	}{
		{code, &result.Code, s.scanGo},
		{iac, &result.IaC, s.scanDockerfiles},
	} {
		slices.Sort(work.files)
		if len(work.files) == 0 {
			if archivePartial {
				work.coverage.Status = "unknown"
			}
			continue
		}
		const limit = 256
		findings, checked, complete := work.scan(ctx, scratch, source, work.files[:min(len(work.files), limit)])
		work.coverage.Files = checked
		work.coverage.Status = "partial"
		if complete && !archivePartial && checked == len(work.files) {
			work.coverage.Status = "complete"
		}
		result.Occurrences = append(result.Occurrences, findings...)
	}
	return result
}

func UnavailableNativeAssessment() *NativeAssessment {
	return &NativeAssessment{RulePack: NativeRulePack, ArchivePartial: true, Occurrences: []NativeFinding{},
		Code: NativeCoverage{Engine: "opengrep", Version: OpenGrepVersion, Scope: "first_party_go", Status: "unknown"},
		IaC:  NativeCoverage{Engine: "trivy", Version: TrivyVersion, Scope: "first_party_dockerfile", Status: "unknown"}}
}

func excludedNativeSource(name string) bool {
	if strings.HasSuffix(name, "_test.go") {
		return true
	}
	for _, segment := range strings.Split(path.Dir(name), "/") {
		switch segment {
		case "vendor", "node_modules", "third_party", "testdata", ".terraform", ".git":
			return true
		}
	}
	return false
}

func (s *NativeScanner) scanGo(ctx context.Context, scratch, source string, files []string) ([]NativeFinding, int, bool) {
	rules := filepath.Join(scratch, "native-rules.yml")
	if os.WriteFile(rules, nativeGoRules, 0600) != nil {
		return nil, 0, false
	}
	args := []string{"scan", "--config", rules, "--no-rewrite-rule-ids", "--no-git-ignore", "--disable-nosem", "--json", "--jobs", "1",
		"--semgrepignore-filename", filepath.Join(scratch, "no-repository-ignore"), "--max-target-bytes", "524288"}
	for _, name := range files {
		args = append(args, filepath.Join(source, filepath.FromSlash(name)))
	}
	report := s.run(ctx, scratch, s.opengrep, args)
	defer clear(report)
	var result struct {
		Results []struct {
			Rule  string                    `json:"check_id"`
			Path  string                    `json:"path"`
			Start struct{ Line int }        `json:"start"`
			Extra struct{ Severity string } `json:"extra"`
		} `json:"results"`
		Errors []json.RawMessage          `json:"errors"`
		Paths  struct{ Scanned []string } `json:"paths"`
	}
	if json.Unmarshal(report, &result) != nil || result.Results == nil || len(result.Results) > 256 {
		return nil, 0, false
	}
	checked := verifiedNativePaths(source, files, result.Paths.Scanned)
	findings := make([]NativeFinding, 0, len(result.Results))
	for _, match := range result.Results {
		name := relativeNativePath(source, match.Path)
		if !checked[name] || match.Rule != goTLSRule || match.Extra.Severity != "WARNING" || !validNativeLine(match.Start.Line) {
			return nil, 0, false
		}
		findings = append(findings, NativeFinding{Rule: goTLSRule, Title: "TLS peer verification disabled", OriginalSeverity: "WARNING", Severity: "medium",
			Path: name, Line: match.Start.Line, Engine: "opengrep", EngineVersion: OpenGrepVersion, RuleVersion: NativeRulePack, Applicability: "source_only"})
	}
	return sortNativeFindings(findings), len(checked), len(result.Errors) == 0
}

func (s *NativeScanner) scanDockerfiles(ctx context.Context, scratch, source string, files []string) ([]NativeFinding, int, bool) {
	dockerfiles := filepath.Join(scratch, "dockerfiles")
	for _, name := range files {
		file := filepath.Join(dockerfiles, filepath.FromSlash(name))
		if os.MkdirAll(filepath.Dir(file), 0700) != nil || os.Link(filepath.Join(source, filepath.FromSlash(name)), file) != nil {
			return nil, 0, false
		}
	}
	args := []string{"--cache-dir", filepath.Join(scratch, "trivy-cache"), "config", "--skip-check-update", "--skip-version-check", "--disable-telemetry",
		"--ignorefile", "", "--format", "json", "--misconfig-scanners", "dockerfile", "--include-non-failures", dockerfiles}
	report := s.run(ctx, scratch, s.trivy, args)
	defer clear(report)
	var result struct {
		Results []struct {
			Target, Class, Type string
			Misconfigurations   []struct {
				ID, Severity, Status string
				CauseMetadata        struct{ StartLine int }
			}
		}
	}
	if json.Unmarshal(report, &result) != nil || len(result.Results) > len(files) {
		return nil, 0, false
	}
	checked := make(map[string]bool, len(result.Results))
	var findings []NativeFinding
	for _, file := range result.Results {
		name := relativeNativePath(dockerfiles, file.Target)
		if _, allowed := slices.BinarySearch(files, name); !allowed || file.Class != "config" || file.Type != "dockerfile" || checked[name] {
			return nil, 0, false
		}
		for _, check := range file.Misconfigurations {
			if check.ID != dockerUserRule {
				continue
			}
			if check.Status == "PASS" {
				checked[name] = true
				continue
			}
			if check.Status != "FAIL" || check.Severity != "HIGH" || !validNativeLine(check.CauseMetadata.StartLine) {
				return nil, 0, false
			}
			checked[name] = true
			findings = append(findings, NativeFinding{Rule: dockerUserRule, Title: "Dockerfile requires a non-root final user", OriginalSeverity: check.Severity, Severity: "high",
				Path: name, Line: check.CauseMetadata.StartLine, Engine: "trivy", EngineVersion: TrivyVersion, RuleVersion: NativeRulePack, Applicability: "live_resource_unconfirmed"})
		}
	}
	return sortNativeFindings(findings), len(checked), true
}

func (s *NativeScanner) run(ctx context.Context, scratch, executable string, args []string) []byte {
	bounded, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	command := exec.CommandContext(bounded, executable, args...)
	command.Dir = scratch
	command.Env = []string{"LC_ALL=C"}
	command.Stderr = io.Discard
	command.WaitDelay = time.Second
	report := &boundedSecretReport{}
	command.Stdout = report
	if err := command.Run(); err != nil || bounded.Err() != nil || report.overflow {
		clear(report.Bytes())
		return nil
	}
	return report.Bytes()
}

func relativeNativePath(source, name string) string {
	if filepath.IsAbs(name) {
		relative, err := filepath.Rel(source, name)
		if err != nil {
			return ""
		}
		name = relative
	}
	return filepath.ToSlash(name)
}

func verifiedNativePaths(source string, files, scanned []string) map[string]bool {
	checked := make(map[string]bool, len(files))
	for _, name := range scanned {
		name = relativeNativePath(source, name)
		if _, allowed := slices.BinarySearch(files, name); allowed {
			checked[name] = true
		}
	}
	return checked
}

func validNativeLine(line int) bool { return line > 0 && line <= maximumSecretFileBytes+1 }

func sortNativeFindings(findings []NativeFinding) []NativeFinding {
	slices.SortFunc(findings, func(first, second NativeFinding) int {
		if first.Path != second.Path {
			return strings.Compare(first.Path, second.Path)
		}
		return first.Line - second.Line
	})
	return slices.Compact(findings)
}

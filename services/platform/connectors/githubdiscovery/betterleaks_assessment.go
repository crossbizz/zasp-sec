package githubdiscovery

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	BetterleaksVersion      = "v1.10.1"
	betterleaksModule       = "github.com/betterleaks/betterleaks"
	betterleaksFindingsExit = 42
	maximumSecretFileBytes  = 512 << 10
	maximumSecretReport     = 2 << 20
)

var betterleaksRuleID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)

type BetterleaksScanner struct {
	path    string
	timeout time.Duration
}

func NewBetterleaksScanner(executable string, timeout time.Duration) (*BetterleaksScanner, error) {
	if !filepath.IsAbs(executable) || timeout < 100*time.Millisecond || timeout > 30*time.Second {
		return nil, ErrInvalid
	}
	info, err := buildinfo.ReadFile(executable)
	if err != nil || info.Path != betterleaksModule || info.Main.Path != betterleaksModule || info.Main.Version != BetterleaksVersion {
		return nil, ErrProvider
	}
	return &BetterleaksScanner{path: executable, timeout: timeout}, nil
}

type SecretAssessmentSubject struct {
	Scope        domain.Scope
	RepositoryID int64
	Revision     string
	FilePath     string
}

type SecretOccurrence struct {
	RuleID         string `json:"ruleId"`
	Fingerprint    string `json:"fingerprint"`
	LocationDigest string `json:"locationDigest,omitempty"`
	Path           string `json:"path,omitempty"`
	Line           int    `json:"line,omitempty"`
}

type SecretAssessment struct {
	ScannerVersion string             `json:"scannerVersion"`
	SourceStatus   string             `json:"sourceStatus"`
	Rotation       string             `json:"rotation"`
	Coverage       string             `json:"coverage"`
	Occurrences    []SecretOccurrence `json:"occurrences"`
}

// ScanFile runs the pinned, offline scanner inside the already isolated,
// read-only assessment worker. Source and machine output stay in memory. The
// caller is responsible for checking job authority and discarding the input.
func (scanner *BetterleaksScanner) ScanFile(ctx context.Context, subject SecretAssessmentSubject, content, fingerprintKey []byte) (SecretAssessment, error) {
	if scanner == nil || ctx == nil || ctx.Err() != nil || subject.Scope.Validate() != nil || !validGitHubNumericID(subject.RepositoryID) ||
		!gitObjectSHA.MatchString(subject.Revision) || !validRepositoryPath(subject.FilePath) || len(content) > maximumSecretFileBytes || !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 || len(fingerprintKey) != 32 {
		return SecretAssessment{}, ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, scanner.timeout)
	defer cancel()
	// The scanner can discover an ignore file relative to the working
	// directory. Use a directory unrelated to the repository or server.
	directory, err := os.MkdirTemp("", "zasp-betterleaks-")
	if err != nil {
		return SecretAssessment{}, ErrProvider
	}
	defer os.RemoveAll(directory)
	report, detected, err := scanner.runReport(bounded, directory, bytes.NewReader(content), "stdin")
	defer clear(report)
	if err != nil {
		return SecretAssessment{}, err
	}
	result, err := normalizeSecretReport(subject, report, fingerprintKey)
	if err != nil || (len(result.Occurrences) != 0) != detected {
		return SecretAssessment{}, ErrProvider
	}
	return result, nil
}

func (scanner *BetterleaksScanner) scanRepository(ctx context.Context, run SelectedRepositoryAssessment, key []byte, scratch, source string, staged map[string]bool, partial bool) (SecretAssessment, error) {
	if scanner == nil || ctx.Err() != nil || !run.valid() || len(key) != 32 {
		return SecretAssessment{}, ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, scanner.timeout)
	defer cancel()
	report, detected, err := scanner.runReport(bounded, scratch, nil, "dir", source)
	defer clear(report)
	if err != nil {
		return SecretAssessment{}, err
	}
	subject := SecretAssessmentSubject{Scope: run.Scope, RepositoryID: run.RepositoryID, Revision: run.Revision}
	result, err := normalizeSecretLocations(subject, report, key, func(value string) (string, bool) {
		if !filepath.IsAbs(value) {
			value = filepath.Join(scratch, value)
		}
		location, err := filepath.Rel(source, value)
		location = filepath.ToSlash(location)
		return location, err == nil && staged[location]
	})
	if err != nil || (len(result.Occurrences) != 0) != detected {
		return SecretAssessment{}, ErrProvider
	}
	if result.SourceStatus == "no_match_in_file" {
		result.SourceStatus = "no_match_in_repository"
	}
	if partial {
		result.Coverage = "partial"
		if result.SourceStatus == "no_match_in_repository" {
			result.SourceStatus = "no_match_in_supported_files"
		}
	}
	return result, nil
}

func (scanner *BetterleaksScanner) runReport(ctx context.Context, directory string, input io.Reader, arguments ...string) ([]byte, bool, error) {
	flags := []string{"--report-format=json", "--report-path=-", "--log-level=error", "--no-banner", "--no-color", "--validation=false", "--ignore-gitleaks-allow", "--max-archive-depth=0", "--max-decode-depth=0", "--exit-code=42"}
	command := exec.CommandContext(ctx, scanner.path, append(arguments, flags...)...)
	command.Dir = directory
	command.Env = []string{"LC_ALL=C"}
	command.Stdin, command.Stderr = input, io.Discard
	command.WaitDelay = time.Second
	report := &boundedSecretReport{}
	command.Stdout = report
	var exit *exec.ExitError
	err := command.Run()
	if ctx.Err() != nil || report.overflow || err != nil && (!errors.As(err, &exit) || exit.ExitCode() != betterleaksFindingsExit) {
		clear(report.Bytes())
		return nil, false, ErrProvider
	}
	return report.Bytes(), exit != nil, nil
}

type boundedSecretReport struct {
	bytes.Buffer
	overflow bool
}

func (report *boundedSecretReport) Write(p []byte) (int, error) {
	if len(p) > maximumSecretReport-report.Len() {
		report.overflow = true
		return 0, ErrProvider
	}
	return report.Buffer.Write(p)
}

func normalizeSecretReport(subject SecretAssessmentSubject, report, fingerprintKey []byte) (SecretAssessment, error) {
	return normalizeSecretLocations(subject, report, fingerprintKey, func(string) (string, bool) { return subject.FilePath, true })
}

func normalizeSecretLocations(subject SecretAssessmentSubject, report, fingerprintKey []byte, locate func(string) (string, bool)) (SecretAssessment, error) {
	var raw []struct {
		RuleID    string `json:"RuleID"`
		StartLine int    `json:"StartLine"`
		Secret    string `json:"Secret"`
		File      string `json:"File"`
	}
	if len(report) > maximumSecretReport || json.Unmarshal(report, &raw) != nil || raw == nil || len(raw) > 5000 {
		return SecretAssessment{}, ErrProvider
	}
	result := SecretAssessment{ScannerVersion: BetterleaksVersion, SourceStatus: "no_match_in_file", Rotation: "unverified", Coverage: "complete", Occurrences: make([]SecretOccurrence, 0, len(raw))}
	seen := make(map[SecretOccurrence]bool, len(raw))
	for _, finding := range raw {
		if !betterleaksRuleID.MatchString(finding.RuleID) || finding.StartLine < 1 || finding.StartLine > maximumSecretFileBytes+1 || len(finding.Secret) < 1 || len(finding.Secret) > 4096 || strings.Contains(finding.RuleID, finding.Secret) {
			return SecretAssessment{}, ErrProvider
		}
		mac := hmac.New(sha256.New, fingerprintKey)
		identity, _ := json.Marshal([]string{
			subject.Scope.OrganizationID().String(), subject.Scope.WorkspaceID().String(), subject.Scope.EnvironmentID().String(), strconv.FormatInt(subject.RepositoryID, 10), finding.RuleID, finding.Secret,
		})
		mac.Write(identity)
		clear(identity)
		occurrence := SecretOccurrence{RuleID: finding.RuleID, Fingerprint: hex.EncodeToString(mac.Sum(nil))}
		location, locationPermitted := locate(finding.File)
		if locationPermitted {
			digest := sha256.Sum256([]byte(location))
			occurrence.LocationDigest = hex.EncodeToString(digest[:])
		}
		for _, sensitive := range raw {
			if strings.Contains(location, sensitive.Secret) {
				locationPermitted = false
				break
			}
		}
		if locationPermitted {
			occurrence.Path, occurrence.Line = location, finding.StartLine
		}
		if !seen[occurrence] {
			seen[occurrence] = true
			result.Occurrences = append(result.Occurrences, occurrence)
		}
	}
	if len(result.Occurrences) > 0 {
		result.SourceStatus = "detected"
	}
	slices.SortFunc(result.Occurrences, func(a, b SecretOccurrence) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})
	return result, nil
}

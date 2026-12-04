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
	RuleID      string `json:"ruleId"`
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path,omitempty"`
	Line        int    `json:"line,omitempty"`
}

type SecretAssessment struct {
	ScannerVersion string             `json:"scannerVersion"`
	SourceStatus   string             `json:"sourceStatus"`
	Rotation       string             `json:"rotation"`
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
	command := exec.CommandContext(bounded, scanner.path, "stdin", "--report-format=json", "--report-path=-", "--log-level=error", "--no-banner", "--no-color", "--validation=false", "--ignore-gitleaks-allow", "--max-archive-depth=0", "--max-decode-depth=0", "--exit-code=42")
	command.Dir = directory
	command.Env = []string{"LC_ALL=C"}
	command.Stdin = bytes.NewReader(content)
	command.Stderr = io.Discard
	command.WaitDelay = time.Second
	report := &boundedSecretReport{}
	command.Stdout = report
	defer func() { clear(report.Bytes()) }()
	var exit *exec.ExitError
	err = command.Run()
	if bounded.Err() != nil || report.overflow || err != nil && (!errors.As(err, &exit) || exit.ExitCode() != betterleaksFindingsExit) {
		return SecretAssessment{}, ErrProvider
	}
	result, err := normalizeSecretReport(subject, report.Bytes(), fingerprintKey)
	if err != nil || (len(result.Occurrences) != 0) != (exit != nil) {
		return SecretAssessment{}, ErrProvider
	}
	return result, nil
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
	var raw []struct {
		RuleID    string `json:"RuleID"`
		StartLine int    `json:"StartLine"`
		Secret    string `json:"Secret"`
	}
	if len(report) > maximumSecretReport || json.Unmarshal(report, &raw) != nil || raw == nil || len(raw) > 5000 {
		return SecretAssessment{}, ErrProvider
	}
	result := SecretAssessment{ScannerVersion: BetterleaksVersion, SourceStatus: "no_match_in_file", Rotation: "unverified", Occurrences: make([]SecretOccurrence, 0, len(raw))}
	seen := make(map[SecretOccurrence]bool, len(raw))
	locationPermitted := true
	for _, finding := range raw {
		if strings.Contains(subject.FilePath, finding.Secret) {
			locationPermitted = false
			break
		}
	}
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
		if locationPermitted {
			occurrence.Path, occurrence.Line = subject.FilePath, finding.StartLine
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
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})
	return result, nil
}

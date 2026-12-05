package assessmentreport

import (
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

var reportPath = regexp.MustCompile(`^[a-zA-Z0-9._@+ -]+(/[a-zA-Z0-9._@+ -]+)*$`)
var sarifGUID = regexp.MustCompile(`^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)

type sarifResult struct {
	RuleID    string `json:"ruleId"`
	Level     string `json:"level"`
	GUID      string `json:"guid"`
	Locations []struct {
		Physical struct {
			Artifact struct {
				URI    string `json:"uri"`
				BaseID string `json:"uriBaseId"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
}

func (report *Report) normalizeSARIF(raw []byte) error {
	var document struct {
		Version string `json:"version"`
		Runs    []struct {
			Results     []sarifResult `json:"results"`
			Invocations []struct {
				Succeeded bool `json:"executionSuccessful"`
			} `json:"invocations"`
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID      string `json:"id"`
						Default struct {
							Level string `json:"level"`
						} `json:"defaultConfiguration"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if json.Unmarshal(raw, &document) != nil || len(document.Runs) == 0 || len(document.Runs) > 100 {
		return ErrInvalid
	}
	if document.Version != "2.1.0" {
		return ErrUnsupported
	}
	report.Version = document.Version
	budget := maxEntries
	seen := make(map[string]struct{})
	for _, run := range document.Runs {
		if strings.TrimSpace(run.Tool.Driver.Name) == "" {
			return ErrInvalid
		}
		if run.Results == nil {
			report.Coverage = "partial"
		}
		if len(run.Results)+len(run.Tool.Driver.Rules) > budget {
			return ErrInvalid
		}
		budget -= len(run.Results) + len(run.Tool.Driver.Rules)
		for _, invocation := range run.Invocations {
			if !invocation.Succeeded {
				report.Coverage = "partial"
			}
		}
		levels := make(map[string]string, len(run.Tool.Driver.Rules))
		for _, rule := range run.Tool.Driver.Rules {
			if _, duplicate := levels[rule.ID]; duplicate {
				return ErrInvalid
			}
			levels[rule.ID] = rule.Default.Level
		}
		for _, result := range run.Results {
			if len(result.Locations) > budget {
				return ErrInvalid
			}
			budget -= len(result.Locations)
			finding, complete := result.normalize(levels[result.RuleID])
			if !complete {
				report.Coverage = "partial"
			}
			if finding.RuleID == "" {
				continue
			}
			identity, _ := json.Marshal(struct {
				Run     string
				Driver  string
				Finding Finding
			}{report.ReplayKey, run.Tool.Driver.Name, finding})
			finding.ObservationID = digest(identity)
			if _, duplicate := seen[finding.ObservationID]; !duplicate {
				report.Findings = append(report.Findings, finding)
				seen[finding.ObservationID] = struct{}{}
			}
		}
	}
	return nil
}

func (result sarifResult) normalize(defaultLevel string) (Finding, bool) {
	if !tokenPattern.MatchString(result.RuleID) {
		return Finding{}, false
	}
	level := result.Level
	if level == "" {
		level = defaultLevel
	}
	if level == "" {
		level = "warning"
	}
	switch level {
	case "none", "note", "warning", "error":
	default:
		return Finding{}, false
	}
	finding := Finding{RuleID: result.RuleID, OriginalLevel: level, Locations: []Location{}}
	if sarifGUID.MatchString(result.GUID) {
		finding.UpstreamID = strings.ToLower(result.GUID)
	}
	complete := len(result.Locations) > 0
	seen := make(map[Location]struct{}, len(result.Locations))
	for _, location := range result.Locations {
		physical := location.Physical
		name, err := url.PathUnescape(physical.Artifact.URI)
		if err != nil || physical.Artifact.BaseID != "" ||
			!validRelativePath(name) || physical.Region.StartLine < 0 {
			complete = false
			continue
		}
		item := Location{Path: name, Line: physical.Region.StartLine}
		if _, duplicate := seen[item]; !duplicate {
			finding.Locations = append(finding.Locations, item)
			seen[item] = struct{}{}
		}
	}
	slices.SortFunc(finding.Locations, func(a, b Location) int {
		if byPath := strings.Compare(a.Path, b.Path); byPath != 0 {
			return byPath
		}
		return a.Line - b.Line
	})
	return finding, complete
}

func validRelativePath(name string) bool {
	return len(name) <= 512 && reportPath.MatchString(name) && path.Clean(name) == name &&
		name != "." && name != ".." && !strings.HasPrefix(name, "../")
}

package assessmentreport

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var (
	npmName    = regexp.MustCompile(`^(@[a-z0-9_.-]+/)?[a-z0-9_.-]+$`)
	npmVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9a-zA-Z.-]+)?(\+[0-9a-zA-Z.-]+)?$`)
)

type cycloneComponent struct {
	Type       string             `json:"type"`
	PURL       string             `json:"purl"`
	Components []cycloneComponent `json:"components"`
}

func (report *Report) normalizeCycloneDX(raw []byte) error {
	var document struct {
		Format       string             `json:"bomFormat"`
		Version      string             `json:"specVersion"`
		Components   []cycloneComponent `json:"components"`
		Compositions []struct {
			Aggregate string `json:"aggregate"`
		} `json:"compositions"`
	}
	if json.Unmarshal(raw, &document) != nil || document.Format != "CycloneDX" {
		return ErrInvalid
	}
	if document.Version != "1.5" && document.Version != "1.6" {
		return ErrUnsupported
	}
	report.Version = document.Version
	for _, composition := range document.Compositions {
		if composition.Aggregate != "complete" {
			report.Coverage = "partial"
		}
	}
	if document.Components == nil {
		report.Coverage = "partial"
		return nil
	}
	seen := make(map[Package]struct{})
	budget := maxEntries
	if err := report.collectPackages(document.Components, 0, seen, &budget); err != nil {
		return err
	}
	for item := range seen {
		report.NPMPackages = append(report.NPMPackages, item)
	}
	slices.SortFunc(report.NPMPackages, func(a, b Package) int {
		if byName := strings.Compare(a.Name, b.Name); byName != 0 {
			return byName
		}
		return strings.Compare(a.Version, b.Version)
	})
	return nil
}

func (report *Report) collectPackages(components []cycloneComponent, depth int, seen map[Package]struct{}, budget *int) error {
	pending := len(components)
	if depth > 32 || pending > *budget {
		return ErrInvalid
	}
	*budget -= pending
	for _, component := range components {
		if strings.HasPrefix(component.PURL, "pkg:npm/") {
			if item, ok := parseNPM(component.PURL); ok {
				seen[item] = struct{}{}
			} else {
				report.Coverage = "partial"
			}
		} else if component.PURL == "" && (component.Type == "library" || component.Type == "framework" || component.Type == "") {
			report.Coverage = "partial"
		}
		if len(component.Components) > 0 {
			if err := report.collectPackages(component.Components, depth+1, seen, budget); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseNPM(purl string) (Package, bool) {
	marker := strings.LastIndexByte(purl, '@')
	if len(purl) > 512 || marker <= len("pkg:npm/") || strings.ContainsAny(purl, "?#") {
		return Package{}, false
	}
	name, nameErr := url.PathUnescape(purl[len("pkg:npm/"):marker])
	version, versionErr := url.PathUnescape(purl[marker+1:])
	if nameErr != nil || versionErr != nil || len(name) > 214 || len(version) > 128 ||
		!npmName.MatchString(name) || !npmVersion.MatchString(version) {
		return Package{}, false
	}
	return Package{Ecosystem: "npm", Name: name, Version: version}, true
}

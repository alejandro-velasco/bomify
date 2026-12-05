package posture

import (
	"cmp"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/package-url/packageurl-go"

	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/sliceutil"
)

// FindingStatus is how the rule that applies to a package judges one of
// its findings.
type FindingStatus int

const (
	// Failing is a finding that fails the rule.
	Failing FindingStatus = iota
	// Exempted is one that VEX exempts.
	Exempted
	// BelowThreshold is one the rule's threshold doesn't reach.
	BelowThreshold
	// NotJudged is one in a package no rule can fail.
	NotJudged
)

// FindingStatuses are every FindingStatus, in the order a page lists them.
var FindingStatuses = []FindingStatus{Failing, Exempted, BelowThreshold, NotJudged}

var findingStatusNames = map[FindingStatus]string{
	Failing:        "Failing",
	Exempted:       "Exempted by VEX",
	BelowThreshold: "Below threshold",
	NotJudged:      "Not judged",
}

var findingStatusKeys = map[FindingStatus]string{
	Failing:        "failing",
	Exempted:       "exempted",
	BelowThreshold: "below",
	NotJudged:      "unjudged",
}

// String returns how a page names s.
func (s FindingStatus) String() string {
	return findingStatusNames[s]
}

// Key returns s's name in a page's address, such as "failing".
func (s FindingStatus) Key() string {
	return findingStatusKeys[s]
}

// Detail is one vulnerability one scanner reports in one package inside
// one of a package's components, as the rule that applies judges it.
type Detail struct {
	ID       string
	Severity security.Severity
	Scanner  string
	// Component is the package's component the report is of, by name, and
	// ComponentPurl its purl.
	Component     string
	ComponentPurl string
	// Package is the affected package inside the component, as
	// "<name>@<version>", or the component itself for one the scanner
	// doesn't unpack, and PackageType its purl type, such as "deb", or ""
	// if it has none.
	Package     string
	PackageType string
	// Recommendation is the scanner's advice, such as the version that
	// fixes it, or "".
	Recommendation string
	Status         FindingStatus
	// Statement is the VEX statement exempting it, if it's Exempted.
	Statement *security.SourcedStatement
}

// findingKey identifies a finding as a Gate does: by the scanned
// component's purl and the vulnerability's ID.
type findingKey struct {
	purl string
	id   string
}

// details lists every vulnerability in reports, one per affected package
// and scanner, most severe first, judged as all (every vulnerability, at
// any severity) and judged (the rule's own evaluation, if canFail) say.
func details(reports []security.ComponentReport, all, judged security.Evaluation, canFail bool) []Detail {
	exempted := map[findingKey]*security.SourcedStatement{}
	for index := range all.Suppressed {
		suppressed := &all.Suppressed[index]
		key := findingKey{
			purl: suppressed.Purl,
			id:   suppressed.ID,
		}
		exempted[key] = &suppressed.Statement
	}
	failing := map[findingKey]bool{}
	for _, finding := range judged.Findings {
		key := findingKey{
			purl: finding.Purl,
			id:   finding.ID,
		}
		failing[key] = true
	}

	var listed []Detail
	for _, report := range reports {
		if report.Report == nil {
			continue
		}
		packages := packagesOf(report)
		for _, vulnerability := range sliceutil.Deref(report.Report.Vulnerabilities) {
			key := findingKey{
				purl: report.Component.PackageURL,
				id:   vulnerability.ID,
			}
			statement := exempted[key]
			status := judge(statement != nil, failing[key], canFail)
			severity := security.SeverityOf(vulnerability)
			for _, affected := range affectedPackages(vulnerability, report.Component, packages) {
				detail := Detail{
					ID:             vulnerability.ID,
					Severity:       severity,
					Scanner:        report.Scanner,
					Component:      report.Component.Name,
					ComponentPurl:  report.Component.PackageURL,
					Package:        affected.name,
					PackageType:    affected.purlType,
					Recommendation: vulnerability.Recommendation,
					Status:         status,
					Statement:      statement,
				}
				listed = append(listed, detail)
			}
		}
	}
	slices.SortStableFunc(listed, func(a, b Detail) int {
		return cmp.Or(
			cmp.Compare(b.Severity, a.Severity),
			cmp.Compare(a.Status, b.Status),
			cmp.Compare(a.Component, b.Component),
			cmp.Compare(a.ID, b.ID),
			cmp.Compare(a.Package, b.Package),
		)
	})
	return listed
}

// judge decides a finding's status.
func judge(exempted, failing, canFail bool) FindingStatus {
	if exempted {
		return Exempted
	}
	if !canFail {
		return NotJudged
	}
	if failing {
		return Failing
	}
	return BelowThreshold
}

// affected is a package a vulnerability affects.
type affected struct {
	name     string
	purlType string
}

// packagesOf indexes the packages a report unpacked its component into,
// by bom-ref.
func packagesOf(report security.ComponentReport) map[string]affected {
	packages := map[string]affected{}
	for _, component := range sliceutil.Deref(report.Report.Components) {
		name := component.Name
		if component.Version != "" {
			name += "@" + component.Version
		}
		entry := affected{
			name:     name,
			purlType: purlType(component.PackageURL),
		}
		packages[component.BOMRef] = entry
	}
	return packages
}

// affectedPackages are the packages vulnerability affects: those of
// packages its affects name, or the component itself, for one the
// scanner didn't unpack.
func affectedPackages(vulnerability cdx.Vulnerability, component cdx.Component, packages map[string]affected) []affected {
	itself := affected{
		name:     component.Name,
		purlType: purlType(component.PackageURL),
	}
	if component.Version != "" {
		itself.name += "@" + component.Version
	}
	var found []affected
	for _, affects := range sliceutil.Deref(vulnerability.Affects) {
		if entry, ok := packages[affects.Ref]; ok {
			found = append(found, entry)
			continue
		}
		found = append(found, itself)
	}
	if len(found) == 0 {
		found = append(found, itself)
	}
	return slices.CompactFunc(found, func(a, b affected) bool { return a == b })
}

// purlType is purl's type, or "" if it doesn't parse.
func purlType(purl string) string {
	parsed, err := packageurl.FromString(purl)
	if err != nil {
		return ""
	}
	return parsed.Type
}

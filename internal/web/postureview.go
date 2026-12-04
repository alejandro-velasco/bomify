package web

import (
	"strings"

	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/posture"
)

// postureView is a package's posture, as its page shows it.
type postureView struct {
	Status string
	// Class is the status badge's CSS class: pass, fail, or none.
	Class string
	// Rule says which scan policy rule applies, and what fails it.
	Rule string
	VEX  []string
	// Reason says why there are no reports to judge.
	Reason string
	// Scan says which scanners made the published scan, and when.
	Scan            string
	Severities      []posture.SeverityCount
	SuppressedTotal int
	Findings        []findingRow
	Suppressed      []suppressedRow
	Unscanned       []string
}

// findingRow is a vulnerability, as the page lists it.
type findingRow struct {
	ID        string
	Severity  string
	Component string
	// URL is the vulnerability's OSV page, or "" for an ID OSV doesn't
	// know.
	URL string
}

// suppressedRow is a vulnerability VEX exempted, and the statement that
// did.
type suppressedRow struct {
	findingRow
	Status        string
	Justification string
	Source        string
}

// osvPrefixes are the ID prefixes of the databases OSV aggregates, whose
// IDs it has a page for.
var osvPrefixes = []string{"CVE-", "GHSA-", "GO-", "PYSEC-", "RUSTSEC-", "OSV-", "GSD-", "DLA-", "DSA-", "USN-", "ALSA-", "RHSA-", "BIT-"}

// newPostureView describes judged for pkg's page.
func newPostureView(judged *posture.Posture, pkg *catalog.Package) *postureView {
	names := map[string]string{}
	for _, component := range pkg.Components {
		name := component.Name
		if component.Platform != "" {
			name += " (" + component.Platform + ")"
		}
		names[component.Purl] = name
	}

	view := &postureView{
		Status:          judged.Status.String(),
		Class:           statusClass(judged.Status),
		Rule:            ruleSummary(judged),
		VEX:             judged.Rule.VEX,
		Reason:          judged.Reason,
		Scan:            scanSummary(judged),
		Severities:      judged.Severities,
		SuppressedTotal: judged.SuppressedTotal,
	}
	for _, finding := range judged.Findings {
		row := newFindingRow(finding, names)
		view.Findings = append(view.Findings, row)
	}
	for _, suppressed := range judged.Suppressed {
		finding := newFindingRow(suppressed.Finding, names)
		row := suppressedRow{
			findingRow:    finding,
			Status:        string(suppressed.Statement.Status),
			Justification: string(suppressed.Statement.Justification),
			Source:        suppressed.Statement.Source,
		}
		view.Suppressed = append(view.Suppressed, row)
	}
	for _, component := range judged.Unscanned {
		name := names[component.PackageURL]
		if name == "" {
			name = component.Name
		}
		view.Unscanned = append(view.Unscanned, name)
	}
	return view
}

// newFindingRow describes finding, naming its component from names, by
// purl.
func newFindingRow(finding security.Finding, names map[string]string) findingRow {
	component := names[finding.Purl]
	if component == "" {
		component = finding.Purl
	}
	row := findingRow{
		ID:        finding.ID,
		Severity:  finding.Severity.String(),
		Component: component,
		URL:       osvURL(finding.ID),
	}
	return row
}

// osvURL is id's page on osv.dev, or "" if OSV doesn't know its kind.
func osvURL(id string) string {
	for _, prefix := range osvPrefixes {
		if strings.HasPrefix(id, prefix) {
			return "https://osv.dev/vulnerability/" + id
		}
	}
	return ""
}

// statusClass is status's badge class.
func statusClass(status posture.Status) string {
	if status == posture.Pass {
		return "pass"
	}
	if status == posture.Fail {
		return "fail"
	}
	return "none"
}

// ruleSummary says which scan policy rule applies to the package, and
// what fails it.
func ruleSummary(judged *posture.Posture) string {
	if !judged.Matched {
		return "No scan policy rule applies to this package, so nothing fails it."
	}
	rule := "The scan policy rule matching every package"
	if judged.Rule.Match != "" {
		rule = "The scan policy rule for " + judged.Rule.Match
	}
	var conditions []string
	if judged.FailOn != security.SeverityNone {
		conditions = append(conditions, "any vulnerability of "+judged.FailOn.String()+" severity or above")
	}
	if judged.FailOnUnscanned {
		conditions = append(conditions, "any component the scan has no report of")
	}
	if len(conditions) == 0 {
		return rule + " has no failing condition, so nothing fails it."
	}
	return rule + " fails it on " + strings.Join(conditions, ", or on ") + "."
}

// scanSummary says which scanners made the published scan, and when, or
// "" if there's none.
func scanSummary(judged *posture.Posture) string {
	if judged.Referrer == "" {
		return ""
	}
	summary := "Published scan"
	if len(judged.Scanners) > 0 {
		summary += " by " + strings.Join(judged.Scanners, ", ")
	}
	if !judged.ScannedAt.IsZero() {
		summary += ", made " + formatCreated(judged.ScannedAt)
	}
	return summary + "."
}

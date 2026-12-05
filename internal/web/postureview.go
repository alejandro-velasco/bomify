package web

import (
	"net/url"
	"strings"

	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/posture"
)

// postureView is a package's posture, as its page sums it up: the
// findings themselves are on its findings page.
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
	Scan string
	// Severities count the vulnerabilities found at each severity, most
	// severe first, Failing those that fail the rule somewhere, Exempted
	// those VEX exempts somewhere, and Total all of them: as the findings
	// page counts them, each vulnerability once, however many components
	// it's in, so each count matches the list it links to.
	Severities []posture.SeverityCount
	Failing    int
	Exempted   int
	Total      int
	// Unscanned are the components the scan has no report of.
	Unscanned []string
	// FindingsURL is the package's findings page, and FailingURL and
	// ExemptedURL it filtered to those.
	FindingsURL string
	FailingURL  string
	ExemptedURL string
}

// osvPrefixes are the ID prefixes of the databases OSV aggregates, whose
// IDs it has a page for.
var osvPrefixes = []string{"CVE-", "GHSA-", "GO-", "PYSEC-", "RUSTSEC-", "OSV-", "GSD-", "DLA-", "DSA-", "USN-", "ALSA-", "RHSA-", "BIT-"}

// newPostureView sums judged up for pkg's page.
func newPostureView(judged *posture.Posture, pkg *catalog.Package) *postureView {
	names := componentNames(pkg)
	findings := findingsURL(pkg)
	view := &postureView{
		Status:      judged.Status.String(),
		Class:       statusClass(judged.Status),
		Rule:        ruleSummary(judged),
		VEX:         judged.Rule.VEX,
		Reason:      judged.Reason,
		Scan:        scanSummary(judged),
		Severities:  countSeverities(judged.Details),
		Total:       distinctVulnerabilities(judged.Details),
		FindingsURL: findings,
		FailingURL:  findings + "?status=" + posture.Failing.Key(),
		ExemptedURL: findings + "?status=" + posture.Exempted.Key(),
	}
	statuses := vulnerabilitiesBy(judged.Details, func(detail posture.Detail) string { return detail.Status.Key() })
	view.Failing = statuses[posture.Failing.Key()]
	view.Exempted = statuses[posture.Exempted.Key()]
	for _, component := range judged.Unscanned {
		name := names[component.PackageURL]
		if name == "" {
			name = component.Name
		}
		view.Unscanned = append(view.Unscanned, name)
	}
	return view
}

// countSeverities counts the vulnerabilities in details found at each
// severity, most severe first, leaving out severities none has.
func countSeverities(details []posture.Detail) []posture.SeverityCount {
	counts := vulnerabilitiesBy(details, func(detail posture.Detail) string { return detail.Severity.String() })
	var counted []posture.SeverityCount
	for _, severity := range severityOrder {
		count := counts[severity.String()]
		if count == 0 {
			continue
		}
		entry := posture.SeverityCount{
			Severity: severity,
			Count:    count,
		}
		counted = append(counted, entry)
	}
	return counted
}

// findingsURL is pkg's findings page.
func findingsURL(pkg *catalog.Package) string {
	return "/findings/" + pkg.Ref()
}

// componentNames names each of pkg's components, by purl, with its
// platform where it has one.
func componentNames(pkg *catalog.Package) map[string]string {
	names := map[string]string{}
	for _, component := range pkg.Components {
		name := component.Name
		if component.Platform != "" {
			name += " (" + component.Platform + ")"
		}
		names[component.Purl] = name
	}
	return names
}

// osvURL is id's page on osv.dev, or "" if OSV doesn't know its kind.
func osvURL(id string) string {
	for _, prefix := range osvPrefixes {
		if strings.HasPrefix(id, prefix) {
			return "https://osv.dev/vulnerability/" + url.PathEscape(id)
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

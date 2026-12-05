package web

import (
	"cmp"
	"slices"
	"strings"

	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/web/posture"
)

// statusRank orders finding statuses worst first, to say how a
// vulnerability found in several components stands: failing in any one
// fails it, and only one exempted everywhere is exempted.
var statusRank = map[posture.FindingStatus]int{
	posture.Failing:        0,
	posture.BelowThreshold: 1,
	posture.NotJudged:      2,
	posture.Exempted:       3,
}

// fixPrefixes are how a scanner's recommendation starts when it offers a
// fix, such as grype's "Upgrade to version(s) 1.2.3." or "Fixed; no
// specific version reported.". Anything else, such as grype's note that
// a fix won't come, offers none.
var fixPrefixes = []string{"upgrade", "update", "fixed"}

// vulnerabilityRow is one vulnerability, as a findings page lists it:
// with every component it's found in, and the packages there.
type vulnerabilityRow struct {
	ID       string
	URL      string
	Severity string
	Status   string
	// StatusClass is the status badge's CSS class.
	StatusClass string
	Components  []affectedComponent
	// Fixes are the fixes the scanners offer, or none.
	Fixes []string
	Tools []string
}

// affectedComponent is one component a vulnerability is found in.
type affectedComponent struct {
	Name     string
	Packages []string
	// Exempted is whether VEX exempts it here, by Statement, from Source.
	Exempted  bool
	Statement string
	Source    string
}

// groupFindings groups details by vulnerability, most severe first, then
// worst status first.
func groupFindings(details []posture.Detail, names map[string]string) []vulnerabilityRow {
	type group struct {
		id         string
		severity   security.Severity
		status     posture.FindingStatus
		components map[string]*affectedComponent
		fixes      []string
		tools      []string
	}
	groups := map[string]*group{}
	var order []string
	for _, detail := range details {
		found, ok := groups[detail.ID]
		if !ok {
			found = &group{
				id:         detail.ID,
				severity:   detail.Severity,
				status:     detail.Status,
				components: map[string]*affectedComponent{},
			}
			groups[detail.ID] = found
			order = append(order, detail.ID)
		}
		found.severity = max(found.severity, detail.Severity)
		if statusRank[detail.Status] < statusRank[found.status] {
			found.status = detail.Status
		}
		if fix := fixAdvice(detail.Recommendation); fix != "" && !slices.Contains(found.fixes, fix) {
			found.fixes = append(found.fixes, fix)
		}
		if !slices.Contains(found.tools, detail.Scanner) {
			found.tools = append(found.tools, detail.Scanner)
		}
		component, ok := found.components[detail.ComponentPurl]
		if !ok {
			name := names[detail.ComponentPurl]
			if name == "" {
				name = detail.Component
			}
			component = &affectedComponent{
				Name: name,
			}
			found.components[detail.ComponentPurl] = component
		}
		affected := detail.Package
		if detail.PackageType != "" {
			affected += " (" + detail.PackageType + ")"
		}
		if !slices.Contains(component.Packages, affected) {
			component.Packages = append(component.Packages, affected)
		}
		if detail.Status == posture.Exempted && detail.Statement != nil {
			component.Exempted = true
			component.Statement = statementSummary(detail.Statement)
			component.Source = detail.Statement.Source
		}
	}

	rows := make([]vulnerabilityRow, 0, len(order))
	for _, id := range order {
		found := groups[id]
		components := make([]affectedComponent, 0, len(found.components))
		for _, component := range found.components {
			slices.Sort(component.Packages)
			components = append(components, *component)
		}
		slices.SortFunc(components, func(a, b affectedComponent) int { return cmp.Compare(a.Name, b.Name) })
		slices.Sort(found.tools)
		row := vulnerabilityRow{
			ID:          found.id,
			URL:         osvURL(found.id),
			Severity:    found.severity.String(),
			Status:      found.status.String(),
			StatusClass: findingStatusClass(found.status),
			Components:  components,
			Fixes:       found.fixes,
			Tools:       found.tools,
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b vulnerabilityRow) int {
		return cmp.Or(
			cmp.Compare(severityRank(b.Severity), severityRank(a.Severity)),
			cmp.Compare(rankOf(a.Status), rankOf(b.Status)),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return rows
}

// fixAdvice is recommendation if it offers a fix, or "".
func fixAdvice(recommendation string) string {
	lower := strings.ToLower(strings.TrimSpace(recommendation))
	for _, prefix := range fixPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return recommendation
		}
	}
	return ""
}

// statementSummary says what a VEX statement says: its status, and why.
func statementSummary(statement *security.SourcedStatement) string {
	summary := string(statement.Status)
	if statement.Justification != "" {
		summary += ": " + string(statement.Justification)
	}
	return summary
}

// severityRank orders a severity's name as its Severity does.
func severityRank(name string) security.Severity {
	severity, err := security.ParseSeverity(name)
	if err != nil {
		return security.SeverityNone
	}
	return severity
}

// rankOf is a status's rank, by its name.
func rankOf(name string) int {
	for status, rank := range statusRank {
		if status.String() == name {
			return rank
		}
	}
	return len(statusRank)
}

// vulnerabilitiesBy counts, for each value key gives a detail, how many
// vulnerabilities have a detail with it, counting each vulnerability once
// per value, as the vulnerabilities a filter to it lists.
func vulnerabilitiesBy(details []posture.Detail, key func(posture.Detail) string) map[string]int {
	seen := map[string]map[string]bool{}
	for _, detail := range details {
		value := key(detail)
		if seen[value] == nil {
			seen[value] = map[string]bool{}
		}
		seen[value][detail.ID] = true
	}
	counts := map[string]int{}
	for value, ids := range seen {
		counts[value] = len(ids)
	}
	return counts
}

// distinctVulnerabilities counts the vulnerabilities among details.
func distinctVulnerabilities(details []posture.Detail) int {
	ids := map[string]bool{}
	for _, detail := range details {
		ids[detail.ID] = true
	}
	return len(ids)
}

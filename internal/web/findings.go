package web

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/posture"
)

// findingsPageSize is how many vulnerabilities a findings page lists at
// once.
const findingsPageSize = 200

// severityOrder is every severity, most severe first, as a findings page
// offers them to filter by.
var severityOrder = []security.Severity{
	security.SeverityCritical,
	security.SeverityHigh,
	security.SeverityMedium,
	security.SeverityLow,
	security.SeverityInfo,
	security.SeverityNone,
}

// findingsFilter is what a findings page is filtered to, from its query:
// severity, status, tool, component, and type, each repeatable, and q, a
// search of IDs and packages. A finding passes a field with any of its
// values, and the filter if it passes every field. An empty field
// filters nothing.
type findingsFilter struct {
	Severities []string
	Statuses   []string
	Tools      []string
	Components []string
	Types      []string
	Query      string
	Page       int
}

// parseFindingsFilter reads a findings page's filter from its query.
func parseFindingsFilter(query url.Values) findingsFilter {
	page, err := strconv.Atoi(query.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	filter := findingsFilter{
		Severities: query["severity"],
		Statuses:   query["status"],
		Tools:      query["tool"],
		Components: query["component"],
		Types:      query["type"],
		Query:      strings.TrimSpace(query.Get("q")),
		Page:       page,
	}
	return filter
}

// matches reports whether detail passes the filter.
func (f findingsFilter) matches(detail posture.Detail) bool {
	if !anyOf(f.Severities, detail.Severity.String()) {
		return false
	}
	if !anyOf(f.Statuses, detail.Status.Key()) {
		return false
	}
	if !anyOf(f.Tools, detail.Scanner) {
		return false
	}
	if !anyOf(f.Components, detail.ComponentPurl) {
		return false
	}
	if !anyOf(f.Types, detail.PackageType) {
		return false
	}
	if f.Query != "" {
		query := strings.ToLower(f.Query)
		id := strings.ToLower(detail.ID)
		pkg := strings.ToLower(detail.Package)
		if !strings.Contains(id, query) && !strings.Contains(pkg, query) {
			return false
		}
	}
	return true
}

// encode is the filter as a page's query, at page.
func (f findingsFilter) encode(page int) string {
	query := url.Values{}
	for name, values := range map[string][]string{
		"severity":  f.Severities,
		"status":    f.Statuses,
		"tool":      f.Tools,
		"component": f.Components,
		"type":      f.Types,
	} {
		for _, value := range values {
			query.Add(name, value)
		}
	}
	if f.Query != "" {
		query.Set("q", f.Query)
	}
	if page > 1 {
		query.Set("page", strconv.Itoa(page))
	}
	return query.Encode()
}

// anyOf reports whether value is one of values, or values is empty.
func anyOf(values []string, value string) bool {
	return len(values) == 0 || slices.Contains(values, value)
}

// facet is one field a findings page's filter offers, as checkboxes:
// Name is its query parameter. A Dropdown facet's checkboxes are in a
// dropdown, which Summary labels with what's checked.
type facet struct {
	Name     string
	Legend   string
	Dropdown bool
	Summary  string
	Options  []option
}

// option is one value a findings page's filter offers, with how many
// vulnerabilities have it. Class styles its label, if it's set.
type option struct {
	Value    string
	Label    string
	Class    string
	Count    int
	Selected bool
}

// findingsView is a package's findings page.
type findingsView struct {
	Package *catalog.Package
	Posture *postureView
	Filter  findingsFilter
	// Facets are the fields the filter offers, each value with how many
	// vulnerabilities have it.
	Facets []facet
	// Rows are this page's vulnerabilities, First to Last of Matched, out
	// of Total.
	Rows    []vulnerabilityRow
	Total   int
	Matched int
	First   int
	Last    int
	// PreviousURL and NextURL are the neighboring pages, or "".
	PreviousURL string
	NextURL     string
	ResetURL    string
}

// findings shows a package's findings, filtered as its query says. A tag
// reference redirects to the package it names, keeping the query.
func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	repository, tag, dgst, err := splitPackageRef(ref)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Not a package reference", err.Error())
		return
	}
	if !slices.Contains(s.repositories, repository) {
		s.renderError(w, r, http.StatusNotFound, "Not found", repository+" isn't a repository this server serves.")
		return
	}
	if tag != "" {
		resolved, err := s.catalog.Resolve(r.Context(), repository, tag)
		if err != nil {
			s.renderReadError(w, r, ref, err)
			return
		}
		target := "/findings/" + repository + "@" + resolved.String()
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	pkg, err := s.catalog.Package(r.Context(), repository, dgst)
	if err != nil {
		s.renderReadError(w, r, ref, err)
		return
	}
	repo, err := s.catalog.Repository(repository)
	if err != nil {
		s.renderReadError(w, r, ref, err)
		return
	}
	judged, err := s.postures.Evaluate(r.Context(), repo, pkg)
	if err != nil {
		s.logger.Error("judge security posture", "ref", pkg.Ref(), "error", err)
		s.renderError(w, r, http.StatusBadGateway, "Couldn't judge "+pkg.Ref(), err.Error())
		return
	}
	filter := parseFindingsFilter(r.URL.Query())
	view := newFindingsView(pkg, judged, filter)
	s.render(w, r, http.StatusOK, "findings", view)
}

// newFindingsView lists the vulnerabilities in judged's findings that
// pass filter, each with the components they pass it in, a page at a
// time.
func newFindingsView(pkg *catalog.Package, judged *posture.Posture, filter findingsFilter) *findingsView {
	names := componentNames(pkg)
	address := findingsURL(pkg)
	view := &findingsView{
		Package:  pkg,
		Posture:  newPostureView(judged, pkg),
		Filter:   filter,
		Total:    distinctVulnerabilities(judged.Details),
		ResetURL: address,
	}
	view.Facets = facets(judged.Details, filter, names)

	var matched []posture.Detail
	for _, detail := range judged.Details {
		if filter.matches(detail) {
			matched = append(matched, detail)
		}
	}
	rows := groupFindings(matched, names)
	view.Matched = len(rows)
	pages := max(1, (len(rows)+findingsPageSize-1)/findingsPageSize)
	page := min(filter.Page, pages)
	start := (page - 1) * findingsPageSize
	end := min(start+findingsPageSize, len(rows))
	if start < end {
		view.First = start + 1
		view.Last = end
		view.Rows = rows[start:end]
	}
	if page > 1 {
		view.PreviousURL = address + "?" + filter.encode(page-1)
	}
	if page < pages {
		view.NextURL = address + "?" + filter.encode(page+1)
	}
	return view
}

// facets offers every value of each field the filter offers among
// details, with how many vulnerabilities have it, marking the filter's
// choices selected, leaving out fields with no values.
func facets(details []posture.Detail, filter findingsFilter, names map[string]string) []facet {
	severityCounts := vulnerabilitiesBy(details, func(detail posture.Detail) string { return detail.Severity.String() })
	statusCounts := vulnerabilitiesBy(details, func(detail posture.Detail) string { return detail.Status.Key() })
	toolCounts := vulnerabilitiesBy(details, func(detail posture.Detail) string { return detail.Scanner })
	componentCounts := vulnerabilitiesBy(details, func(detail posture.Detail) string { return detail.ComponentPurl })
	typeCounts := vulnerabilitiesBy(details, func(detail posture.Detail) string { return detail.PackageType })
	delete(typeCounts, "")
	componentLabels := map[string]string{}
	for _, detail := range details {
		label := names[detail.ComponentPurl]
		if label == "" {
			label = detail.Component
		}
		componentLabels[detail.ComponentPurl] = label
	}

	var severities []option
	for _, severity := range severityOrder {
		name := severity.String()
		if severityCounts[name] == 0 {
			continue
		}
		entry := option{
			Value:    name,
			Label:    name,
			Class:    "severity " + name,
			Count:    severityCounts[name],
			Selected: slices.Contains(filter.Severities, name),
		}
		severities = append(severities, entry)
	}
	var statuses []option
	for _, status := range posture.FindingStatuses {
		key := status.Key()
		if statusCounts[key] == 0 {
			continue
		}
		entry := option{
			Value:    key,
			Label:    status.String(),
			Count:    statusCounts[key],
			Selected: slices.Contains(filter.Statuses, key),
		}
		statuses = append(statuses, entry)
	}
	tools := countedOptions(toolCounts, nil, filter.Tools)
	types := countedOptions(typeCounts, nil, filter.Types)
	components := countedOptions(componentCounts, componentLabels, filter.Components)

	all := []facet{
		{Name: "severity", Legend: "Severity", Options: severities},
		{Name: "status", Legend: "Status", Dropdown: true, Options: statuses},
		{Name: "tool", Legend: "Tool", Dropdown: true, Options: tools},
		{Name: "component", Legend: "Component", Dropdown: true, Options: components},
		{Name: "type", Legend: "Package type", Dropdown: true, Options: types},
	}
	var offered []facet
	for _, field := range all {
		if len(field.Options) == 0 {
			continue
		}
		field.Summary = checkedSummary(field.Options)
		offered = append(offered, field)
	}
	return offered
}

// checkedSummary says which of options are checked: "Any" for none, the
// one's label, or how many.
func checkedSummary(options []option) string {
	var checked []string
	for _, choice := range options {
		if choice.Selected {
			checked = append(checked, choice.Label)
		}
	}
	if len(checked) == 0 {
		return "Any"
	}
	if len(checked) == 1 {
		return checked[0]
	}
	return strconv.Itoa(len(checked)) + " selected"
}

// countedOptions offers each of counts' values, labeled by labels (or as
// themselves), most vulnerabilities first, then by label, marking those
// in selected.
func countedOptions(counts map[string]int, labels map[string]string, selected []string) []option {
	options := make([]option, 0, len(counts))
	for value, count := range counts {
		label := labels[value]
		if label == "" {
			label = value
		}
		entry := option{
			Value:    value,
			Label:    label,
			Count:    count,
			Selected: slices.Contains(selected, value),
		}
		options = append(options, entry)
	}
	slices.SortFunc(options, func(a, b option) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Label, b.Label))
	})
	return options
}

// findingStatusClass is a finding's status badge class.
func findingStatusClass(status posture.FindingStatus) string {
	if status == posture.Failing {
		return "fail"
	}
	if status == posture.Exempted {
		return "pass"
	}
	return "none"
}

// formatCount formats a count with thousands separators, as 12,345.
func formatCount(count int) string {
	digits := strconv.Itoa(count)
	var grouped strings.Builder
	for index, digit := range digits {
		if index > 0 && (len(digits)-index)%3 == 0 {
			grouped.WriteByte(',')
		}
		grouped.WriteRune(digit)
	}
	return grouped.String()
}

// pluralize is "<count> <one>", or "<count> <many>" for any count but 1.
func pluralize(count int, one, many string) string {
	if count == 1 {
		return fmt.Sprintf("%s %s", formatCount(count), one)
	}
	return fmt.Sprintf("%s %s", formatCount(count), many)
}

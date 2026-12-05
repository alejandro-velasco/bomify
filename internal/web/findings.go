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

// findingsPageSize is how many findings a findings page lists at once.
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
// severity (repeatable), tool, status, component, type, and q, a search
// of IDs and packages. An empty field filters nothing.
type findingsFilter struct {
	Severities []string
	Tool       string
	Status     string
	Component  string
	Type       string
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
		Tool:       query.Get("tool"),
		Status:     query.Get("status"),
		Component:  query.Get("component"),
		Type:       query.Get("type"),
		Query:      strings.TrimSpace(query.Get("q")),
		Page:       page,
	}
	return filter
}

// matches reports whether detail passes the filter.
func (f findingsFilter) matches(detail posture.Detail) bool {
	if len(f.Severities) > 0 && !slices.Contains(f.Severities, detail.Severity.String()) {
		return false
	}
	if f.Tool != "" && detail.Scanner != f.Tool {
		return false
	}
	if f.Status != "" && detail.Status.Key() != f.Status {
		return false
	}
	if f.Component != "" && detail.ComponentPurl != f.Component {
		return false
	}
	if f.Type != "" && detail.PackageType != f.Type {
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
	for _, severity := range f.Severities {
		query.Add("severity", severity)
	}
	for name, value := range map[string]string{
		"tool":      f.Tool,
		"status":    f.Status,
		"component": f.Component,
		"type":      f.Type,
		"q":         f.Query,
	} {
		if value != "" {
			query.Set(name, value)
		}
	}
	if page > 1 {
		query.Set("page", strconv.Itoa(page))
	}
	return query.Encode()
}

// option is one value a findings page's filter offers, with how many
// findings have it.
type option struct {
	Value    string
	Label    string
	Count    int
	Selected bool
}

// detailRow is a finding, as a findings page lists it.
type detailRow struct {
	ID       string
	URL      string
	Severity string
	Status   string
	// StatusClass is the status badge's CSS class.
	StatusClass    string
	Component      string
	Package        string
	PackageType    string
	Recommendation string
	Tool           string
	// Statement says why VEX exempts it, and Source which document says so.
	Statement string
	Source    string
}

// findingsView is a package's findings page.
type findingsView struct {
	Package *catalog.Package
	Posture *postureView
	Filter  findingsFilter
	// The filter's options, each with its count among all the findings.
	Severities []option
	Tools      []option
	Statuses   []option
	Components []option
	Types      []option
	// Rows are this page's findings, First to Last of Matched, out of
	// Total.
	Rows    []detailRow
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

// newFindingsView lists judged's findings that pass filter, a page of
// them at a time.
func newFindingsView(pkg *catalog.Package, judged *posture.Posture, filter findingsFilter) *findingsView {
	names := componentNames(pkg)
	address := findingsURL(pkg)
	view := &findingsView{
		Package:  pkg,
		Posture:  newPostureView(judged, pkg),
		Filter:   filter,
		Total:    len(judged.Details),
		ResetURL: address,
	}
	view.Severities, view.Tools, view.Statuses, view.Components, view.Types = facets(judged.Details, filter, names)

	var matched []posture.Detail
	for _, detail := range judged.Details {
		if filter.matches(detail) {
			matched = append(matched, detail)
		}
	}
	view.Matched = len(matched)
	pages := max(1, (len(matched)+findingsPageSize-1)/findingsPageSize)
	page := min(filter.Page, pages)
	start := (page - 1) * findingsPageSize
	end := min(start+findingsPageSize, len(matched))
	if start < end {
		view.First = start + 1
		view.Last = end
	}
	for _, detail := range matched[start:end] {
		row := newDetailRow(detail, names)
		view.Rows = append(view.Rows, row)
	}
	if page > 1 {
		view.PreviousURL = address + "?" + filter.encode(page-1)
	}
	if page < pages {
		view.NextURL = address + "?" + filter.encode(page+1)
	}
	return view
}

// facets counts every value of each field the filter offers among
// details, marking the filter's choices selected.
func facets(details []posture.Detail, filter findingsFilter, names map[string]string) (severities, tools, statuses, components, types []option) {
	severityCounts := map[string]int{}
	toolCounts := map[string]int{}
	statusCounts := map[string]int{}
	componentCounts := map[string]int{}
	typeCounts := map[string]int{}
	componentLabels := map[string]string{}
	for _, detail := range details {
		severityCounts[detail.Severity.String()]++
		toolCounts[detail.Scanner]++
		statusCounts[detail.Status.Key()]++
		componentCounts[detail.ComponentPurl]++
		if detail.PackageType != "" {
			typeCounts[detail.PackageType]++
		}
		label := names[detail.ComponentPurl]
		if label == "" {
			label = detail.Component
		}
		componentLabels[detail.ComponentPurl] = label
	}

	for _, severity := range severityOrder {
		name := severity.String()
		if severityCounts[name] == 0 {
			continue
		}
		entry := option{
			Value:    name,
			Label:    name,
			Count:    severityCounts[name],
			Selected: slices.Contains(filter.Severities, name),
		}
		severities = append(severities, entry)
	}
	for _, status := range posture.FindingStatuses {
		key := status.Key()
		if statusCounts[key] == 0 {
			continue
		}
		entry := option{
			Value:    key,
			Label:    status.String(),
			Count:    statusCounts[key],
			Selected: filter.Status == key,
		}
		statuses = append(statuses, entry)
	}
	tools = countedOptions(toolCounts, nil, filter.Tool)
	components = countedOptions(componentCounts, componentLabels, filter.Component)
	types = countedOptions(typeCounts, nil, filter.Type)
	return severities, tools, statuses, components, types
}

// countedOptions offers each of counts' values, labeled by labels (or as
// themselves), most findings first, then by label.
func countedOptions(counts map[string]int, labels map[string]string, selected string) []option {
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
			Selected: value == selected,
		}
		options = append(options, entry)
	}
	slices.SortFunc(options, func(a, b option) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Label, b.Label))
	})
	return options
}

// newDetailRow describes detail for a findings page.
func newDetailRow(detail posture.Detail, names map[string]string) detailRow {
	component := names[detail.ComponentPurl]
	if component == "" {
		component = detail.Component
	}
	row := detailRow{
		ID:             detail.ID,
		URL:            osvURL(detail.ID),
		Severity:       detail.Severity.String(),
		Status:         detail.Status.String(),
		StatusClass:    findingStatusClass(detail.Status),
		Component:      component,
		Package:        detail.Package,
		PackageType:    detail.PackageType,
		Recommendation: detail.Recommendation,
		Tool:           detail.Scanner,
	}
	if detail.Statement != nil {
		row.Statement = string(detail.Statement.Status)
		if detail.Statement.Justification != "" {
			row.Statement += ": " + string(detail.Statement.Justification)
		}
		row.Source = detail.Statement.Source
	}
	return row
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

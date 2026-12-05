package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/platform-tooling/bomify/internal/web/index"
	"github.com/platform-tooling/bomify/internal/web/posture"
	"github.com/platform-tooling/bomify/internal/web/signers"
)

// packagesPageSize is how many packages the search page lists at once.
const packagesPageSize = 200

// packagesFilter is what the search page searches for, from its query:
// q, its text; scope, one of the server's scopes to search within; and
// repository, security, signatures, and type, each repeatable. A package
// passes a field with any of its values, and the filter if it passes
// every field. An empty field filters nothing.
type packagesFilter struct {
	Query        string
	Scope        string
	Repositories []string
	Security     []string
	Signatures   []string
	Types        []string
	Page         int
}

// parsePackagesFilter reads the search page's filter from its query.
func parsePackagesFilter(query url.Values) packagesFilter {
	page, err := strconv.Atoi(query.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	filter := packagesFilter{
		Query:        strings.TrimSpace(query.Get("q")),
		Scope:        query.Get("scope"),
		Repositories: query["repository"],
		Security:     query["security"],
		Signatures:   query["signatures"],
		Types:        query["type"],
		Page:         page,
	}
	return filter
}

// encode is the filter as a page's query, at page.
func (f packagesFilter) encode(page int) string {
	query := url.Values{}
	for name, values := range map[string][]string{
		"repository": f.Repositories,
		"security":   f.Security,
		"signatures": f.Signatures,
		"type":       f.Types,
	} {
		for _, value := range values {
			query.Add(name, value)
		}
	}
	if f.Query != "" {
		query.Set("q", f.Query)
	}
	if f.Scope != "" {
		query.Set("scope", f.Scope)
	}
	if page > 1 {
		query.Set("page", strconv.Itoa(page))
	}
	return query.Encode()
}

// packageRow is a tag, as the search page lists it, with its package.
type packageRow struct {
	index.Result
	SecurityClass   string
	SignaturesClass string
}

// packagesView is the search page.
type packagesView struct {
	Filter packagesFilter
	// Facets are the fields the filter offers, each value with how many
	// packages matching the search have it.
	Facets []facet
	// Rows are this page's packages, First to Last of Matched, out of
	// Total in the scope searched.
	Rows    []packageRow
	Total   int
	Matched int
	First   int
	Last    int
	// PreviousURL and NextURL are the neighboring pages, or "".
	PreviousURL string
	NextURL     string
	ResetURL    string
	// Crawled is when the index last finished crawling the scopes, or
	// the zero time if it's crawling them for the first time.
	Crawled time.Time
}

// home is the search page: it searches the index of the server's scopes,
// as its query says.
func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	filter := parsePackagesFilter(r.URL.Query())
	scopes := s.scopeNames()
	if filter.Scope != "" {
		if !slices.Contains(scopes, filter.Scope) {
			s.renderError(w, r, http.StatusNotFound, "Not found", filter.Scope+" isn't something this server serves.")
			return
		}
		scopes = []string{filter.Scope}
	}
	query := index.Query{
		Text:         filter.Query,
		Scopes:       scopes,
		Repositories: filter.Repositories,
		Security:     filter.Security,
		Signatures:   filter.Signatures,
		Types:        filter.Types,
		Stamp:        s.rulesStamp(),
		Offset:       (filter.Page - 1) * packagesPageSize,
		Limit:        packagesPageSize,
	}
	results, err := s.packages.Search(r.Context(), query)
	if err != nil {
		s.logger.Error("search", "error", err)
		s.renderError(w, r, http.StatusInternalServerError, "Couldn't search", err.Error())
		return
	}
	span := paginate(results.Matched, filter.Page, packagesPageSize)
	if span.Page != filter.Page {
		// Past the last page: the last page.
		query.Offset = span.Start
		results, err = s.packages.Search(r.Context(), query)
		if err != nil {
			s.renderError(w, r, http.StatusInternalServerError, "Couldn't search", err.Error())
			return
		}
	}
	view := newPackagesView(results, filter, span)
	if s.indexer != nil {
		view.Crawled = s.indexer.Crawled()
	}
	s.render(w, r, http.StatusOK, "index", view)
}

// newPackagesView shows results, one page of a search, on the search
// page.
func newPackagesView(results *index.Results, filter packagesFilter, span pageSpan) *packagesView {
	reset := "/"
	if filter.Scope != "" {
		reset = scopeURL(filter.Scope)
	}
	view := &packagesView{
		Filter:   filter,
		Facets:   packageFacets(results, filter),
		Total:    results.Total,
		Matched:  results.Matched,
		First:    span.First,
		Last:     span.Last,
		ResetURL: reset,
	}
	for _, result := range results.Results {
		row := packageRow{
			Result:          result,
			SecurityClass:   labelClass(result.Security),
			SignaturesClass: labelClass(result.Signatures),
		}
		view.Rows = append(view.Rows, row)
	}
	if span.Page > 1 {
		view.PreviousURL = "/?" + filter.encode(span.Page-1)
	}
	if span.Page < span.Pages {
		view.NextURL = "/?" + filter.encode(span.Page+1)
	}
	return view
}

// packageFacets offers each field the search page filters by, with how
// many packages matching the search have each value, marking the filter's
// choices selected.
func packageFacets(results *index.Results, filter packagesFilter) []facet {
	all := []facet{
		{Name: "repository", Legend: "Repository", Options: countOptions(results.Repositories, false, filter.Repositories)},
		{Name: "security", Legend: "Security", Options: countOptions(results.Security, true, filter.Security)},
		{Name: "signatures", Legend: "Signatures", Options: countOptions(results.Signatures, true, filter.Signatures)},
		{Name: "type", Legend: "Component type", Options: countOptions(results.Types, false, filter.Types)},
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

// countOptions offers each of counts' values, most packages first, marking
// those in selected. Statuses are offered by their index.Key, with
// index.NotChecked last.
func countOptions(counts []index.Count, statuses bool, selected []string) []option {
	options := make([]option, 0, len(counts))
	for _, counted := range counts {
		value := counted.Value
		if statuses {
			value = index.Key(counted.Value)
		}
		entry := option{
			Value:    value,
			Label:    counted.Value,
			Count:    counted.Count,
			Selected: slices.Contains(selected, value),
		}
		options = append(options, entry)
	}
	if statuses {
		slices.SortStableFunc(options, func(a, b option) int {
			return cmp.Compare(boolRank(a.Label == index.NotChecked), boolRank(b.Label == index.NotChecked))
		})
	}
	return options
}

func boolRank(value bool) int {
	if value {
		return 1
	}
	return 0
}

// labelClass is a status's badge class, by its label.
func labelClass(label string) string {
	if label == posture.Pass.String() || label == signers.Verified.String() {
		return "pass"
	}
	if label == posture.Fail.String() || label == signers.NotVerified.String() {
		return "fail"
	}
	return "none"
}

// repository shows the search page filtered to a repository.
func (s *Server) repository(w http.ResponseWriter, r *http.Request) {
	repository := r.PathValue("repository")
	if !s.serves(repository) {
		s.renderError(w, r, http.StatusNotFound, "Not found", repository+" isn't a repository this server serves.")
		return
	}
	http.Redirect(w, r, repositoryURL(repository), http.StatusFound)
}

// repositoryURL is the search page filtered to repository.
func repositoryURL(repository string) string {
	query := url.Values{}
	query.Set("repository", repository)
	return "/?" + query.Encode()
}

// scopeURL is the search page within scope.
func scopeURL(scope string) string {
	query := url.Values{}
	query.Set("scope", scope)
	return "/?" + query.Encode()
}

// pageSpan is the part of a list one page of it shows: items Start to
// End (exclusive), numbered First to Last, on Page of Pages.
type pageSpan struct {
	Start int
	End   int
	First int
	Last  int
	Page  int
	Pages int
}

// paginate is page of a list of total items, size to a page; a page past
// the last is the last.
func paginate(total, page, size int) pageSpan {
	pages := max(1, (total+size-1)/size)
	page = min(max(page, 1), pages)
	start := (page - 1) * size
	end := min(start+size, total)
	span := pageSpan{
		Start: start,
		End:   end,
		Page:  page,
		Pages: pages,
	}
	if start < end {
		span.First = start + 1
		span.Last = end
	}
	return span
}

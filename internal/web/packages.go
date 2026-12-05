package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/platform-tooling/bomify/internal/web/catalog"
)

// packagesPageSize is how many packages the packages page lists at once.
const packagesPageSize = 200

// notChecked labels a package whose posture or signatures haven't been
// judged since it was last opened (see cachedPackage).
const notChecked = "Not checked"

// packagesFilter is what the packages page is filtered to, from its
// query: repository, security, and signatures, each repeatable, and q, a
// search of repositories and tags. A package passes a field with any of
// its values, and the filter if it passes every field. An empty field
// filters nothing.
type packagesFilter struct {
	Repositories []string
	Security     []string
	Signatures   []string
	Query        string
	Page         int
}

// parsePackagesFilter reads the packages page's filter from its query.
func parsePackagesFilter(query url.Values) packagesFilter {
	page, err := strconv.Atoi(query.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	filter := packagesFilter{
		Repositories: query["repository"],
		Security:     query["security"],
		Signatures:   query["signatures"],
		Query:        strings.TrimSpace(query.Get("q")),
		Page:         page,
	}
	return filter
}

// matches reports whether row passes the filter.
func (f packagesFilter) matches(row packageRow) bool {
	if !anyOf(f.Repositories, row.Repository) {
		return false
	}
	if !anyOf(f.Security, optionValue(row.Security())) {
		return false
	}
	if !anyOf(f.Signatures, optionValue(row.SignedBy())) {
		return false
	}
	if f.Query != "" {
		query := strings.ToLower(f.Query)
		repository := strings.ToLower(row.Repository)
		tag := strings.ToLower(row.Name)
		if !strings.Contains(repository, query) && !strings.Contains(tag, query) {
			return false
		}
	}
	return true
}

// encode is the filter as a page's query, at page.
func (f packagesFilter) encode(page int) string {
	query := url.Values{}
	for name, values := range map[string][]string{
		"repository": f.Repositories,
		"security":   f.Security,
		"signatures": f.Signatures,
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

// packageRow is a tag, as the packages page lists it, with its package's
// security posture and signatures if they've been judged since the
// package was opened (see cachedPackage).
type packageRow struct {
	Repository string
	catalog.Tag
	Status          string
	Class           string
	Signatures      string
	SignaturesClass string
}

// Security is the row's posture, or notChecked.
func (r packageRow) Security() string {
	if r.Status == "" {
		return notChecked
	}
	return r.Status
}

// SignedBy is the row's signature status, or notChecked.
func (r packageRow) SignedBy() string {
	if r.Signatures == "" {
		return notChecked
	}
	return r.Signatures
}

// unreadable is a repository the packages page couldn't list.
type unreadable struct {
	Repository string
	Err        error
}

// packagesView is the packages page.
type packagesView struct {
	Filter packagesFilter
	// Facets are the fields the filter offers, each value with how many
	// packages have it.
	Facets []facet
	// Rows are this page's packages, First to Last of Matched, out of
	// Total.
	Rows    []packageRow
	Total   int
	Matched int
	First   int
	Last    int
	// PreviousURL and NextURL are the neighboring pages, or "".
	PreviousURL string
	NextURL     string
	ResetURL    string
	// Unreadable are the repositories whose tags couldn't be listed.
	Unreadable []unreadable
}

// index lists the packages in every repository the server serves, by
// tag, newest first, filtered as its query says.
func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	rows, failed := s.packageRows(r.Context())
	if len(failed) > 0 && len(failed) == len(s.repositories) {
		var reasons []string
		for _, repository := range failed {
			reasons = append(reasons, repository.Repository+": "+repository.Err.Error())
		}
		s.renderError(w, r, http.StatusBadGateway, "Couldn't read the repositories", strings.Join(reasons, "\n"))
		return
	}
	filter := parsePackagesFilter(r.URL.Query())
	view := newPackagesView(rows, s.repositories, filter)
	view.Unreadable = failed
	s.render(w, r, http.StatusOK, "index", view)
}

// repository shows the packages page filtered to a repository.
func (s *Server) repository(w http.ResponseWriter, r *http.Request) {
	repository := r.PathValue("repository")
	if !slices.Contains(s.repositories, repository) {
		s.renderError(w, r, http.StatusNotFound, "Not found", repository+" isn't a repository this server serves.")
		return
	}
	http.Redirect(w, r, repositoryURL(repository), http.StatusFound)
}

// repositoryURL is the packages page filtered to repository.
func repositoryURL(repository string) string {
	query := url.Values{}
	query.Set("repository", repository)
	return "/?" + query.Encode()
}

// packageRows lists every served repository's tags, at once, newest
// package first, with the repositories it couldn't list.
func (s *Server) packageRows(ctx context.Context) ([]packageRow, []unreadable) {
	listed := make([][]catalog.Tag, len(s.repositories))
	errs := make([]error, len(s.repositories))
	var group sync.WaitGroup
	for index, repository := range s.repositories {
		group.Go(func() {
			listed[index], errs[index] = s.catalog.Tags(ctx, repository)
		})
	}
	group.Wait()

	var rows []packageRow
	var failed []unreadable
	for index, repository := range s.repositories {
		if errs[index] != nil {
			s.logger.Error("list tags", "repository", repository, "error", errs[index])
			entry := unreadable{
				Repository: repository,
				Err:        errs[index],
			}
			failed = append(failed, entry)
			continue
		}
		for _, tag := range listed[index] {
			rows = append(rows, s.packageRow(repository, tag))
		}
	}
	slices.SortStableFunc(rows, func(a, b packageRow) int {
		return cmp.Or(
			b.Created.Compare(a.Created),
			cmp.Compare(a.Repository, b.Repository),
			cmp.Compare(a.Name, b.Name),
		)
	})
	return rows, failed
}

// packageRow is tag, in repository, with its package's posture and
// signatures if they've been judged.
func (s *Server) packageRow(repository string, tag catalog.Tag) packageRow {
	row := packageRow{
		Repository: repository,
		Tag:        tag,
	}
	pkg, ok := s.cachedPackage(repository, tag)
	if !ok {
		return row
	}
	if judged, ok := s.postures.Cached(pkg); ok {
		row.Status = judged.Status.String()
		row.Class = statusClass(judged.Status)
	}
	if verified, ok := s.signatures.Cached(pkg); ok {
		row.Signatures = verified.Status.String()
		row.SignaturesClass = signaturesClass(verified.Status)
	}
	return row
}

// cachedPackage returns the package tag names, if it's been read. The
// packages page shows the posture and signatures only of these: judging
// every package it lists, each a scan to read and signatures to verify,
// would make it slow.
func (s *Server) cachedPackage(repository string, tag catalog.Tag) (*catalog.Package, bool) {
	if tag.Err != nil || tag.Digest == "" {
		return nil, false
	}
	return s.catalog.CachedPackage(repository, tag.Digest)
}

// newPackagesView lists the rows that pass filter, a page at a time,
// offering every served repository to filter by.
func newPackagesView(rows []packageRow, repositories []string, filter packagesFilter) *packagesView {
	view := &packagesView{
		Filter:   filter,
		Facets:   packageFacets(rows, repositories, filter),
		Total:    len(rows),
		ResetURL: "/",
	}
	var matched []packageRow
	for _, row := range rows {
		if filter.matches(row) {
			matched = append(matched, row)
		}
	}
	view.Matched = len(matched)
	span := paginate(len(matched), filter.Page, packagesPageSize)
	view.First = span.First
	view.Last = span.Last
	view.Rows = matched[span.Start:span.End]
	if span.Page > 1 {
		view.PreviousURL = "/?" + filter.encode(span.Page-1)
	}
	if span.Page < span.Pages {
		view.NextURL = "/?" + filter.encode(span.Page+1)
	}
	return view
}

// packageFacets offers each field the packages page filters by, with how
// many of rows have each value, marking the filter's choices selected.
// It offers every one of repositories, even those with no packages.
func packageFacets(rows []packageRow, repositories []string, filter packagesFilter) []facet {
	repositoryCounts := map[string]int{}
	for _, repository := range repositories {
		repositoryCounts[repository] = 0
	}
	securityCounts := map[string]int{}
	signatureCounts := map[string]int{}
	for _, row := range rows {
		repositoryCounts[row.Repository]++
		securityCounts[row.Security()]++
		signatureCounts[row.SignedBy()]++
	}
	all := []facet{
		{Name: "repository", Legend: "Repository", Options: countedOptions(repositoryCounts, nil, filter.Repositories)},
		{Name: "security", Legend: "Security", Options: labeledOptions(securityCounts, filter.Security)},
		{Name: "signatures", Legend: "Signatures", Options: labeledOptions(signatureCounts, filter.Signatures)},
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

// labeledOptions offers each of counts' labels, as optionValue, most
// packages first, with notChecked last.
func labeledOptions(counts map[string]int, selected []string) []option {
	options := make([]option, 0, len(counts))
	for label, count := range counts {
		value := optionValue(label)
		entry := option{
			Value:    value,
			Label:    label,
			Count:    count,
			Selected: slices.Contains(selected, value),
		}
		options = append(options, entry)
	}
	slices.SortFunc(options, func(a, b option) int {
		aUnchecked := a.Label == notChecked
		bUnchecked := b.Label == notChecked
		if aUnchecked != bUnchecked {
			if aUnchecked {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Label, b.Label))
	})
	return options
}

// optionValue is a status's label as a query value, such as "no-reports"
// for "No reports".
func optionValue(label string) string {
	return strings.ReplaceAll(strings.ToLower(label), " ", "-")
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

package web

import (
	"net/http"
	"strings"
)

// sidebar is the navigation every page shows beside its content: the
// search page, then each of the server's scopes, the one being looked at
// marked Active.
type sidebar struct {
	PackagesActive bool
	Scopes         []sidebarLink
}

// sidebarLink is one scope in the sidebar: its Name, its last path
// element, and Parent, the rest, shown apart so a long one still reads.
type sidebarLink struct {
	Scope  string
	Name   string
	Parent string
	URL    string
	Active bool
}

// pageData is what the layout renders: the sidebar, and the page's own
// data, which its title and content templates get as theirs.
type pageData struct {
	Sidebar *sidebar
	Page    any
}

// newSidebar is the sidebar for r: the search page is active on the home
// page unless it's searching within a scope, and a scope is active when
// it's that one, or holds the repository a page shows.
func (s *Server) newSidebar(r *http.Request) *sidebar {
	scope, repository := s.currentScope(r)
	nav := &sidebar{
		PackagesActive: r.URL.Path == "/" && scope == "" && repository == "",
	}
	for _, served := range s.scopes {
		name := served.String()
		parent, last := splitRepositoryName(name)
		link := sidebarLink{
			Scope:  name,
			Name:   last,
			Parent: parent,
			URL:    scopeURL(name),
			Active: name == scope || (repository != "" && served.Contains(repository)),
		}
		nav.Scopes = append(nav.Scopes, link)
	}
	return nav
}

// currentScope is the scope r's search page searches within, if any, and
// the repository r looks at, if any: the search page's, if it's filtered
// to exactly one, or a package or findings page's.
func (s *Server) currentScope(r *http.Request) (scope, repository string) {
	if r.URL.Path == "/" {
		query := r.URL.Query()
		filtered := query["repository"]
		if len(filtered) == 1 {
			repository = filtered[0]
		}
		return query.Get("scope"), repository
	}
	for _, prefix := range []string{"/p/", "/findings/"} {
		ref, ok := strings.CutPrefix(r.URL.Path, prefix)
		if !ok {
			continue
		}
		repository, _, _, err := splitPackageRef(ref)
		if err != nil {
			return "", ""
		}
		return "", repository
	}
	return "", ""
}

// splitRepositoryName splits a repository's name at its last "/", into
// its parent and its own name, such as "registry.example.com/team" and
// "app".
func splitRepositoryName(repository string) (parent, name string) {
	index := strings.LastIndex(repository, "/")
	if index < 0 {
		return "", repository
	}
	return repository[:index], repository[index+1:]
}

package web

import (
	"net/http"
	"strings"
)

// sidebar is the navigation every page shows beside its content: the
// packages page, then each served repository, the one being looked at
// marked Active.
type sidebar struct {
	PackagesActive bool
	Repositories   []sidebarLink
}

// sidebarLink is one repository in the sidebar: its Name, its last path
// element, and Parent, the rest, shown apart so a long one still reads.
type sidebarLink struct {
	Repository string
	Name       string
	Parent     string
	URL        string
	Active     bool
}

// pageData is what the layout renders: the sidebar, and the page's own
// data, which its title and content templates get as theirs.
type pageData struct {
	Sidebar *sidebar
	Page    any
}

// newSidebar is the sidebar for r: the packages page is active on the
// home page unless it's filtered to one repository, and a repository is
// active when it's that one, or a package page's or findings page's.
func (s *Server) newSidebar(r *http.Request) *sidebar {
	current := currentRepository(r)
	nav := &sidebar{
		PackagesActive: r.URL.Path == "/" && current == "",
	}
	for _, repository := range s.repositories {
		parent, name := splitRepositoryName(repository)
		link := sidebarLink{
			Repository: repository,
			Name:       name,
			Parent:     parent,
			URL:        repositoryURL(repository),
			Active:     repository == current,
		}
		nav.Repositories = append(nav.Repositories, link)
	}
	return nav
}

// currentRepository is the repository r looks at: the home page's, if
// it's filtered to exactly one, or a package or findings page's, or "".
func currentRepository(r *http.Request) string {
	if r.URL.Path == "/" {
		filtered := r.URL.Query()["repository"]
		if len(filtered) == 1 {
			return filtered[0]
		}
		return ""
	}
	for _, prefix := range []string{"/p/", "/findings/"} {
		ref, ok := strings.CutPrefix(r.URL.Path, prefix)
		if !ok {
			continue
		}
		repository, _, _, err := splitPackageRef(ref)
		if err != nil {
			return ""
		}
		return repository
	}
	return ""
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

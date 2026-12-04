package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"

	"oras.land/oras-go/v2/registry"

	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/download"
)

// shortTagLength is how many hex digits of its digest name a package
// downloaded with no tag of its own.
const shortTagLength = 12

// packageDownload is where to download pkg as a tarball, restored as
// tag, or as packageTag picks if tag is "".
func packageDownload(pkg *catalog.Package, tag string) string {
	address := "/download/" + pkg.Ref()
	if tag == "" {
		return address
	}
	query := url.Values{}
	query.Set("tag", tag)
	return address + "?" + query.Encode()
}

// componentDownload is where to download component, one of pkg's.
func componentDownload(pkg *catalog.Package, component catalog.Component) string {
	query := url.Values{}
	query.Set("component", layout.PurlHash(component.Purl))
	return "/download/" + pkg.Ref() + "?" + query.Encode()
}

// download downloads a package, by its pinned reference, verified as its
// trust rule says: as a tarball bomify load restores, or, given a
// component's purl hash as "component", just that component's files, as a
// gzipped tarball. A tag reference downloads the package it names.
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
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
		dgst, err = s.catalog.Resolve(r.Context(), repository, tag)
		if err != nil {
			s.renderReadError(w, r, ref, err)
			return
		}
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

	query := r.URL.Query()
	if hash := query.Get("component"); hash != "" {
		s.downloadComponent(w, r, repo, pkg, hash)
		return
	}
	tagName := query.Get("tag")
	if tagName == "" {
		tagName = tag
	}
	tagName = s.packageTag(pkg, tagName)
	stream, err := s.downloads.Package(r.Context(), repo, pkg, repository+":"+tagName)
	if err != nil {
		s.renderDownloadError(w, r, pkg, err)
		return
	}
	filename := outputName(pkg.Name) + "-" + tagName + ".tar"
	header := w.Header()
	header.Set("Content-Type", "application/x-tar")
	header.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if err := stream(w); err != nil {
		// The response has started, so all that's left is to cut it short.
		s.logger.Error("download package", "ref", pkg.Ref(), "error", err)
	}
}

// downloadComponent downloads the component of pkg whose purl hashes to
// hash.
func (s *Server) downloadComponent(w http.ResponseWriter, r *http.Request, repo catalog.Repository, pkg *catalog.Package, hash string) {
	index := slices.IndexFunc(pkg.Components, func(component catalog.Component) bool {
		return layout.PurlHash(component.Purl) == hash
	})
	if index < 0 {
		s.renderError(w, r, http.StatusNotFound, "Not found", pkg.Ref()+" has no such component.")
		return
	}
	component := pkg.Components[index]
	stream, cleanup, err := s.downloads.Component(r.Context(), repo, pkg, component)
	if err != nil {
		s.renderDownloadError(w, r, pkg, err)
		return
	}
	defer cleanup()
	filename := outputName(component.Name)
	if component.Version != "" {
		filename += "-" + outputName(component.Version)
	}
	if component.Platform != "" {
		filename += "-" + outputName(component.Platform)
	}
	header := w.Header()
	header.Set("Content-Type", "application/gzip")
	header.Set("Content-Disposition", `attachment; filename="`+filename+`.tar.gz"`)
	if err := stream(w); err != nil {
		s.logger.Error("download component", "ref", pkg.Ref(), "purl", component.Purl, "error", err)
	}
}

// packageTag is the tag a package's tarball restores it as: tag, if it's
// one, else one of the package's tags, else its version, else the start
// of its digest.
func (s *Server) packageTag(pkg *catalog.Package, tag string) string {
	candidates := []string{tag}
	candidates = append(candidates, s.catalog.TagsOf(pkg.Repository, pkg.Digest)...)
	candidates = append(candidates, pkg.Version)
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		parsed, err := registry.ParseReference(pkg.Repository + ":" + candidate)
		if err == nil && parsed.ValidateReferenceAsTag() == nil {
			return candidate
		}
	}
	return pkg.Digest.Encoded()[:shortTagLength]
}

// renderDownloadError renders why a download failed: forbidden for one
// that fails verification, and as renderReadError otherwise.
func (s *Server) renderDownloadError(w http.ResponseWriter, r *http.Request, pkg *catalog.Package, err error) {
	if errors.Is(err, download.ErrVerify) {
		s.renderError(w, r, http.StatusForbidden, "Verification failed", err.Error())
		return
	}
	s.renderReadError(w, r, pkg.Ref(), err)
}

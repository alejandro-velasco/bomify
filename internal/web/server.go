// Package web is bomify serve's web UI: a read-only, server-rendered view
// of the packages in the repositories it's given. It's experimental.
package web

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/download"
	"github.com/platform-tooling/bomify/internal/web/posture"
	"github.com/platform-tooling/bomify/internal/web/signers"
)

//go:embed templates static
var assets embed.FS

// pageNames are the templates in templates/, each rendered inside
// layout.html.
var pageNames = []string{"index", "repository", "package", "findings", "error"}

// shortDigestLength is how many hex digits of a digest a page shows, the
// whole digest being its title.
const shortDigestLength = 12

// Server serves the web UI for the repositories it was given, and only
// those.
type Server struct {
	catalog      *catalog.Catalog
	postures     *posture.Evaluator
	signatures   *signers.Evaluator
	downloads    *download.Downloader
	repositories []string
	pages        map[string]*template.Template
	logger       *slog.Logger
}

// Options are what a Server is made of.
type Options struct {
	// Catalog reads the repositories, and Repositories are the only ones
	// the server serves.
	Catalog      *catalog.Catalog
	Repositories []string
	// Postures judges packages' security postures, Signatures verifies
	// their signatures, and Downloads prepares their downloads.
	Postures   *posture.Evaluator
	Signatures *signers.Evaluator
	Downloads  *download.Downloader
	Logger     *slog.Logger
}

// New returns a Server made of opts.
func New(opts Options) (*Server, error) {
	pages := map[string]*template.Template{}
	for _, name := range pageNames {
		page := template.New(name).Funcs(templateFuncs)
		page, err := page.ParseFS(assets, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("parse %s template: %w", name, err)
		}
		pages[name] = page
	}
	server := &Server{
		catalog:      opts.Catalog,
		postures:     opts.Postures,
		signatures:   opts.Signatures,
		downloads:    opts.Downloads,
		repositories: opts.Repositories,
		pages:        pages,
		logger:       opts.Logger,
	}
	return server, nil
}

// Handler returns the server's routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /r/{repository...}", s.repository)
	mux.HandleFunc("GET /p/{ref...}", s.packagePage)
	mux.HandleFunc("GET /download/{ref...}", s.download)
	mux.HandleFunc("GET /findings/{ref...}", s.findings)
	mux.HandleFunc("GET /healthz", healthz)
	static, err := fs.Sub(assets, "static")
	if err != nil {
		// static is embedded, so it's always there.
		panic(err)
	}
	fileServer := http.FileServerFS(static)
	mux.Handle("GET /static/", http.StripPrefix("/static/", fileServer))
	return securityHeaders(mux)
}

// securityHeaders sets headers that keep a page from loading anything but
// the server's own stylesheet and script, running any script inline, or
// being framed.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

// index lists the repositories the server serves.
func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Repositories []string
	}{
		Repositories: s.repositories,
	}
	s.render(w, r, http.StatusOK, "index", data)
}

// repository lists a repository's packages, by tag.
func (s *Server) repository(w http.ResponseWriter, r *http.Request) {
	repository := r.PathValue("repository")
	if !slices.Contains(s.repositories, repository) {
		s.renderError(w, r, http.StatusNotFound, "Not found", repository+" isn't a repository this server serves.")
		return
	}
	tags, err := s.catalog.Tags(r.Context(), repository)
	if err != nil {
		s.logger.Error("list tags", "repository", repository, "error", err)
		s.renderError(w, r, http.StatusBadGateway, "Couldn't read "+repository, err.Error())
		return
	}
	rows := make([]tagRow, 0, len(tags))
	for _, tag := range tags {
		row := tagRow{
			Tag: tag,
		}
		if pkg, ok := s.cachedPackage(repository, tag); ok {
			if judged, ok := s.postures.Cached(pkg); ok {
				row.Status = judged.Status.String()
				row.Class = statusClass(judged.Status)
			}
			if verified, ok := s.signatures.Cached(pkg); ok {
				row.Signatures = verified.Status.String()
				row.SignaturesClass = signaturesClass(verified.Status)
			}
		}
		rows = append(rows, row)
	}
	data := struct {
		Repository string
		Tags       []tagRow
	}{
		Repository: repository,
		Tags:       rows,
	}
	s.render(w, r, http.StatusOK, "repository", data)
}

// tagRow is a tag, as a repository's page lists it, with its package's
// security posture and signatures if they've been judged since the
// package was opened (see cachedPackage).
type tagRow struct {
	catalog.Tag
	Status          string
	Class           string
	Signatures      string
	SignaturesClass string
}

// cachedPackage returns the package tag names, if it's been read. A
// repository's page shows the posture and signatures only of these:
// judging every package it lists, each a scan to read and signatures to
// verify, would make it slow.
func (s *Server) cachedPackage(repository string, tag catalog.Tag) (*catalog.Package, bool) {
	if tag.Err != nil || tag.Digest == "" {
		return nil, false
	}
	return s.catalog.CachedPackage(repository, tag.Digest)
}

// signaturesOf verifies pkg's signatures and provenance for its page, or
// returns why it couldn't.
func (s *Server) signaturesOf(ctx context.Context, pkg *catalog.Package) (*signaturesView, string) {
	repo, err := s.catalog.Repository(pkg.Repository)
	if err != nil {
		return nil, err.Error()
	}
	verified, err := s.signatures.Evaluate(ctx, repo, pkg)
	if err != nil {
		s.logger.Error("verify signatures", "ref", pkg.Ref(), "error", err)
		return nil, err.Error()
	}
	view := newSignaturesView(verified)
	return view, ""
}

// postureOf judges pkg's security posture for its page, or returns why it
// couldn't.
func (s *Server) postureOf(ctx context.Context, pkg *catalog.Package) (*postureView, string) {
	repo, err := s.catalog.Repository(pkg.Repository)
	if err != nil {
		return nil, err.Error()
	}
	judged, err := s.postures.Evaluate(ctx, repo, pkg)
	if err != nil {
		s.logger.Error("judge security posture", "ref", pkg.Ref(), "error", err)
		return nil, err.Error()
	}
	view := newPostureView(judged, pkg)
	return view, ""
}

// componentRow is a component, as the package page lists it.
type componentRow struct {
	catalog.Component
	Command string
	// Download is where to download it.
	Download string
}

// packagePage shows a package, by its pinned reference, "<repository>@
// <digest>". A tag, "<repository>:<tag>", redirects to the package it
// names, so a package page's address always names the package it shows.
func (s *Server) packagePage(w http.ResponseWriter, r *http.Request) {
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
		target := "/p/" + repository + "@" + resolved.String()
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	pkg, err := s.catalog.Package(r.Context(), repository, dgst)
	if err != nil {
		s.renderReadError(w, r, ref, err)
		return
	}
	rows := make([]componentRow, 0, len(pkg.Components))
	for _, component := range pkg.Components {
		command := componentCommand(pkg, component)
		download := componentDownload(pkg, component)
		row := componentRow{
			Component: component,
			Command:   command,
			Download:  download,
		}
		rows = append(rows, row)
	}
	tags := s.catalog.TagsOf(repository, pkg.Digest)
	command := packageCommand(pkg)
	tagName := ""
	if len(tags) > 0 {
		tagName = tags[0]
	}
	download := packageDownload(pkg, tagName)
	judged, postureErr := s.postureOf(r.Context(), pkg)
	verified, signaturesErr := s.signaturesOf(r.Context(), pkg)
	data := struct {
		Package       *catalog.Package
		Tags          []string
		Command       string
		Download      string
		Components    []componentRow
		Posture       *postureView
		PostureErr    string
		Signatures    *signaturesView
		SignaturesErr string
	}{
		Package:       pkg,
		Tags:          tags,
		Command:       command,
		Download:      download,
		Components:    rows,
		Posture:       judged,
		PostureErr:    postureErr,
		Signatures:    verified,
		SignaturesErr: signaturesErr,
	}
	s.render(w, r, http.StatusOK, "package", data)
}

// splitPackageRef splits ref into its repository, and either its tag or
// its digest.
func splitPackageRef(ref string) (repository, tag string, dgst digest.Digest, err error) {
	if at := strings.LastIndex(ref, "@"); at >= 0 {
		dgst, err = digest.Parse(ref[at+1:])
		if err != nil {
			return "", "", "", fmt.Errorf("%s: %w", ref, err)
		}
		return ref[:at], "", dgst, nil
	}
	colon := strings.LastIndex(ref, ":")
	slash := strings.LastIndex(ref, "/")
	if colon > slash && colon < len(ref)-1 {
		return ref[:colon], ref[colon+1:], "", nil
	}
	return "", "", "", fmt.Errorf("%s names no tag or digest", ref)
}

// renderReadError renders the error reading ref: not found for a tag or
// digest the repository lacks, or something other than a package, and a
// bad gateway for a registry that failed.
func (s *Server) renderReadError(w http.ResponseWriter, r *http.Request, ref string, err error) {
	if errors.Is(err, catalog.ErrNotFound) || errors.Is(err, catalog.ErrNotPackage) {
		s.renderError(w, r, http.StatusNotFound, "Not found", err.Error())
		return
	}
	s.logger.Error("read package", "ref", ref, "error", err)
	s.renderError(w, r, http.StatusBadGateway, "Couldn't read "+ref, err.Error())
}

// renderError renders the error page.
func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, title, message string) {
	data := struct {
		Title   string
		Message string
	}{
		Title:   title,
		Message: message,
	}
	s.render(w, r, status, "error", data)
}

// render renders the page name with data, whole, before writing any of
// it, so a template error never sends half a page.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	var page bytes.Buffer
	if err := s.pages[name].ExecuteTemplate(&page, "layout", data); err != nil {
		s.logger.Error("render page", "page", name, "path", r.URL.Path, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = page.WriteTo(w)
}

// templateFuncs are the helpers templates format values with.
var templateFuncs = template.FuncMap{
	"shortDigest": shortDigest,
	"created":     formatCreated,
	"size":        formatSize,
	"count":       formatCount,
	"plural":      pluralize,
}

// sizeUnits are the binary units formatSize steps through.
var sizeUnits = []string{"B", "KiB", "MiB", "GiB", "TiB"}

// formatSize formats a size in bytes in binary units, as `bomify
// component list` does, or "-" for none.
func formatSize(size int64) string {
	if size <= 0 {
		return "-"
	}
	value := float64(size)
	unit := 0
	for value >= 1024 && unit < len(sizeUnits)-1 {
		value /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", size)
	}
	return fmt.Sprintf("%.1f %s", value, sizeUnits[unit])
}

// shortDigest returns the start of d's hex, or "-" for no digest.
func shortDigest(d digest.Digest) string {
	encoded := d.Encoded()
	if encoded == "" {
		return "-"
	}
	if len(encoded) > shortDigestLength {
		encoded = encoded[:shortDigestLength]
	}
	return encoded
}

// formatCreated formats when a package was built, or "unknown" for the
// zero time.
func formatCreated(created time.Time) string {
	if created.IsZero() {
		return "unknown"
	}
	return created.UTC().Format("2006-01-02 15:04 UTC")
}

// Package web is bomify serve's web UI: a read-only, server-rendered view
// of the packages in the repositories it's given. It's experimental.
package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/platform-tooling/bomify/internal/web/catalog"
)

//go:embed templates static
var assets embed.FS

// pageNames are the templates in templates/, each rendered inside
// layout.html.
var pageNames = []string{"index", "repository", "error"}

// shortDigestLength is how many hex digits of a digest a page shows, the
// whole digest being its title.
const shortDigestLength = 12

// Server serves the web UI for the repositories it was given, and only
// those.
type Server struct {
	catalog      *catalog.Catalog
	repositories []string
	pages        map[string]*template.Template
	logger       *slog.Logger
}

// New returns a Server that reads repositories through catalog.
func New(catalog *catalog.Catalog, repositories []string, logger *slog.Logger) (*Server, error) {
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
		catalog:      catalog,
		repositories: repositories,
		pages:        pages,
		logger:       logger,
	}
	return server, nil
}

// Handler returns the server's routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /r/{repository...}", s.repository)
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
// the server's own stylesheet, or from being framed.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'")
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
	data := struct {
		Repository string
		Tags       []catalog.Tag
	}{
		Repository: repository,
		Tags:       tags,
	}
	s.render(w, r, http.StatusOK, "repository", data)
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

package web

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/webtest"
)

// newTestServer serves webtest.Repository, holding one package tagged
// 1.0, and returns it with that package's digest.
func newTestServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Timestamp:  "2026-03-04T05:06:00Z",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	desc := webtest.Push(t, store, "1.0", pkg)
	open := func(string) (catalog.Repository, error) { return store, nil }
	return startServer(t, open), desc.Digest.Encoded()
}

func startServer(t *testing.T, open catalog.Opener) *httptest.Server {
	t.Helper()
	cat := catalog.New(open, time.Minute)
	logger := slog.New(slog.DiscardHandler)
	server, err := New(cat, []string{webtest.Repository}, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	httpServer := httptest.NewServer(server.Handler())
	t.Cleanup(httpServer.Close)
	return httpServer
}

// get fetches path from server, returning its status, headers, and body.
func get(t *testing.T, server *httptest.Server, path string) (int, http.Header, string) {
	t.Helper()
	response, err := http.Get(server.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return response.StatusCode, response.Header, string(body)
}

func TestRoutes(t *testing.T) {
	server, digest := newTestServer(t)

	for _, test := range []struct {
		path        string
		wantStatus  int
		wantType    string
		wantContent []string
	}{
		{
			path:        "/",
			wantStatus:  http.StatusOK,
			wantType:    "text/html",
			wantContent: []string{`href="/r/registry.example.com/team/app"`, "Experimental"},
		},
		{
			path:        "/r/" + webtest.Repository,
			wantStatus:  http.StatusOK,
			wantType:    "text/html",
			wantContent: []string{"<td>1.0</td>", digest[:shortDigestLength], "2026-03-04 05:06 UTC"},
		},
		{
			path:        "/r/registry.example.com/someone/else",
			wantStatus:  http.StatusNotFound,
			wantType:    "text/html",
			wantContent: []string{"isn&#39;t a repository this server serves"},
		},
		{
			path:        "/healthz",
			wantStatus:  http.StatusOK,
			wantType:    "text/plain",
			wantContent: []string{"ok"},
		},
		{
			path:        "/static/style.css",
			wantStatus:  http.StatusOK,
			wantType:    "text/css",
			wantContent: []string{".badge.experimental"},
		},
	} {
		t.Run(test.path, func(t *testing.T) {
			status, header, body := get(t, server, test.path)
			if status != test.wantStatus {
				t.Errorf("status = %d, want %d", status, test.wantStatus)
			}
			if contentType := header.Get("Content-Type"); !strings.HasPrefix(contentType, test.wantType) {
				t.Errorf("Content-Type = %q, want %s", contentType, test.wantType)
			}
			for _, want := range test.wantContent {
				if !strings.Contains(body, want) {
					t.Errorf("body lacks %q:\n%s", want, body)
				}
			}
		})
	}
}

func TestEveryResponseSetsSecurityHeaders(t *testing.T) {
	server, _ := newTestServer(t)

	_, header, _ := get(t, server, "/")

	if policy := header.Get("Content-Security-Policy"); !strings.Contains(policy, "default-src 'none'") {
		t.Errorf("Content-Security-Policy = %q, want default-src 'none'", policy)
	}
	if nosniff := header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
}

func TestRepositoryThatCannotBeReadIsABadGateway(t *testing.T) {
	open := func(string) (catalog.Repository, error) { return nil, errors.New("registry unreachable") }
	server := startServer(t, open)

	status, _, body := get(t, server, "/r/"+webtest.Repository)

	if status != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", status, http.StatusBadGateway)
	}
	if !strings.Contains(body, "registry unreachable") {
		t.Errorf("body lacks the error:\n%s", body)
	}
}

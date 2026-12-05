package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/opencontainers/go-digest"

	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/oci/save"
	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/signature"
	"github.com/platform-tooling/bomify/internal/testutil/pgtest"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/download"
	"github.com/platform-tooling/bomify/internal/web/index"
	"github.com/platform-tooling/bomify/internal/web/indexer"
	"github.com/platform-tooling/bomify/internal/web/posture"
	"github.com/platform-tooling/bomify/internal/web/signers"
	"github.com/platform-tooling/bomify/internal/web/webtest"
)

// testScopes are what test servers serve: webtest.Repository's team.
var testScopes = []indexer.Scope{
	{Registry: "registry.example.com", Prefix: "team"},
}

// testHookToken is the token test servers take notifications with.
const testHookToken = "hook-token"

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
	registry := webtest.Registry{Store: store}
	open := func(string) (catalog.Repository, error) { return registry, nil }
	return startServer(t, open, t.TempDir()), desc.Digest.Encoded()
}

// startServer serves webtest.Repository, opened with open, judging
// packages by dataDir's rules.
func startServer(t *testing.T, open catalog.Opener, dataDir string) *httptest.Server {
	t.Helper()
	cat := catalog.New(open, time.Minute)
	logger := slog.New(slog.DiscardHandler)
	downloads, err := download.New(dataDir, t.TempDir(), 1<<30, logger)
	if err != nil {
		t.Fatalf("download.New() error = %v", err)
	}
	store, err := index.Open(context.Background(), pgtest.URL(), pgtest.Schema(t))
	if err != nil {
		t.Fatalf("index.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	indexerOpts := indexer.Options{
		Store:   store,
		Catalog: cat,
		Scopes:  testScopes,
		Logger:  logger,
	}
	crawler := indexer.New(indexerOpts)
	// Index the repository now, as a crawl would, so the search page
	// finds its packages; one that can't be read is left unindexed.
	if err := crawler.Index(context.Background(), webtest.Repository); err != nil {
		t.Logf("index %s: %v", webtest.Repository, err)
	}
	opts := Options{
		Catalog:    cat,
		Scopes:     testScopes,
		Index:      store,
		Indexer:    crawler,
		Postures:   posture.New(dataDir, time.Minute, logger),
		Signatures: signers.New(dataDir, time.Minute, logger),
		Downloads:  downloads,
		DataDir:    dataDir,
		HookToken:  testHookToken,
		Logger:     logger,
	}
	server, err := New(opts)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	httpServer := httptest.NewServer(server.Handler())
	t.Cleanup(httpServer.Close)
	return httpServer
}

// noRedirects is a client that returns a redirect rather than following
// it.
var noRedirects = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// get fetches path from server, without following a redirect, returning
// its status, headers, and body.
func get(t *testing.T, server *httptest.Server, path string) (int, http.Header, string) {
	t.Helper()
	response, err := noRedirects.Get(server.URL + path)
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
			path:       "/",
			wantStatus: http.StatusOK,
			wantType:   "text/html",
			wantContent: []string{
				"Experimental",
				`<a class="quiet" href="/?repository=registry.example.com%2Fteam%2Fapp">registry.example.com/team/app</a>`,
				`<a href="/p/registry.example.com/team/app@sha256:` + digest + `" title="sha256:` + digest + `">app</a> <span class="version">1.0</span>`,
				"<td>1.0</td>",
				"2026-03-04 05:06 UTC",
				`<input type="search" name="q" value=""`,
				`<input type="checkbox" name="type" value="generic"> <span>generic</span> <span class="muted">1</span>`,
				`<input type="checkbox" name="repository" value="registry.example.com/team/app"> <span>registry.example.com/team/app</span> <span class="muted">1</span>`,
			},
		},
		{
			path:       "/p/" + webtest.Repository + "@sha256:" + digest,
			wantStatus: http.StatusOK,
			wantType:   "text/html",
			wantContent: []string{
				"<title>app 1.0 · bomify</title>",
				"sha256:" + digest,
				"2026-03-04 05:06 UTC",
				"bomify pull registry.example.com/team/app@sha256:" + digest,
				`<td title="pkg:generic/tool@1">tool</td>`,
				"oras pull registry.example.com/team/app/generic/tool@sha256:",
			},
		},
		{
			path:        "/p/" + webtest.Repository + "@sha256:" + strings.Repeat("0", 64),
			wantStatus:  http.StatusNotFound,
			wantType:    "text/html",
			wantContent: []string{"not found"},
		},
		{
			path:        "/p/registry.example.com/someone/else:1.0",
			wantStatus:  http.StatusNotFound,
			wantType:    "text/html",
			wantContent: []string{"isn&#39;t a repository this server serves"},
		},
		{
			path:        "/p/" + webtest.Repository,
			wantStatus:  http.StatusBadRequest,
			wantType:    "text/html",
			wantContent: []string{"names no tag or digest"},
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
		{
			path:        "/static/logo-mark.svg",
			wantStatus:  http.StatusOK,
			wantType:    "image/svg+xml",
			wantContent: []string{"bomify: a document marked B"},
		},
		{
			path:       "/static/favicon.png",
			wantStatus: http.StatusOK,
			wantType:   "image/png",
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

func TestATagRedirectsToItsPackage(t *testing.T) {
	server, digest := newTestServer(t)

	status, header, _ := get(t, server, "/p/"+webtest.Repository+":1.0")

	if status != http.StatusFound {
		t.Errorf("status = %d, want %d", status, http.StatusFound)
	}
	want := "/p/" + webtest.Repository + "@sha256:" + digest
	if location := header.Get("Location"); location != want {
		t.Errorf("Location = %q, want %q", location, want)
	}
}

func TestAMissingTagIsNotFound(t *testing.T) {
	server, _ := newTestServer(t)

	status, _, _ := get(t, server, "/p/"+webtest.Repository+":9.9")

	if status != http.StatusNotFound {
		t.Errorf("status = %d, want %d", status, http.StatusNotFound)
	}
}

func TestEveryResponseSetsSecurityHeaders(t *testing.T) {
	server, _ := newTestServer(t)

	_, header, _ := get(t, server, "/")

	policy := header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'"} {
		if !strings.Contains(policy, want) {
			t.Errorf("Content-Security-Policy = %q, want %s", policy, want)
		}
	}
	// Scripts come only from the server's own files, never inline.
	if strings.Contains(policy, "unsafe-inline") {
		t.Errorf("Content-Security-Policy = %q, allows inline script or style", policy)
	}
	if nosniff := header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
}

func TestARepositoryPageIsThePackagesFilteredToIt(t *testing.T) {
	server, _ := newTestServer(t)

	status, header, _ := get(t, server, "/r/"+webtest.Repository)

	want := "/?repository=registry.example.com%2Fteam%2Fapp"
	if status != http.StatusFound || header.Get("Location") != want {
		t.Errorf("got %d to %q, want %d to %q", status, header.Get("Location"), http.StatusFound, want)
	}
}

func TestPackagesPageFilters(t *testing.T) {
	server, pinned, _ := scannedServer(t)
	// Judge the package, so its security shows.
	get(t, server, "/p/"+pinned)

	for _, test := range []struct {
		name  string
		query string
		want  bool
	}{
		{name: "everything", want: true},
		{name: "by repository", query: "repository=" + url.QueryEscape(webtest.Repository), want: true},
		{name: "by another repository", query: "repository=registry.example.com%2Fother", want: false},
		{name: "by any of several securities", query: "security=fail&security=pass", want: true},
		{name: "by security it lacks", query: "security=pass", want: false},
		{name: "by signatures", query: "signatures=unsigned", want: true},
		{name: "by component type", query: "type=generic", want: true},
		{name: "by a component type it lacks", query: "type=oci", want: false},
		{name: "within its scope", query: "scope=registry.example.com%2Fteam", want: true},
		{name: "by search of tags", query: "q=1.0", want: true},
		{name: "by search of a component's name", query: "q=cl", want: true},
		{name: "by search of a purl", query: "q=" + url.QueryEscape("pkg:generic/tool"), want: true},
		{name: "by search of every word", query: "q=app+nope", want: false},
		{name: "by search matching nothing", query: "q=nope", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, body := get(t, server, "/?"+test.query)
			listed := strings.Contains(body, `<a href="/p/`+pinned+`" title=`)
			if listed != test.want {
				t.Errorf("listed = %t, want %t:\n%s", listed, test.want, body)
			}
		})
	}

	_, _, body := get(t, server, "/?security=fail")
	for _, want := range []string{
		`<summary aria-label="Security: Fail">Fail</summary>`,
		`<input type="checkbox" name="security" value="fail" checked> <span>Fail</span> <span class="muted">1</span>`,
		"Showing 1–1 of 1 package.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("packages page lacks %q:\n%s", want, body)
		}
	}
}

func TestASearchWithinAScopeItDoesntServeIsNotFound(t *testing.T) {
	server, _ := newTestServer(t)

	status, _, _ := get(t, server, "/?scope=registry.example.com%2Fother")

	if status != http.StatusNotFound {
		t.Errorf("status = %d, want %d", status, http.StatusNotFound)
	}
}

func TestDistributionNotificationsIndexWhatChanged(t *testing.T) {
	server, _ := newTestServer(t)
	events := `{"events": [
		{"action": "push", "target": {"mediaType": "application/vnd.oci.image.index.v1+json", "repository": "team/app", "tag": "2.0"}},
		{"action": "push", "target": {"mediaType": "application/octet-stream", "repository": "team/blobs"}},
		{"action": "push", "target": {"mediaType": "application/vnd.oci.image.manifest.v1+json", "repository": "other/app"}}
	]}`

	for _, test := range []struct {
		name       string
		token      string
		wantStatus int
	}{
		{name: "with the token", token: testHookToken, wantStatus: http.StatusNoContent},
		{name: "with another token", token: "guess", wantStatus: http.StatusUnauthorized},
		{name: "with none", wantStatus: http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodPost, server.URL+"/hooks/distribution", strings.NewReader(events))
			if err != nil {
				t.Fatal(err)
			}
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatalf("POST: %v", err)
			}
			_ = response.Body.Close()
			if response.StatusCode != test.wantStatus {
				t.Errorf("status = %d, want %d", response.StatusCode, test.wantStatus)
			}
		})
	}
}

func TestDistributionEventsThatChangeTags(t *testing.T) {
	for _, test := range []struct {
		event string
		want  bool
	}{
		{`{"action": "push", "target": {"mediaType": "application/vnd.oci.image.index.v1+json"}}`, true},
		{`{"action": "push", "target": {"mediaType": "application/octet-stream", "tag": "1.0"}}`, true},
		{`{"action": "push", "target": {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}}`, false},
		{`{"action": "delete", "target": {"repository": "team/app"}}`, true},
		{`{"action": "pull", "target": {"mediaType": "application/vnd.oci.image.index.v1+json"}}`, false},
	} {
		var event distributionEvent
		if err := json.Unmarshal([]byte(test.event), &event); err != nil {
			t.Fatal(err)
		}
		if got := event.changes(); got != test.want {
			t.Errorf("%s changes = %t, want %t", test.event, got, test.want)
		}
	}
}

func TestRepositoryThatCannotBeReadIsABadGateway(t *testing.T) {
	open := func(string) (catalog.Repository, error) { return nil, errors.New("registry unreachable") }
	server := startServer(t, open, t.TempDir())

	status, _, body := get(t, server, "/p/"+webtest.Repository+":1.0")

	if status != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", status, http.StatusBadGateway)
	}
	if !strings.Contains(body, "registry unreachable") {
		t.Errorf("body lacks the error:\n%s", body)
	}
}

// scannedServer serves a package of two components, tool and cli, with
// a published scan finding a high and a low vulnerability in tool and a
// medium one in cli, judged by a rule failing on high. It returns the
// server, the package's pinned reference, and cli's purl.
func scannedServer(t *testing.T) (*httptest.Server, string, string) {
	t.Helper()
	store := webtest.NewStore(t)
	tool := webtest.Generic("tool", "1")
	cli := webtest.Generic("cli", "2")
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: []cdx.Component{tool, cli},
	}
	desc := webtest.Push(t, store, "1.0", pkg)
	reports := map[string][]webtest.Vulnerability{
		tool.PackageURL: {
			{ID: "CVE-2026-0001", Severity: cdx.SeverityHigh},
			{ID: "CVE-2026-0002", Severity: cdx.SeverityLow},
		},
		cli.PackageURL: {
			{ID: "CVE-2026-0003", Severity: cdx.SeverityMedium},
		},
	}
	webtest.AttachReports(t, store, desc, pkg.Components, reports)
	dataDir := t.TempDir()
	rule := security.Rule{
		Scanners: []string{webtest.Scanner},
		FailOn:   "high",
	}
	if err := security.SetRule(dataDir, rule); err != nil {
		t.Fatalf("SetRule: %v", err)
	}
	registry := webtest.Registry{Store: store}
	open := func(string) (catalog.Repository, error) { return registry, nil }
	server := startServer(t, open, dataDir)
	return server, webtest.Repository + "@" + desc.Digest.String(), cli.PackageURL
}

func TestPackagePageShowsItsSecurityPosture(t *testing.T) {
	server, pinned, _ := scannedServer(t)

	status, _, body := get(t, server, "/p/"+pinned)

	if status != http.StatusOK {
		t.Fatalf("status = %d, want %d:\n%s", status, http.StatusOK, body)
	}
	for _, want := range []string{
		`<span class="badge status fail">Fail</span>`,
		"fails it on any vulnerability of high severity or above",
		"Published scan by grype",
		`href="/findings/` + pinned + `?severity=high"><span class="severity high">1</span> high</a>`,
		`href="/findings/` + pinned + `?status=failing"><strong class="error">1 vulnerability fails</strong> the rule</a>`,
		`href="/findings/` + pinned + `?severity=medium"><span class="severity medium">1</span> medium</a>`,
		`href="/findings/` + pinned + `">View all 3 vulnerabilities</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("package page lacks %q:\n%s", want, body)
		}
	}
	// The findings themselves are on the findings page.
	if strings.Contains(body, "CVE-2026-0001") {
		t.Errorf("package page lists findings, want only their summary:\n%s", body)
	}

	// Once judged, the packages page shows it too.
	_, _, listing := get(t, server, "/")
	if !strings.Contains(listing, `<span class="badge status fail">Fail</span>`) {
		t.Errorf("packages page lacks the package's judged status:\n%s", listing)
	}
}

func TestPackagePageShowsWhoSignedIt(t *testing.T) {
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	desc := webtest.Push(t, store, "1.0", pkg)
	dataDir := t.TempDir()
	webtest.InstallSigner(t, dataDir)
	webtest.Sign(t, store, desc, dataDir, "alice")
	webtest.AttachProvenance(t, store, desc, dataDir, "alice")
	rule := signature.Rule{
		Signers: []signature.Signer{webtest.TrustedSigner("alice"), webtest.TrustedSigner("bob")},
		Require: 1,
	}
	if err := signature.SetRule(dataDir, rule); err != nil {
		t.Fatalf("SetRule: %v", err)
	}
	registry := webtest.Registry{Store: store}
	open := func(string) (catalog.Repository, error) { return registry, nil }
	server := startServer(t, open, dataDir)

	status, _, body := get(t, server, "/p/"+webtest.Repository+"@"+desc.Digest.String())

	if status != http.StatusOK {
		t.Fatalf("status = %d, want %d:\n%s", status, http.StatusOK, body)
	}
	for _, want := range []string{
		`Signatures <span class="badge status pass">Verified</span>`,
		"requires 1 of its 2 signers, and 1 verified",
		`<span class="verified">key:alice</span>`,
		"Not verified:",
		`Build provenance <span class="badge status pass">Verified</span>`,
		"Attested by <span class=\"verified\">key:alice</span>",
		"https://github.com/platform-tooling/bomify",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("package page lacks %q:\n%s", want, body)
		}
	}

	_, _, listing := get(t, server, "/")
	if !strings.Contains(listing, `<span class="badge status pass">Verified</span>`) {
		t.Errorf("packages page lacks the package's verified signatures:\n%s", listing)
	}
}

func TestDownloads(t *testing.T) {
	server, digest := newTestServer(t)
	pinned := webtest.Repository + "@sha256:" + digest
	toolHash := layout.PurlHash("pkg:generic/tool@1")

	for _, test := range []struct {
		name            string
		path            string
		wantStatus      int
		wantType        string
		wantDisposition string
		// wantTag is the tag the tarball restores, "" for one that isn't
		// a package's.
		wantTag string
	}{
		{
			name:            "the package by digest",
			path:            "/download/" + pinned,
			wantStatus:      http.StatusOK,
			wantType:        "application/x-tar",
			wantDisposition: `attachment; filename="app-1.0.tar"`,
			wantTag:         webtest.Repository + ":1.0",
		},
		{
			name:            "the package by tag",
			path:            "/download/" + webtest.Repository + ":1.0",
			wantStatus:      http.StatusOK,
			wantType:        "application/x-tar",
			wantDisposition: `attachment; filename="app-1.0.tar"`,
			wantTag:         webtest.Repository + ":1.0",
		},
		{
			name:            "one component",
			path:            "/download/" + pinned + "?component=" + toolHash,
			wantStatus:      http.StatusOK,
			wantType:        "application/gzip",
			wantDisposition: `attachment; filename="tool-1.tar.gz"`,
		},
		{
			name:       "a component the package hasn't",
			path:       "/download/" + pinned + "?component=" + strings.Repeat("0", 64),
			wantStatus: http.StatusNotFound,
			wantType:   "text/html",
		},
		{
			name:       "a repository the server doesn't serve",
			path:       "/download/registry.example.com/someone/else:1.0",
			wantStatus: http.StatusNotFound,
			wantType:   "text/html",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			status, header, body := get(t, server, test.path)

			if status != test.wantStatus {
				t.Fatalf("status = %d, want %d:\n%s", status, test.wantStatus, body)
			}
			if contentType := header.Get("Content-Type"); !strings.HasPrefix(contentType, test.wantType) {
				t.Errorf("Content-Type = %q, want %s", contentType, test.wantType)
			}
			if disposition := header.Get("Content-Disposition"); disposition != test.wantDisposition {
				t.Errorf("Content-Disposition = %q, want %q", disposition, test.wantDisposition)
			}
			if test.wantTag == "" {
				return
			}
			loadOpts := transfer.Options{
				Concurrency: 1,
			}
			loaded, err := save.Load(context.Background(), t.TempDir(), strings.NewReader(body), loadOpts)
			if err != nil {
				t.Fatalf("the tarball doesn't load: %v", err)
			}
			if len(loaded) != 1 || loaded[0].Tag != test.wantTag {
				t.Errorf("loaded %+v, want %s", loaded, test.wantTag)
			}
		})
	}
}

func TestADownloadThatFailsVerificationIsForbidden(t *testing.T) {
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	desc := webtest.Push(t, store, "1.0", pkg)
	dataDir := t.TempDir()
	rule := signature.Rule{
		Signers: []signature.Signer{webtest.TrustedSigner("alice")},
	}
	if err := signature.SetRule(dataDir, rule); err != nil {
		t.Fatalf("SetRule: %v", err)
	}
	registry := webtest.Registry{Store: store}
	open := func(string) (catalog.Repository, error) { return registry, nil }
	server := startServer(t, open, dataDir)

	status, _, body := get(t, server, "/download/"+webtest.Repository+"@"+desc.Digest.String())

	if status != http.StatusForbidden || !strings.Contains(body, "Verification failed") {
		t.Errorf("status = %d, want %d and why:\n%s", status, http.StatusForbidden, body)
	}
}

func TestPackagePageLinksItsDownloads(t *testing.T) {
	server, digest := newTestServer(t)
	// The packages page lists its tags, which the package's download
	// restores it as.
	get(t, server, "/")

	_, _, body := get(t, server, "/p/"+webtest.Repository+"@sha256:"+digest)

	for _, want := range []string{
		`href="/download/registry.example.com/team/app@sha256:` + digest + `?tag=1.0"`,
		`href="/download/registry.example.com/team/app@sha256:` + digest + `?component=` + layout.PurlHash("pkg:generic/tool@1") + `"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("package page lacks %q:\n%s", want, body)
		}
	}
}

func TestEveryPullCommandHasACopyButton(t *testing.T) {
	server, digest := newTestServer(t)

	_, _, body := get(t, server, "/p/"+webtest.Repository+"@sha256:"+digest)

	commands := []string{
		"bomify pull registry.example.com/team/app@sha256:" + digest,
		"oras pull registry.example.com/team/app/generic/tool@sha256:",
	}
	for _, command := range commands {
		// The button copies the very command it's beside, and is hidden
		// until copy.js shows it.
		want := `<button type="button" class="copy" data-copy="` + command
		if !strings.Contains(body, want) {
			t.Errorf("package page lacks a copy button for %q:\n%s", command, body)
		}
	}
	if buttons := strings.Count(body, `class="copy"`); buttons != len(commands) {
		t.Errorf("package page has %d copy buttons, want %d, one per command", buttons, len(commands))
	}
	if !strings.Contains(body, `<script src="/static/copy.js" defer></script>`) {
		t.Errorf("package page doesn't load copy.js:\n%s", body)
	}
}

func TestCopyScriptIsServed(t *testing.T) {
	server, _ := newTestServer(t)

	status, header, body := get(t, server, "/static/copy.js")

	if status != http.StatusOK || !strings.Contains(header.Get("Content-Type"), "javascript") {
		t.Errorf("GET /static/copy.js = %d, %q, want a script", status, header.Get("Content-Type"))
	}
	if !strings.Contains(body, "navigator.clipboard") {
		t.Errorf("copy.js lacks its clipboard code:\n%s", body)
	}
}

func TestFindingsPageFilters(t *testing.T) {
	server, pinned, cliPurl := scannedServer(t)
	toolPurl := webtest.Generic("tool", "1").PackageURL
	page := "/findings/" + pinned

	for _, test := range []struct {
		name    string
		query   string
		want    []string
		summary string
	}{
		{
			name:    "every vulnerability, most severe first",
			want:    []string{"CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"},
			summary: "Showing 1–3 of 3 vulnerabilities.",
		},
		{
			name:    "by severity",
			query:   "severity=high&severity=medium",
			want:    []string{"CVE-2026-0001", "CVE-2026-0003"},
			summary: "Showing 1–2 of 2 vulnerabilities, filtered from 3.",
		},
		{
			name:    "by status",
			query:   "status=failing",
			want:    []string{"CVE-2026-0001"},
			summary: "Showing 1–1 of 1 vulnerability, filtered from 3.",
		},
		{
			name:    "by any of several statuses",
			query:   "status=failing&status=below",
			want:    []string{"CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"},
			summary: "Showing 1–3 of 3 vulnerabilities.",
		},
		{
			name:  "by component",
			query: "component=" + url.QueryEscape(cliPurl),
			want:  []string{"CVE-2026-0003"},
		},
		{
			name:  "by several fields, each by any of its values",
			query: "component=" + url.QueryEscape(cliPurl) + "&component=" + url.QueryEscape(toolPurl) + "&severity=high&severity=medium&status=below",
			want:  []string{"CVE-2026-0003"},
		},
		{
			name:  "by tool and package type",
			query: "tool=" + webtest.Scanner + "&type=generic&status=below",
			want:  []string{"CVE-2026-0003", "CVE-2026-0002"},
		},
		{
			name:  "by search",
			query: "q=0002",
			want:  []string{"CVE-2026-0002"},
		},
		{
			name:    "nothing matching",
			query:   "severity=critical",
			summary: "No vulnerabilities match the filter, of 3.",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := page
			if test.query != "" {
				path += "?" + test.query
			}
			status, _, body := get(t, server, path)
			if status != http.StatusOK {
				t.Fatalf("status = %d:\n%s", status, body)
			}

			var listed []string
			for _, id := range []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"} {
				if index := strings.Index(body, ">"+id+"</a>"); index >= 0 {
					listed = append(listed, id)
				}
			}
			slices.SortFunc(listed, func(a, b string) int {
				return strings.Index(body, ">"+a+"</a>") - strings.Index(body, ">"+b+"</a>")
			})
			if strings.Join(listed, ",") != strings.Join(test.want, ",") {
				t.Errorf("listed %v, want %v", listed, test.want)
			}
			if test.summary != "" && !strings.Contains(body, test.summary) {
				t.Errorf("page lacks %q:\n%s", test.summary, body)
			}
		})
	}
}

func TestFindingsPageOffersEachFiltersValuesWithCounts(t *testing.T) {
	server, pinned, _ := scannedServer(t)

	_, _, body := get(t, server, "/findings/"+pinned+"?severity=high")

	for _, want := range []string{
		`<input type="checkbox" name="severity" value="high" checked> <span class="severity high">high</span> <span class="muted">1</span>`,
		`<input type="checkbox" name="severity" value="medium"> <span class="severity medium">medium</span> <span class="muted">1</span>`,
		`<input type="checkbox" name="status" value="failing"> <span>Failing</span> <span class="muted">1</span>`,
		`<input type="checkbox" name="status" value="below"> <span>Below threshold</span> <span class="muted">2</span>`,
		`<input type="checkbox" name="tool" value="grype"> <span>grype</span> <span class="muted">3</span>`,
		`<input type="checkbox" name="type" value="generic"> <span>generic</span> <span class="muted">3</span>`,
		`<input type="checkbox" name="component" value="pkg:generic/tool@1"> <span>tool</span> <span class="muted">2</span>`,
		`<a href="https://osv.dev/vulnerability/CVE-2026-0001">CVE-2026-0001</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("findings page lacks %q:\n%s", want, body)
		}
	}
}

func TestFindingsPageDropdownsSayWhatsChecked(t *testing.T) {
	server, pinned, _ := scannedServer(t)

	_, _, body := get(t, server, "/findings/"+pinned+"?status=failing&status=below&tool="+webtest.Scanner)

	for _, want := range []string{
		`<summary aria-label="Status: 2 selected">2 selected</summary>`,
		`<summary aria-label="Tool: grype">grype</summary>`,
		`<summary aria-label="Component: Any">Any</summary>`,
		`<input type="checkbox" name="status" value="failing" checked>`,
		`<input type="checkbox" name="status" value="below" checked>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("findings page lacks %q:\n%s", want, body)
		}
	}
}

func TestFindingsPageForATagRedirectsKeepingItsFilter(t *testing.T) {
	server, pinned, _ := scannedServer(t)

	status, header, _ := get(t, server, "/findings/"+webtest.Repository+":1.0?status=failing")

	want := "/findings/" + pinned + "?status=failing"
	if status != http.StatusFound || header.Get("Location") != want {
		t.Errorf("got %d to %q, want %d to %q", status, header.Get("Location"), http.StatusFound, want)
	}
}

func TestFindingsPagesAPageAtATime(t *testing.T) {
	pkg := &catalog.Package{
		Repository: webtest.Repository,
		Digest:     digest.Digest("sha256:" + strings.Repeat("a", 64)),
	}
	judged := &posture.Posture{}
	for index := range 450 {
		detail := posture.Detail{
			ID:       fmt.Sprintf("CVE-2026-%04d", index),
			Severity: security.SeverityHigh,
			Scanner:  webtest.Scanner,
		}
		judged.Details = append(judged.Details, detail)
	}

	for _, test := range []struct {
		page                   int
		wantFirst, wantLast    int
		wantPrevious, wantNext string
	}{
		{1, 1, 200, "", "page=2"},
		{2, 201, 400, "/findings/" + pkg.Ref(), "page=3"},
		{3, 401, 450, "page=2", ""},
		// Past the last page, the last one.
		{9, 401, 450, "page=2", ""},
	} {
		filter := findingsFilter{
			Page: test.page,
		}
		view := newFindingsView(pkg, judged, filter)
		if view.First != test.wantFirst || view.Last != test.wantLast || len(view.Rows) != test.wantLast-test.wantFirst+1 {
			t.Errorf("page %d: rows %d–%d (%d), want %d–%d", test.page, view.First, view.Last, len(view.Rows), test.wantFirst, test.wantLast)
		}
		if !strings.Contains(view.PreviousURL, test.wantPrevious) || (test.wantPrevious == "") != (view.PreviousURL == "") {
			t.Errorf("page %d: previous = %q, want one containing %q", test.page, view.PreviousURL, test.wantPrevious)
		}
		if !strings.Contains(view.NextURL, test.wantNext) || (test.wantNext == "") != (view.NextURL == "") {
			t.Errorf("page %d: next = %q, want one containing %q", test.page, view.NextURL, test.wantNext)
		}
	}
}

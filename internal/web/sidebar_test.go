package web

import (
	"strings"
	"testing"

	"github.com/platform-tooling/bomify/internal/web/webtest"
)

func TestSidebarMarksWhatsBeingLookedAt(t *testing.T) {
	server, pinned, _ := scannedServer(t)
	packages := `<a class="item active" href="/" aria-current="page">`
	repository := `<a class="item active" href="/?repository=registry.example.com%2Fteam%2Fapp" title="registry.example.com/team/app" aria-current="page"><span class="name">app</span><span class="parent">registry.example.com/team</span></a>`

	for _, test := range []struct {
		path           string
		wantPackages   bool
		wantRepository bool
	}{
		{path: "/", wantPackages: true},
		{path: "/?security=fail", wantPackages: true},
		{path: "/?repository=" + strings.ReplaceAll(webtest.Repository, "/", "%2F"), wantRepository: true},
		{path: "/p/" + pinned, wantRepository: true},
		{path: "/findings/" + pinned, wantRepository: true},
	} {
		t.Run(test.path, func(t *testing.T) {
			_, _, body := get(t, server, test.path)
			if !strings.Contains(body, `<nav class="sidebar" aria-label="Site">`) {
				t.Fatalf("page lacks the sidebar:\n%s", body)
			}
			if got := strings.Contains(body, packages); got != test.wantPackages {
				t.Errorf("packages active = %t, want %t", got, test.wantPackages)
			}
			if got := strings.Contains(body, repository); got != test.wantRepository {
				t.Errorf("repository active = %t, want %t:\n%s", got, test.wantRepository, body)
			}
		})
	}
}

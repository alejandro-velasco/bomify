package web

import (
	"strings"
	"testing"
)

func TestSidebarMarksWhatsBeingLookedAt(t *testing.T) {
	server, pinned, _ := scannedServer(t)
	packages := `<a class="item active" href="/" aria-current="page">`
	scope := `<a class="item active" href="/?scope=registry.example.com%2Fteam" title="registry.example.com/team" aria-current="page"><span class="name">team</span><span class="parent">registry.example.com</span></a>`

	for _, test := range []struct {
		path         string
		wantPackages bool
		wantScope    bool
	}{
		{path: "/", wantPackages: true},
		{path: "/?q=app&security=fail", wantPackages: true},
		{path: "/?scope=registry.example.com%2Fteam", wantScope: true},
		{path: "/?repository=registry.example.com%2Fteam%2Fapp", wantScope: true},
		{path: "/p/" + pinned, wantScope: true},
		{path: "/findings/" + pinned, wantScope: true},
	} {
		t.Run(test.path, func(t *testing.T) {
			_, _, body := get(t, server, test.path)
			if !strings.Contains(body, `<nav class="sidebar" aria-label="Site">`) {
				t.Fatalf("page lacks the sidebar:\n%s", body)
			}
			if got := strings.Contains(body, packages); got != test.wantPackages {
				t.Errorf("packages active = %t, want %t", got, test.wantPackages)
			}
			if got := strings.Contains(body, scope); got != test.wantScope {
				t.Errorf("scope active = %t, want %t:\n%s", got, test.wantScope, body)
			}
		})
	}
}

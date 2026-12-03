package catalog

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/opencontainers/go-digest"
	"github.com/package-url/packageurl-go"

	"github.com/platform-tooling/bomify/internal/web/webtest"
)

func TestPackageDescribesItsSBOMAndComponents(t *testing.T) {
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Timestamp:  "2026-03-04T05:06:00Z",
		Components: []cdx.Component{webtest.Generic("tool", "1"), webtest.Generic("cli", "2")},
	}
	desc := webtest.Push(t, store, "1.0", pkg)
	catalog, _ := newCatalog(store, time.Minute)

	got, err := catalog.Package(context.Background(), webtest.Repository, desc.Digest)
	if err != nil {
		t.Fatalf("Package() error = %v", err)
	}

	if got.Name != "app" || got.Version != "1.0" || got.Digest != desc.Digest {
		t.Errorf("Package() = %s %s at %s, want app 1.0 at %s", got.Name, got.Version, got.Digest, desc.Digest)
	}
	if created := got.Created.Format(time.RFC3339); created != "2026-03-04T05:06:00Z" {
		t.Errorf("Created = %s, want the SBOM's timestamp", created)
	}
	if ref := got.Ref(); ref != webtest.Repository+"@"+desc.Digest.String() {
		t.Errorf("Ref() = %s", ref)
	}
	if len(got.Components) != 2 {
		t.Fatalf("Components = %d, want 2: %+v", len(got.Components), got.Components)
	}
	for index, name := range []string{"tool", "cli"} {
		component := got.Components[index]
		if component.Name != name || component.Type != "generic" || component.Files != 1 {
			t.Errorf("component %d = %+v, want %s, a generic with one file", index, component, name)
		}
		if size := int64(len(name + " content")); component.Size != size {
			t.Errorf("%s: Size = %d, want %d", name, component.Size, size)
		}
		if want := webtest.Repository + "/generic/" + name + ":" + component.Version; component.Reference != want {
			t.Errorf("%s: Reference = %q, want %q", name, component.Reference, want)
		}
		if component.Digest == "" {
			t.Errorf("%s: no manifest digest", name)
		}
	}
}

func TestPackageOfAMissingDigestIsNotFound(t *testing.T) {
	store := webtest.NewStore(t)
	catalog, _ := newCatalog(store, time.Minute)
	missing := digest.Digest("sha256:" + strings.Repeat("0", 64))

	_, err := catalog.Package(context.Background(), webtest.Repository, missing)

	if !errors.Is(err, ErrNotFound) {
		t.Errorf("Package() error = %v, want ErrNotFound", err)
	}
}

func TestResolveATag(t *testing.T) {
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	desc := webtest.Push(t, store, "1.0", pkg)
	catalog, _ := newCatalog(store, time.Minute)
	ctx := context.Background()

	got, err := catalog.Resolve(ctx, webtest.Repository, "1.0")
	if err != nil || got != desc.Digest {
		t.Errorf("Resolve(1.0) = %s, %v, want %s", got, err, desc.Digest)
	}
	if _, err := catalog.Resolve(ctx, webtest.Repository, "9.9"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Resolve(9.9) error = %v, want ErrNotFound", err)
	}
}

func TestPurlPlatform(t *testing.T) {
	for _, test := range []struct {
		purl string
		want string
	}{
		{"pkg:bomify-plugin/helm@1.2.0?arch=amd64&os=linux", "linux/amd64"},
		{"pkg:oci/nginx@1.27?arch=arm64", "arm64"},
		{"pkg:oci/nginx@1.27?repository_url=docker.io%2Flibrary%2Fnginx", ""},
	} {
		purl, err := packageurl.FromString(test.purl)
		if err != nil {
			t.Fatalf("parse %s: %v", test.purl, err)
		}
		if got := purlPlatform(purl); got != test.want {
			t.Errorf("purlPlatform(%s) = %q, want %q", test.purl, got, test.want)
		}
	}
}

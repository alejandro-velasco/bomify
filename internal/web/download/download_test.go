package download

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"oras.land/oras-go/v2/content/oci"

	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/oci/save"
	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/signature"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/webtest"
)

// pushed pushes a package of the named generic components, tagged tag,
// and returns the registry serving it and the catalog's description of
// it.
func pushed(t *testing.T, store *oci.Store, tag string, names ...string) (webtest.Registry, *catalog.Package) {
	t.Helper()
	var components []cdx.Component
	for _, name := range names {
		components = append(components, webtest.Generic(name, "1"))
	}
	pkg := webtest.Package{
		Name:       "app",
		Version:    tag,
		Components: components,
	}
	desc := webtest.Push(t, store, tag, pkg)
	registry := webtest.Registry{Store: store}
	open := func(string) (catalog.Repository, error) { return registry, nil }
	cat := catalog.New(open, time.Minute)
	described, err := cat.Package(context.Background(), webtest.Repository, desc.Digest)
	if err != nil {
		t.Fatalf("Package: %v", err)
	}
	return registry, described
}

func newDownloader(t *testing.T, dataDir string, maxSize int64) *Downloader {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	downloader, err := New(dataDir, t.TempDir(), maxSize, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return downloader
}

// download writes pkg's tarball, tagged tag, returning it.
func download(t *testing.T, downloader *Downloader, registry webtest.Registry, pkg *catalog.Package, tag string) []byte {
	t.Helper()
	stream, err := downloader.Package(context.Background(), registry, pkg, tag)
	if err != nil {
		t.Fatalf("Package() error = %v", err)
	}
	var tarball bytes.Buffer
	if err := stream(&tarball); err != nil {
		t.Fatalf("stream: %v", err)
	}
	return tarball.Bytes()
}

func TestPackageDownloadsATarballBomifyLoadRestores(t *testing.T) {
	store := webtest.NewStore(t)
	registry, pkg := pushed(t, store, "1.0", "tool", "cli")
	downloader := newDownloader(t, t.TempDir(), 1<<30)
	tag := webtest.Repository + ":1.0"

	for range 2 {
		// The second download comes from the cache.
		tarball := download(t, downloader, registry, pkg, tag)

		loadOpts := transfer.Options{
			Concurrency: 1,
		}
		loaded, err := save.Load(context.Background(), t.TempDir(), bytes.NewReader(tarball), loadOpts)
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if len(loaded) != 1 || loaded[0].Tag != tag {
			t.Errorf("Load() = %+v, want %s", loaded, tag)
		}
		if loaded[0].ManifestDigest != pkg.Digest.String() {
			t.Errorf("Load() restored %s, want the published package, %s", loaded[0].ManifestDigest, pkg.Digest)
		}
	}
	if _, err := os.Stat(filepath.Join(downloader.cacheDir, pkg.Digest.Encoded(), copiedMarker)); err != nil {
		t.Errorf("the package isn't cached: %v", err)
	}
}

func TestASignedPackagesTarballVerifiesAsPublished(t *testing.T) {
	store := webtest.NewStore(t)
	registry, pkg := pushed(t, store, "1.0", "tool")
	dataDir := t.TempDir()
	webtest.InstallSigner(t, dataDir)
	webtest.Sign(t, store, pkg.Descriptor, dataDir, "alice")
	rule := signature.Rule{
		Signers: []signature.Signer{webtest.TrustedSigner("alice")},
	}
	if err := signature.SetRule(dataDir, rule); err != nil {
		t.Fatalf("SetRule: %v", err)
	}
	downloader := newDownloader(t, dataDir, 1<<30)

	tarball := download(t, downloader, registry, pkg, webtest.Repository+":1.0")

	// bomify load requires the signature the trust rule names, inside the
	// tarball.
	rules, err := signature.ReadResolved(dataDir)
	if err != nil {
		t.Fatalf("ReadResolved: %v", err)
	}
	policy := signature.Policy{
		Rules: rules,
	}
	logger := slog.New(slog.DiscardHandler)
	loadOpts := transfer.Options{
		Concurrency: 1,
		Verify:      signature.NewVerifier(layout.Plugins(dataDir), policy, logger),
	}
	loaded, err := save.Load(context.Background(), t.TempDir(), bytes.NewReader(tarball), loadOpts)
	if err != nil {
		t.Fatalf("Load() error = %v, want the tarball's signature to verify", err)
	}
	if len(loaded) != 1 || loaded[0].ManifestDigest != pkg.Digest.String() {
		t.Errorf("Load() = %+v, want the published package, %s", loaded, pkg.Digest)
	}
}

func TestComponentDownloadsItsFiles(t *testing.T) {
	store := webtest.NewStore(t)
	registry, pkg := pushed(t, store, "1.0", "tool", "cli")
	downloader := newDownloader(t, t.TempDir(), 1<<30)

	stream, cleanup, err := downloader.Component(context.Background(), registry, pkg, pkg.Components[1])
	if err != nil {
		t.Fatalf("Component() error = %v", err)
	}
	defer cleanup()
	var archive bytes.Buffer
	if err := stream(&archive); err != nil {
		t.Fatalf("stream: %v", err)
	}

	files := untarGz(t, archive.Bytes())
	if len(files) != 1 || files["cli.txt"] != "cli content" {
		t.Errorf("files = %v, want only cli.txt", files)
	}
}

func TestADownloadThatFailsVerificationWritesNothing(t *testing.T) {
	store := webtest.NewStore(t)
	registry, pkg := pushed(t, store, "1.0", "tool")
	dataDir := t.TempDir()
	rule := signature.Rule{
		Signers: []signature.Signer{webtest.TrustedSigner("alice")},
	}
	if err := signature.SetRule(dataDir, rule); err != nil {
		t.Fatalf("SetRule: %v", err)
	}
	downloader := newDownloader(t, dataDir, 1<<30)
	ctx := context.Background()

	_, packageErr := downloader.Package(ctx, registry, pkg, webtest.Repository+":1.0")
	_, _, componentErr := downloader.Component(ctx, registry, pkg, pkg.Components[0])

	for name, err := range map[string]error{"package": packageErr, "component": componentErr} {
		if !errors.Is(err, ErrVerify) {
			t.Errorf("%s: error = %v, want ErrVerify", name, err)
		}
	}
	entries, err := os.ReadDir(downloader.cacheDir)
	if err != nil || len(entries) != 0 {
		t.Errorf("cache holds %v (%v), want nothing", entries, err)
	}
}

func TestTheCacheKeepsOnlyWhatFits(t *testing.T) {
	store := webtest.NewStore(t)
	registry, first := pushed(t, store, "1.0", "tool")
	_, second := pushed(t, store, "2.0", "cli")
	// Too small for two packages, so the older is removed.
	downloader := newDownloader(t, t.TempDir(), 1)

	download(t, downloader, registry, first, webtest.Repository+":1.0")
	download(t, downloader, registry, second, webtest.Repository+":2.0")

	for _, test := range []struct {
		pkg  *catalog.Package
		want bool
	}{
		{first, false},
		{second, true},
	} {
		_, err := os.Stat(filepath.Join(downloader.cacheDir, test.pkg.Digest.Encoded()))
		if cached := err == nil; cached != test.want {
			t.Errorf("%s cached = %v, want %v", test.pkg.Version, cached, test.want)
		}
	}
}

// untarGz returns the regular files in a gzipped tarball, by name.
func untarGz(t *testing.T, archive []byte) map[string]string {
	t.Helper()
	gzipReader, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	tarReader := tar.NewReader(gzipReader)
	files := map[string]string{}
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatalf("untar: %v", err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tarReader)
		if err != nil {
			t.Fatalf("read %s: %v", header.Name, err)
		}
		files[header.Name] = string(data)
	}
}

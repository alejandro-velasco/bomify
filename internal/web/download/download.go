// Package download serves bomify serve's downloads: a whole package, as
// a tarball bomify load restores, or one of its components, as a gzipped
// tarball of its files. Each is verified first, as bomify pull would
// verify it.
package download

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	specs "github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/oci"

	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/oci/pull"
	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/signature"
	"github.com/platform-tooling/bomify/internal/web/catalog"
)

// ErrVerify wraps why a download failed verification.
var ErrVerify = errors.New("verification failed")

// concurrency bounds how many blobs a download fetches at once.
const concurrency = 4

// copiedMarker is the file a package's cache directory holds once it's
// copied whole: the manifests the copy found referring to the package,
// such as its signatures and reports, which a tarball of it names.
const copiedMarker = "referrers.json"

// ociLayout is an OCI image layout's oci-layout file.
const ociLayout = `{"imageLayoutVersion":"1.0.0"}`

// Stream writes a prepared download to w.
type Stream func(w io.Writer) error

// Downloader prepares downloads, caching each package it copies whole,
// by digest, in a directory of its own under cacheDir, and keeping the
// cache under maxSize bytes by removing the least recently used.
type Downloader struct {
	dataDir  string
	cacheDir string
	maxSize  int64
	logger   *slog.Logger

	mutex sync.Mutex
	// locks are each cached package's: held to read while its tarball
	// streams, and to write while it's copied or removed.
	locks map[string]*sync.RWMutex
}

// New returns a Downloader verifying downloads by dataDir's trust rules,
// caching into cacheDir, which it creates, up to maxSize bytes.
func New(dataDir, cacheDir string, maxSize int64, logger *slog.Logger) (*Downloader, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("create download cache: %w", err)
	}
	downloader := &Downloader{
		dataDir:  dataDir,
		cacheDir: cacheDir,
		maxSize:  maxSize,
		logger:   logger,
		locks:    map[string]*sync.RWMutex{},
	}
	return downloader, nil
}

// options are the transfer options a download pulls with: verified, and
// its provenance too where a trust rule requires it, as bomify pull would
// verify it.
func (d *Downloader) options() (transfer.Options, error) {
	rules, err := signature.ReadResolved(d.dataDir)
	if err != nil {
		return transfer.Options{}, err
	}
	policy := signature.Policy{
		Rules: rules,
	}
	pluginDir := layout.Plugins(d.dataDir)
	opts := transfer.Options{
		Concurrency:      concurrency,
		Verify:           signature.NewVerifier(pluginDir, policy, d.logger),
		VerifyProvenance: signature.NewProvenanceVerifier(pluginDir, policy, d.logger),
	}
	return opts.WithDefaults(), nil
}

// verify verifies pkg as bomify pull would, before anything is
// downloaded, even if it's cached: a trust rule may have changed since.
func verify(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package, opts transfer.Options) error {
	ref := pkg.Ref()
	if err := opts.Verify(ctx, target, ref, pkg.Descriptor); err != nil {
		return fmt.Errorf("%w: %w", ErrVerify, err)
	}
	if err := opts.VerifyProvenance(ctx, target, ref, pkg.Descriptor); err != nil {
		return fmt.Errorf("%w: %w", ErrVerify, err)
	}
	return nil
}

// Package verifies pkg and copies it into the cache, unless it's there,
// and returns the Stream writing it as a tarball bomify load restores as
// tag, a tag of pkg's repository, such as "registry.example.com/app:1.0".
// The tarball is the package exactly as it's published: the same index,
// and everything referring to it, such as its signatures, scan reports,
// VEX, and provenance, so bomify load verifies it as bomify pull would.
// It fails with ErrVerify if pkg doesn't verify, before writing anything.
func (d *Downloader) Package(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package, tag string) (Stream, error) {
	opts, err := d.options()
	if err != nil {
		return nil, err
	}
	if err := verify(ctx, target, pkg, opts); err != nil {
		return nil, err
	}
	graph, ok := target.(content.ReadOnlyGraphStorage)
	if !ok {
		return nil, fmt.Errorf("can't list what refers to %s", pkg.Ref())
	}

	dir := filepath.Join(d.cacheDir, pkg.Digest.Encoded())
	lock := d.lock(dir)
	lock.Lock()
	referrers, err := d.copyInto(ctx, graph, pkg, dir)
	lock.Unlock()
	if err != nil {
		return nil, err
	}

	root := ocispec.Descriptor{
		MediaType:   pkg.Descriptor.MediaType,
		Digest:      pkg.Descriptor.Digest,
		Size:        pkg.Descriptor.Size,
		Annotations: map[string]string{ocispec.AnnotationRefName: tag},
	}
	stream := func(w io.Writer) error {
		lock.RLock()
		defer lock.RUnlock()
		touch(dir)
		return writeLayout(w, dir, root, referrers)
	}
	return stream, nil
}

// copyInto copies pkg, and everything referring to it, from graph into
// dir, unless it's there already, and returns the manifests referring to
// it. The caller holds dir's lock to write.
func (d *Downloader) copyInto(ctx context.Context, graph content.ReadOnlyGraphStorage, pkg *catalog.Package, dir string) ([]ocispec.Descriptor, error) {
	marker := filepath.Join(dir, copiedMarker)
	if data, err := os.ReadFile(marker); err == nil {
		var referrers []ocispec.Descriptor
		if err := json.Unmarshal(data, &referrers); err == nil {
			return referrers, nil
		}
	}

	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	storage, err := oci.NewStorage(dir)
	if err != nil {
		return nil, err
	}
	var mutex sync.Mutex
	var referrers []ocispec.Descriptor
	copyOpts := oras.ExtendedCopyGraphOptions{
		FindPredecessors: func(ctx context.Context, src content.ReadOnlyGraphStorage, desc ocispec.Descriptor) ([]ocispec.Descriptor, error) {
			predecessors, err := src.Predecessors(ctx, desc)
			mutex.Lock()
			defer mutex.Unlock()
			for _, predecessor := range predecessors {
				if slices.Contains(transfer.ManifestMediaTypes, predecessor.MediaType) && !slices.ContainsFunc(referrers, sameDigest(predecessor)) {
					referrers = append(referrers, predecessor)
				}
			}
			return predecessors, err
		},
	}
	copyOpts.Concurrency = concurrency
	if err := oras.ExtendedCopyGraph(ctx, graph, storage, pkg.Descriptor, copyOpts); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("copy %s: %w", pkg.Ref(), err)
	}
	referrers = slices.DeleteFunc(referrers, sameDigest(pkg.Descriptor))

	data, err := json.Marshal(referrers)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(marker, data, 0o644); err != nil {
		return nil, err
	}
	d.evict(dir)
	return referrers, nil
}

// sameDigest returns a func reporting whether a descriptor names desc's
// content.
func sameDigest(desc ocispec.Descriptor) func(ocispec.Descriptor) bool {
	return func(other ocispec.Descriptor) bool {
		return other.Digest == desc.Digest
	}
}

// writeLayout writes the OCI image layout of a package copied into dir to
// w, as a tarball: its blobs, and an index naming root, tagged, and the
// manifests referring to it, so that what reads it finds them too.
func writeLayout(w io.Writer, dir string, root ocispec.Descriptor, referrers []ocispec.Descriptor) error {
	manifests := append([]ocispec.Descriptor{root}, referrers...)
	index := ocispec.Index{
		Versioned: specs.Versioned{
			SchemaVersion: 2,
		},
		MediaType: ocispec.MediaTypeImageIndex,
		Manifests: manifests,
	}
	indexJSON, err := json.Marshal(index)
	if err != nil {
		return err
	}

	tarWriter := tar.NewWriter(w)
	for _, file := range []struct {
		name string
		data []byte
	}{
		{ocispec.ImageLayoutFile, []byte(ociLayout)},
		{ocispec.ImageIndexFile, indexJSON},
	} {
		header := &tar.Header{
			Name: file.name,
			Mode: 0o644,
			Size: int64(len(file.data)),
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}
		if _, err := tarWriter.Write(file.data); err != nil {
			return err
		}
	}
	if err := writeTree(tarWriter, dir, ocispec.ImageBlobsDir); err != nil {
		return err
	}
	return tarWriter.Close()
}

// Component verifies pkg, pulls its component into a temporary
// directory, and returns the Stream writing its files as a gzipped
// tarball, and a func removing them, to call once it's written. It fails
// with ErrVerify if pkg doesn't verify, before writing anything.
func (d *Downloader) Component(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package, component catalog.Component) (Stream, func(), error) {
	opts, err := d.options()
	if err != nil {
		return nil, nil, err
	}
	if err := verify(ctx, target, pkg, opts); err != nil {
		return nil, nil, err
	}

	temp, err := os.MkdirTemp(d.cacheDir, "component-*")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(temp) }
	dir := filepath.Join(temp, "files")
	into := pull.ComponentOptions{
		Dir: dir,
	}
	opts.Verify = nil
	opts.VerifyProvenance = nil
	if _, err := pull.PullComponent(ctx, target, pkg.Ref(), component.Purl, into, opts); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("pull %s from %s: %w", component.Purl, pkg.Ref(), err)
	}

	stream := func(w io.Writer) error {
		return writeTarGz(w, dir)
	}
	return stream, cleanup, nil
}

// writeTarGz writes the files under dir to w as a gzipped tarball, by
// their paths relative to dir.
func writeTarGz(w io.Writer, dir string) error {
	gzipWriter := gzip.NewWriter(w)
	tarWriter := tar.NewWriter(gzipWriter)
	if err := writeTree(tarWriter, dir, "."); err != nil {
		return err
	}
	if err := tarWriter.Close(); err != nil {
		return err
	}
	return gzipWriter.Close()
}

// writeTree writes what's under the subdirectory sub of dir to tarWriter,
// by its paths relative to dir.
func writeTree(tarWriter *tar.Writer, dir, sub string) error {
	top := filepath.Join(dir, sub)
	return filepath.WalkDir(top, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(relative)
		if entry.IsDir() {
			header.Name += "/"
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		_, err = io.Copy(tarWriter, file)
		return err
	})
}

// lock returns the lock of the cache directory dir.
func (d *Downloader) lock(dir string) *sync.RWMutex {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	lock, ok := d.locks[dir]
	if !ok {
		lock = &sync.RWMutex{}
		d.locks[dir] = lock
	}
	return lock
}

// touch marks a cache directory as just used.
func touch(dir string) {
	now := time.Now()
	_ = os.Chtimes(filepath.Join(dir, copiedMarker), now, now)
}

// cached is one package's cache directory.
type cached struct {
	dir  string
	size int64
	used time.Time
}

// evict removes the least recently used packages from the cache until
// it's under maxSize again, keeping keep, the one just copied, and any
// in use.
func (d *Downloader) evict(keep string) {
	entries, err := os.ReadDir(d.cacheDir)
	if err != nil {
		return
	}
	var packages []cached
	var total int64
	for _, entry := range entries {
		dir := filepath.Join(d.cacheDir, entry.Name())
		marker, err := os.Stat(filepath.Join(dir, copiedMarker))
		if !entry.IsDir() || err != nil {
			continue
		}
		size := dirSize(dir)
		total += size
		pulled := cached{
			dir:  dir,
			size: size,
			used: marker.ModTime(),
		}
		packages = append(packages, pulled)
	}
	slices.SortFunc(packages, func(a, b cached) int { return a.used.Compare(b.used) })
	for _, oldest := range packages {
		if total <= d.maxSize {
			return
		}
		if oldest.dir == keep {
			continue
		}
		lock := d.lock(oldest.dir)
		if !lock.TryLock() {
			continue
		}
		if err := os.RemoveAll(oldest.dir); err == nil {
			total -= oldest.size
			d.logger.Debug("removed cached download", "dir", oldest.dir, "size", oldest.size)
		}
		lock.Unlock()
	}
}

// dirSize totals the sizes of the files under dir.
func dirSize(dir string) int64 {
	var size int64
	_ = filepath.WalkDir(dir, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if info, err := entry.Info(); err == nil {
			size += info.Size()
		}
		return nil
	})
	return size
}

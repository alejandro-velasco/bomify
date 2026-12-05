package catalog

import (
	"context"
	"errors"
	"fmt"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/package-url/packageurl-go"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"

	"github.com/platform-tooling/bomify/internal/oci/pull"
	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/sbom"
)

// ErrNotFound is the error of a tag or digest a repository doesn't have.
var ErrNotFound = errors.New("not found")

// Package is a bomify package in a repository, as its index and SBOM
// describe it.
type Package struct {
	Repository string
	Digest     digest.Digest
	// Descriptor is the package's index's, the subject of its signatures
	// and reports.
	Descriptor ocispec.Descriptor
	// Name and Version are the SBOM's metadata.component's, or "" for an
	// SBOM without one.
	Name    string
	Version string
	// Created is as Tag.Created.
	Created time.Time
	// Components are the SBOM's, in its order.
	Components []Component
}

// Ref is the package's pinned reference, "<repository>@<digest>".
func (p *Package) Ref() string {
	return p.Repository + "@" + p.Digest.String()
}

// Component is one component of a Package.
type Component struct {
	Name    string
	Version string
	Purl    string
	// Type is the purl's type, such as "oci" or "helm", or "" if the purl
	// doesn't parse.
	Type string
	// Platform is "<os>/<arch>" from the purl's qualifiers, telling apart
	// a package's builds of one component for several platforms, or "" if
	// it has neither.
	Platform string
	// Files is how many files the package's files map has for it, and
	// Size their total size in bytes.
	Files int
	Size  int64
	// Reference is where push tagged the component's own manifest beside
	// the package, such as "registry.example.com/team/app/helm/web:1.0",
	// or "" if the index doesn't say.
	Reference string
	// Digest is the component's manifest in the package, or "" for a
	// component with none, whose files are the SBOM manifest's.
	Digest digest.Digest
}

// Resolve resolves tag in repository to the digest of what it names,
// from the repository's tags if they're cached and fresh.
func (c *Catalog) Resolve(ctx context.Context, repository, tag string) (digest.Digest, error) {
	c.mutex.Lock()
	cached, ok := c.tags[repository]
	c.mutex.Unlock()
	age := c.now().Sub(cached.read)
	if ok && age < c.tagTTL {
		for _, listed := range cached.tags {
			if listed.Name == tag && listed.Digest != "" {
				return listed.Digest, nil
			}
		}
	}

	repo, err := c.repository(repository)
	if err != nil {
		return "", err
	}
	desc, err := repo.Resolve(ctx, tag)
	if errors.Is(err, errdef.ErrNotFound) {
		return "", fmt.Errorf("%s:%s: %w", repository, tag, ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("resolve %s:%s: %w", repository, tag, err)
	}
	return desc.Digest, nil
}

// TagsOf returns the tags of repository that name dgst, as last listed,
// without reading the registry: none if its tags haven't been listed.
func (c *Catalog) TagsOf(repository string, dgst digest.Digest) []string {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	var names []string
	for _, tag := range c.tags[repository].tags {
		if tag.Digest == dgst {
			names = append(names, tag.Name)
		}
	}
	return names
}

// CachedPackage returns the package dgst names in repository if it's
// already been read, without reading it.
func (c *Catalog) CachedPackage(repository string, dgst digest.Digest) (*Package, bool) {
	key := repository + "@" + dgst.String()
	c.mutex.Lock()
	defer c.mutex.Unlock()
	pkg, ok := c.packages[key]
	return pkg, ok
}

// Package reads the package dgst names in repository, once per digest.
// It fails with ErrNotFound if the repository has no such digest, and
// ErrNotPackage if it isn't a bomify package.
func (c *Catalog) Package(ctx context.Context, repository string, dgst digest.Digest) (*Package, error) {
	key := repository + "@" + dgst.String()
	c.mutex.Lock()
	cached, ok := c.packages[key]
	c.mutex.Unlock()
	if ok {
		return cached, nil
	}

	pkg, err := c.readPackage(ctx, repository, dgst)
	if err != nil {
		return nil, err
	}
	c.mutex.Lock()
	c.packages[key] = pkg
	c.mutex.Unlock()
	return pkg, nil
}

// Read reads the package dgst names in repository, as Package does, but
// without caching it, for reading a registry's every package once.
func (c *Catalog) Read(ctx context.Context, repository string, dgst digest.Digest) (*Package, error) {
	return c.readPackage(ctx, repository, dgst)
}

// readPackage reads the package dgst names in repository.
func (c *Catalog) readPackage(ctx context.Context, repository string, dgst digest.Digest) (*Package, error) {
	repo, err := c.repository(repository)
	if err != nil {
		return nil, err
	}
	ref := repository + "@" + dgst.String()
	desc, err := repo.Resolve(ctx, ref)
	if errors.Is(err, errdef.ErrNotFound) {
		return nil, fmt.Errorf("%s: %w", ref, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", ref, err)
	}
	if desc.MediaType != ocispec.MediaTypeImageIndex {
		return nil, fmt.Errorf("%s: %w", ref, ErrNotPackage)
	}
	index, err := transfer.FetchPackage(ctx, repo, desc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", ref, ErrNotPackage, err)
	}
	listed, err := pull.Components(ctx, repo, ref)
	if err != nil {
		return nil, fmt.Errorf("read components of %s: %w", ref, err)
	}
	metadata, err := readMetadata(ctx, repo, index.SBOMManifest.Config)
	if err != nil {
		return nil, fmt.Errorf("read sbom of %s: %w", ref, err)
	}

	annotation := index.Index.Annotations[ocispec.AnnotationCreated]
	created := parseCreated(annotation)
	described := components(listed, index.Components)
	pkg := &Package{
		Repository: repository,
		Digest:     desc.Digest,
		Descriptor: desc,
		Created:    created,
		Components: described,
	}
	if metadata != nil {
		pkg.Name = metadata.Name
		pkg.Version = metadata.Version
	}
	return pkg, nil
}

// components describes listed, finding each one's manifest among the
// index's manifests by purl.
func components(listed []pull.PackageComponent, manifests []ocispec.Descriptor) []Component {
	digests := map[string]digest.Digest{}
	for _, manifest := range manifests {
		digests[manifest.Annotations[transfer.AnnotationPurl]] = manifest.Digest
	}
	described := make([]Component, 0, len(listed))
	for _, entry := range listed {
		purlType := ""
		platform := ""
		if purl, err := packageurl.FromString(entry.Component.PackageURL); err == nil {
			purlType = purl.Type
			platform = purlPlatform(purl)
		}
		component := Component{
			Name:      entry.Component.Name,
			Version:   entry.Component.Version,
			Purl:      entry.Component.PackageURL,
			Type:      purlType,
			Platform:  platform,
			Files:     len(entry.Files.Files),
			Size:      entry.Files.Size(),
			Reference: entry.Reference,
			Digest:    digests[entry.Component.PackageURL],
		}
		described = append(described, component)
	}
	return described
}

// purlPlatform is "<os>/<arch>" from purl's qualifiers, either alone if
// it has only one, or "" if it has neither.
func purlPlatform(purl packageurl.PackageURL) string {
	qualifiers := purl.Qualifiers.Map()
	osName := qualifiers["os"]
	arch := qualifiers["arch"]
	if osName != "" && arch != "" {
		return osName + "/" + arch
	}
	return osName + arch
}

// readMetadata reads the package's SBOM, the SBOM manifest's config desc,
// and returns its metadata.component, or nil if it has none.
func readMetadata(ctx context.Context, repo Repository, desc ocispec.Descriptor) (*cdx.Component, error) {
	data, err := content.FetchAll(ctx, repo, desc)
	if err != nil {
		return nil, err
	}
	bom, err := sbom.LoadBytes(data)
	if err != nil {
		return nil, err
	}
	if bom.Metadata == nil {
		return nil, nil
	}
	return bom.Metadata.Component, nil
}

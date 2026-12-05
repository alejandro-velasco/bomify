// Package catalog reads the packages in the repositories bomify serve
// browses, caching what it reads: a tag's package for a while, since a tag
// can move, and anything read by digest for good, since it can't.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/sync/errgroup"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry"
	"oras.land/oras-go/v2/registry/remote/errcode"

	"github.com/platform-tooling/bomify/internal/oci/transfer"
)

// Repository is what the catalog reads a repository through: a
// remote.Repository, or in tests an OCI image layout.
type Repository interface {
	oras.ReadOnlyTarget
	registry.TagLister
}

// Opener opens the repository a catalog reads, by name, such as
// "registry.example.com/team/app".
type Opener func(repository string) (Repository, error)

// ErrNotPackage is the error of a tag that names something other than a
// bomify package, such as an image pushed to the same repository.
var ErrNotPackage = errors.New("not a bomify package")

// resolveConcurrency bounds how many of a repository's tags are resolved
// at once.
const resolveConcurrency = 8

// Tag is one tag of a repository, and the package it names.
type Tag struct {
	Name   string
	Digest digest.Digest
	// Created is when the package was built, from its index's
	// org.opencontainers.image.created annotation, or the zero time if it
	// has none, or has the Unix epoch, which push records for an SBOM with
	// no timestamp.
	Created time.Time
	// Err is why the tag's package couldn't be read, such as
	// ErrNotPackage, or nil.
	Err error
}

// Catalog reads repositories through an Opener, caching what it reads.
// It's safe for concurrent use.
type Catalog struct {
	open   Opener
	tagTTL time.Duration
	now    func() time.Time

	mutex        sync.Mutex
	repositories map[string]Repository
	tags         map[string]cachedTags
	created      map[digest.Digest]time.Time
	// packages are by pinned reference, "<repository>@<digest>".
	packages map[string]*Package
}

// cachedTags is a repository's tags, as read at read.
type cachedTags struct {
	tags []Tag
	read time.Time
}

// New returns a Catalog that opens repositories with open, and lists a
// repository's tags again once tagTTL has passed since it last did.
func New(open Opener, tagTTL time.Duration) *Catalog {
	catalog := &Catalog{
		open:         open,
		tagTTL:       tagTTL,
		now:          time.Now,
		repositories: map[string]Repository{},
		tags:         map[string]cachedTags{},
		created:      map[digest.Digest]time.Time{},
		packages:     map[string]*Package{},
	}
	return catalog
}

// Forget drops repository's cached tags, so Tags lists them again, as
// when the registry says they changed.
func (c *Catalog) Forget(repository string) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	delete(c.tags, repository)
}

// Tags lists repository's tags, newest package first, then by name. Tags
// of the OCI referrers tag schema ("sha256-<digest>"), which name a
// package's signatures and reports rather than a package, are left out.
func (c *Catalog) Tags(ctx context.Context, repository string) ([]Tag, error) {
	c.mutex.Lock()
	cached, ok := c.tags[repository]
	c.mutex.Unlock()
	age := c.now().Sub(cached.read)
	if ok && age < c.tagTTL {
		return cached.tags, nil
	}

	repo, err := c.repository(repository)
	if err != nil {
		return nil, err
	}
	names, err := listTags(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("list tags of %s: %w", repository, err)
	}

	tags := make([]Tag, len(names))
	var group errgroup.Group
	group.SetLimit(resolveConcurrency)
	for index, name := range names {
		group.Go(func() error {
			tags[index] = c.readTag(ctx, repo, name)
			return nil
		})
	}
	_ = group.Wait()
	slices.SortStableFunc(tags, func(a, b Tag) int {
		if byCreated := b.Created.Compare(a.Created); byCreated != 0 {
			return byCreated
		}
		return strings.Compare(a.Name, b.Name)
	})

	entry := cachedTags{
		tags: tags,
		read: c.now(),
	}
	c.mutex.Lock()
	c.tags[repository] = entry
	c.mutex.Unlock()
	return tags, nil
}

// Repository opens repository, once, for reading what the catalog
// doesn't, such as a package's referrers.
func (c *Catalog) Repository(repository string) (Repository, error) {
	return c.repository(repository)
}

// repository opens repository, once.
func (c *Catalog) repository(repository string) (Repository, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if repo, ok := c.repositories[repository]; ok {
		return repo, nil
	}
	repo, err := c.open(repository)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", repository, err)
	}
	c.repositories[repository] = repo
	return repo, nil
}

// listTags lists repo's tags, leaving out the referrers tag schema's.
func listTags(ctx context.Context, repo Repository) ([]string, error) {
	var names []string
	err := repo.Tags(ctx, "", func(tags []string) error {
		for _, name := range tags {
			if !strings.HasPrefix(name, "sha256-") {
				names = append(names, name)
			}
		}
		return nil
	})
	if isNotFound(err) {
		return nil, nil
	}
	return names, err
}

// isNotFound reports whether err says a repository doesn't exist, as a
// registry says of one nothing has been pushed to yet.
func isNotFound(err error) bool {
	if errors.Is(err, errdef.ErrNotFound) {
		return true
	}
	var response *errcode.ErrorResponse
	return errors.As(err, &response) && response.StatusCode == http.StatusNotFound
}

// readTag resolves the tag name in repo, and reads when its package was
// built.
func (c *Catalog) readTag(ctx context.Context, repo Repository, name string) Tag {
	tag := Tag{Name: name}
	desc, err := repo.Resolve(ctx, name)
	if err != nil {
		tag.Err = fmt.Errorf("resolve: %w", err)
		return tag
	}
	tag.Digest = desc.Digest
	tag.Created, tag.Err = c.readCreated(ctx, repo, desc)
	return tag
}

// readCreated reads when the package desc names was built, once per
// digest, failing with ErrNotPackage if desc isn't a bomify package's
// index.
func (c *Catalog) readCreated(ctx context.Context, repo Repository, desc ocispec.Descriptor) (time.Time, error) {
	c.mutex.Lock()
	created, ok := c.created[desc.Digest]
	c.mutex.Unlock()
	if ok {
		return created, nil
	}

	if desc.MediaType != ocispec.MediaTypeImageIndex {
		return time.Time{}, ErrNotPackage
	}
	pkg, err := transfer.FetchPackage(ctx, repo, desc)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %w", ErrNotPackage, err)
	}
	annotation := pkg.Index.Annotations[ocispec.AnnotationCreated]
	created = parseCreated(annotation)

	c.mutex.Lock()
	c.created[desc.Digest] = created
	c.mutex.Unlock()
	return created, nil
}

// parseCreated parses an org.opencontainers.image.created annotation,
// returning the zero time for one that's missing, malformed, or the Unix
// epoch.
func parseCreated(annotation string) time.Time {
	created, err := time.Parse(time.RFC3339, annotation)
	if err != nil || created.Unix() == 0 {
		return time.Time{}
	}
	return created.UTC()
}

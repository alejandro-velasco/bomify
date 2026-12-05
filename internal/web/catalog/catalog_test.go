package catalog

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/oci"
	"oras.land/oras-go/v2/registry/remote/errcode"

	"github.com/platform-tooling/bomify/internal/web/webtest"
)

// countingRepository counts how often its tags are listed.
type countingRepository struct {
	webtest.Registry
	lists int
}

func (r *countingRepository) Tags(ctx context.Context, last string, fn func(tags []string) error) error {
	r.lists++
	return r.Registry.Tags(ctx, last, fn)
}

func newCatalog(store *oci.Store, ttl time.Duration) (*Catalog, *countingRepository) {
	registry := webtest.Registry{Store: store}
	repo := &countingRepository{Registry: registry}
	open := func(string) (Repository, error) { return repo, nil }
	return New(open, ttl), repo
}

func TestTagsNewestFirstWithoutReferrerTags(t *testing.T) {
	store := webtest.NewStore(t)
	older := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Timestamp:  "2026-01-01T00:00:00Z",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	newer := older
	newer.Version = "2.0"
	newer.Timestamp = "2026-02-01T00:00:00Z"
	olderDesc := webtest.Push(t, store, "1.0", older)
	newerDesc := webtest.Push(t, store, "2.0", newer)
	// A tag of the referrers tag schema, as a registry without the
	// Referrers API has for a package's signatures.
	if err := store.Tag(context.Background(), olderDesc, "sha256-"+olderDesc.Digest.Encoded()); err != nil {
		t.Fatalf("tag referrers schema: %v", err)
	}
	catalog, _ := newCatalog(store, time.Minute)

	tags, err := catalog.Tags(context.Background(), webtest.Repository)
	if err != nil {
		t.Fatalf("Tags() error = %v", err)
	}

	if len(tags) != 2 {
		t.Fatalf("Tags() = %d tags, want 2 (no referrers schema tag): %+v", len(tags), tags)
	}
	for index, want := range []struct {
		name    string
		desc    ocispec.Descriptor
		created string
	}{
		{"2.0", newerDesc, "2026-02-01T00:00:00Z"},
		{"1.0", olderDesc, "2026-01-01T00:00:00Z"},
	} {
		got := tags[index]
		if got.Name != want.name || got.Digest != want.desc.Digest || got.Err != nil {
			t.Errorf("tag %d = %+v, want %s at %s", index, got, want.name, want.desc.Digest)
		}
		if created := got.Created.Format(time.RFC3339); created != want.created {
			t.Errorf("tag %s created = %s, want %s", got.Name, created, want.created)
		}
	}
}

func TestTagsMarksWhatIsNotAPackage(t *testing.T) {
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	webtest.Push(t, store, "1.0", pkg)
	// A manifest that isn't a package's, as if something else were pushed
	// to the same repository.
	other, err := oras.PushBytes(context.Background(), store, ocispec.MediaTypeImageManifest, []byte(`{"schemaVersion":2}`))
	if err != nil {
		t.Fatalf("push other: %v", err)
	}
	if err := store.Tag(context.Background(), other, "image"); err != nil {
		t.Fatalf("tag other: %v", err)
	}
	catalog, _ := newCatalog(store, time.Minute)

	tags, err := catalog.Tags(context.Background(), webtest.Repository)
	if err != nil {
		t.Fatalf("Tags() error = %v", err)
	}

	byName := map[string]Tag{}
	for _, tag := range tags {
		byName[tag.Name] = tag
	}
	if !errors.Is(byName["image"].Err, ErrNotPackage) {
		t.Errorf("image: Err = %v, want ErrNotPackage", byName["image"].Err)
	}
	if byName["1.0"].Err != nil {
		t.Errorf("1.0: Err = %v, want nil", byName["1.0"].Err)
	}
	if !byName["1.0"].Created.IsZero() {
		t.Errorf("1.0: Created = %v, want the zero time for an SBOM with no timestamp", byName["1.0"].Created)
	}
}

func TestTagsAreListedAgainOnlyAfterTheirTTL(t *testing.T) {
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	webtest.Push(t, store, "1.0", pkg)
	catalog, repo := newCatalog(store, time.Minute)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	catalog.now = func() time.Time { return now }
	ctx := context.Background()

	for _, step := range []struct {
		advance   time.Duration
		wantLists int
	}{
		{0, 1},
		{30 * time.Second, 1},
		{31 * time.Second, 2},
	} {
		now = now.Add(step.advance)
		if _, err := catalog.Tags(ctx, webtest.Repository); err != nil {
			t.Fatalf("Tags() error = %v", err)
		}
		if repo.lists != step.wantLists {
			t.Errorf("after %v more: listed %d times, want %d", step.advance, repo.lists, step.wantLists)
		}
	}
}

// missingRepository is a repository nothing has been pushed to.
type missingRepository struct {
	webtest.Registry
}

func (missingRepository) Tags(context.Context, string, func(tags []string) error) error {
	response := &errcode.ErrorResponse{
		Method:     http.MethodGet,
		StatusCode: http.StatusNotFound,
	}
	return response
}

func TestTagsOfARepositoryNothingIsPushedToAreNone(t *testing.T) {
	repo := missingRepository{
		Registry: webtest.Registry{Store: webtest.NewStore(t)},
	}
	open := func(string) (Repository, error) { return repo, nil }
	catalog := New(open, time.Minute)

	tags, err := catalog.Tags(context.Background(), webtest.Repository)

	if err != nil || len(tags) != 0 {
		t.Errorf("Tags() = %v, %v, want none", tags, err)
	}
}

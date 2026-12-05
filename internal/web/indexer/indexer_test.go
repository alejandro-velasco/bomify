package indexer

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"oras.land/oras-go/v2/content/oci"
	"oras.land/oras-go/v2/registry/remote/errcode"

	"github.com/platform-tooling/bomify/internal/testutil/pgtest"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/index"
	"github.com/platform-tooling/bomify/internal/web/webtest"
)

func TestMain(m *testing.M) {
	pgtest.Main(m)
}

func TestParseScope(t *testing.T) {
	for _, test := range []struct {
		scope   string
		want    Scope
		wantErr bool
	}{
		{scope: "registry.example.com", want: Scope{Registry: "registry.example.com"}},
		{scope: "localhost:5000/team", want: Scope{Registry: "localhost:5000", Prefix: "team"}},
		{scope: "registry.example.com/team/llm/", want: Scope{Registry: "registry.example.com", Prefix: "team/llm"}},
		{scope: "registry.example.com/team:1.0", wantErr: true},
		{scope: "registry.example.com/Team", wantErr: true},
	} {
		got, err := ParseScope(test.scope)
		if (err != nil) != test.wantErr || got != test.want {
			t.Errorf("ParseScope(%q) = %+v, %v; want %+v, error %t", test.scope, got, err, test.want, test.wantErr)
		}
	}
}

func TestScopeContains(t *testing.T) {
	team := Scope{Registry: "registry.example.com", Prefix: "team"}
	whole := Scope{Registry: "registry.example.com"}
	for _, test := range []struct {
		scope      Scope
		repository string
		want       bool
	}{
		{team, "registry.example.com/team", true},
		{team, "registry.example.com/team/app", true},
		{team, "registry.example.com/teammate/app", false},
		{team, "other.example.com/team/app", false},
		{whole, "registry.example.com/anything/at/all", true},
		{whole, "registry.example.com.evil/app", false},
	} {
		if got := test.scope.Contains(test.repository); got != test.want {
			t.Errorf("%s.Contains(%q) = %t, want %t", test.scope, test.repository, got, test.want)
		}
	}
}

// catalogAPI is a registry's catalog, sorted, served two names a page,
// recording how many names it served.
type catalogAPI struct {
	names  []string
	served int
}

func (c *catalogAPI) Repositories(ctx context.Context, last string, fn func(repos []string) error) error {
	sorted := slices.Sorted(slices.Values(c.names))
	start, _ := slices.BinarySearch(sorted, last)
	if start < len(sorted) && sorted[start] == last {
		start++
	}
	for start < len(sorted) {
		end := min(start+2, len(sorted))
		page := sorted[start:end]
		c.served += len(page)
		if err := fn(page); err != nil {
			return err
		}
		start = end
	}
	return nil
}

// repositories serves one package's store as each of names' repository,
// and every other repository as missing.
type repositories struct {
	store *oci.Store
	names []string
}

func (r *repositories) open(repository string) (catalog.Repository, error) {
	registry := webtest.Registry{Store: r.store}
	if !slices.Contains(r.names, repository) {
		return missing{Registry: registry}, nil
	}
	return registry, nil
}

// missing is a repository the registry doesn't know.
type missing struct {
	webtest.Registry
}

func (missing) Tags(context.Context, string, func(tags []string) error) error {
	response := &errcode.ErrorResponse{
		Method:     http.MethodGet,
		StatusCode: http.StatusNotFound,
	}
	return response
}

func newIndexer(t *testing.T, api *catalogAPI, served *repositories, scopes ...Scope) (*Indexer, *index.Store) {
	t.Helper()
	store, err := index.Open(context.Background(), pgtest.URL(), pgtest.Schema(t))
	if err != nil {
		t.Fatalf("index.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	opts := Options{
		Store:    store,
		Catalog:  catalog.New(served.open, time.Minute),
		Scopes:   scopes,
		Registry: func(string) (Lister, error) { return api, nil },
		Settle:   10 * time.Millisecond,
		Logger:   slog.New(slog.DiscardHandler),
	}
	return New(opts), store
}

func pushedStore(t *testing.T) *oci.Store {
	t.Helper()
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	webtest.Push(t, store, "1.0", pkg)
	return store
}

func TestRepositoriesSeeksToTheScopeAndStopsPastIt(t *testing.T) {
	api := &catalogAPI{
		names: []string{"aardvark", "team-b/app", "team.c/app", "team/app", "team/llm/serving", "teammate/app", "zoo/1", "zoo/2", "zoo/3", "zoo/4"},
	}
	indexer, _ := newIndexer(t, api, &repositories{})
	scope := Scope{Registry: "registry.example.com", Prefix: "team"}

	found, err := indexer.Repositories(context.Background(), scope)
	if err != nil {
		t.Fatalf("Repositories() error = %v", err)
	}

	want := []string{"registry.example.com/team", "registry.example.com/team/app", "registry.example.com/team/llm/serving"}
	if !slices.Equal(found, want) {
		t.Errorf("found %v, want %v", found, want)
	}
	// It read from team/ to the page holding teammate/app, not the whole
	// catalog.
	if api.served > 4 {
		t.Errorf("served %d names, want no more than the 4 from team/ on", api.served)
	}
}

func TestCrawlIndexesTheScopesPackagesAndForgetsWhatsGone(t *testing.T) {
	ctx := context.Background()
	api := &catalogAPI{
		names: []string{"team/app", "team/gone", "other/app"},
	}
	served := &repositories{
		store: pushedStore(t),
		names: []string{"registry.example.com/team/app", "registry.example.com/team/gone", "registry.example.com/other/app"},
	}
	indexer, store := newIndexer(t, api, served, Scope{Registry: "registry.example.com", Prefix: "team"})

	if err := indexer.Crawl(ctx); err != nil {
		t.Fatalf("Crawl() error = %v", err)
	}
	results, err := store.Search(ctx, index.Query{Limit: 10})
	if err != nil {
		t.Fatalf("Search() error = %v", err)
	}
	var found []string
	for _, result := range results.Results {
		found = append(found, result.Repository+":"+result.Tag+" "+result.Name)
	}
	want := []string{"registry.example.com/team/app:1.0 app", "registry.example.com/team/gone:1.0 app"}
	if !slices.Equal(found, want) {
		t.Errorf("indexed %v, want %v", found, want)
	}

	// team/gone is deleted: the next crawl forgets it.
	api.names = []string{"team/app", "other/app"}
	served.names = []string{"registry.example.com/team/app", "registry.example.com/other/app"}
	if err := indexer.Crawl(ctx); err != nil {
		t.Fatalf("Crawl() again error = %v", err)
	}
	indexed, err := store.Repositories(ctx, func(string) bool { return true })
	if err != nil || !slices.Equal(indexed, []string{"registry.example.com/team/app"}) {
		t.Errorf("indexed repositories %v, %v; want only team/app", indexed, err)
	}
}

func TestChangedIndexesARepositoryInItsScopes(t *testing.T) {
	api := &catalogAPI{}
	served := &repositories{
		store: pushedStore(t),
		names: []string{"registry.example.com/team/app", "registry.example.com/other/app"},
	}
	indexer, store := newIndexer(t, api, served, Scope{Registry: "registry.example.com", Prefix: "team"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go indexer.Run(ctx)

	indexer.Changed("registry.example.com/other/app")
	indexer.Changed("registry.example.com/team/app")

	deadline := time.Now().Add(5 * time.Second)
	for {
		indexed, err := store.Repositories(ctx, func(string) bool { return true })
		if err != nil {
			t.Fatalf("Repositories() error = %v", err)
		}
		if slices.Equal(indexed, []string{"registry.example.com/team/app"}) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("indexed %v, want only team/app", indexed)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestIndexRecordsWhatIsntAPackageOnce(t *testing.T) {
	ctx := context.Background()
	store := webtest.NewStore(t)
	// An image, not a package: a manifest, not an index.
	desc := webtest.PushImage(t, store, "image")
	served := &repositories{
		store: store,
		names: []string{"registry.example.com/team/image"},
	}
	indexer, index := newIndexer(t, &catalogAPI{}, served)

	if err := indexer.Index(ctx, "registry.example.com/team/image"); err != nil {
		t.Fatalf("Index() error = %v", err)
	}

	if known, _ := index.Known(ctx, "registry.example.com/team/image", desc.Digest); !known {
		t.Error("the image isn't known, so it'd be read again")
	}
	if !strings.HasPrefix(desc.Digest.String(), "sha256:") {
		t.Errorf("digest %s", desc.Digest)
	}
}

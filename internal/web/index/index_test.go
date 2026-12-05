package index

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/platform-tooling/bomify/internal/testutil/pgtest"
	"github.com/platform-tooling/bomify/internal/web/catalog"
)

func TestMain(m *testing.M) {
	pgtest.Main(m)
}

func openStore(t *testing.T) *Store {
	t.Helper()
	return openSchema(t, pgtest.Schema(t))
}

// openSchema opens the index in schema, closed when t ends.
func openSchema(t *testing.T, schema string) *Store {
	t.Helper()
	store, err := Open(context.Background(), pgtest.URL(), schema)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func digestOf(name string) digest.Digest {
	return digest.FromString(name)
}

// putPackage indexes a package in repository, tagged tags, with one
// component of each of components, as "name:type".
func putPackage(t *testing.T, store *Store, repository, name string, created time.Time, tags []string, components ...string) digest.Digest {
	t.Helper()
	ctx := context.Background()
	pkg := &catalog.Package{
		Repository: repository,
		Digest:     digestOf(repository + "/" + name),
		Name:       name,
		Version:    "1.0",
		Created:    created,
	}
	for _, component := range components {
		componentName, componentType, _ := strings.Cut(component, ":")
		entry := catalog.Component{
			Name: componentName,
			Type: componentType,
			Purl: "pkg:" + componentType + "/" + componentName + "@1",
		}
		pkg.Components = append(pkg.Components, entry)
	}
	if err := store.PutPackage(ctx, pkg); err != nil {
		t.Fatalf("PutPackage() error = %v", err)
	}
	named := map[string]digest.Digest{}
	for _, tag := range tags {
		named[tag] = pkg.Digest
	}
	if err := store.SetTags(ctx, repository, named); err != nil {
		t.Fatalf("SetTags() error = %v", err)
	}
	return pkg.Digest
}

func refsOf(results *Results) []string {
	var refs []string
	for _, result := range results.Results {
		refs = append(refs, result.Repository+":"+result.Tag)
	}
	return refs
}

func search(t *testing.T, store *Store, query Query) *Results {
	t.Helper()
	if query.Limit == 0 {
		query.Limit = 100
	}
	results, err := store.Search(context.Background(), query)
	if err != nil {
		t.Fatalf("Search(%+v) error = %v", query, err)
	}
	return results
}

func TestSearch(t *testing.T) {
	store := openStore(t)
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	putPackage(t, store, "registry.example.com/team/gitlab", "gitlab", day, []string{"1.0.0"}, "gitlab-exporter:oci", "gitlab:helm")
	putPackage(t, store, "registry.example.com/team/llm", "llm-serving", day.Add(24*time.Hour), []string{"2.0", "latest"}, "vllm-openai:oci", "SmolLM2:huggingface")
	putPackage(t, store, "registry.example.com/other/app", "app", day.Add(-24*time.Hour), []string{"0.1"}, "app:oci")

	for _, test := range []struct {
		name  string
		query Query
		want  []string
	}{
		{
			name:  "everything, newest first",
			query: Query{},
			want:  []string{"registry.example.com/team/llm:2.0", "registry.example.com/team/llm:latest", "registry.example.com/team/gitlab:1.0.0", "registry.example.com/other/app:0.1"},
		},
		{
			name:  "a component's name, by prefix",
			query: Query{Text: "gitlab-exp"},
			want:  []string{"registry.example.com/team/gitlab:1.0.0"},
		},
		{
			name:  "a repository's last element",
			query: Query{Text: "llm"},
			want:  []string{"registry.example.com/team/llm:2.0", "registry.example.com/team/llm:latest"},
		},
		{
			// A search finds packages, so each of a package's tags is
			// listed, as each names it.
			name:  "a tag",
			query: Query{Text: "latest"},
			want:  []string{"registry.example.com/team/llm:2.0", "registry.example.com/team/llm:latest"},
		},
		{
			name:  "a piece of a hyphenated name",
			query: Query{Text: "exporter"},
			want:  []string{"registry.example.com/team/gitlab:1.0.0"},
		},
		{
			name:  "a purl",
			query: Query{Text: "pkg:huggingface/SmolLM2"},
			want:  []string{"registry.example.com/team/llm:2.0", "registry.example.com/team/llm:latest"},
		},
		{
			name:  "every word",
			query: Query{Text: "oci helm"},
			want:  []string{"registry.example.com/team/gitlab:1.0.0"},
		},
		{
			name:  "within a scope",
			query: Query{Scopes: []string{"registry.example.com/team"}},
			want:  []string{"registry.example.com/team/llm:2.0", "registry.example.com/team/llm:latest", "registry.example.com/team/gitlab:1.0.0"},
		},
		{
			name:  "a scope that's a repository",
			query: Query{Scopes: []string{"registry.example.com/other/app"}},
			want:  []string{"registry.example.com/other/app:0.1"},
		},
		{
			name:  "a scope's prefix isn't a path's",
			query: Query{Scopes: []string{"registry.example.com/te"}},
		},
		{
			name:  "by any of several repositories",
			query: Query{Repositories: []string{"registry.example.com/team/gitlab", "registry.example.com/other/app"}},
			want:  []string{"registry.example.com/team/gitlab:1.0.0", "registry.example.com/other/app:0.1"},
		},
		{
			name:  "by component type",
			query: Query{Types: []string{"huggingface", "helm"}},
			want:  []string{"registry.example.com/team/llm:2.0", "registry.example.com/team/llm:latest", "registry.example.com/team/gitlab:1.0.0"},
		},
		{
			name:  "a word that's no one's",
			query: Query{Text: "nothing"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			results := search(t, store, test.query)
			if got := refsOf(results); !slices.Equal(got, test.want) {
				t.Errorf("found %v, want %v", got, test.want)
			}
			if results.Matched != len(test.want) {
				t.Errorf("Matched = %d, want %d", results.Matched, len(test.want))
			}
		})
	}
}

func TestSearchCountsEachFieldsValues(t *testing.T) {
	store := openStore(t)
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	putPackage(t, store, "registry.example.com/team/gitlab", "gitlab", day, []string{"1.0.0", "latest"}, "gitlab:helm", "exporter:oci")
	llm := putPackage(t, store, "registry.example.com/team/llm", "llm-serving", day, []string{"2.0"}, "vllm:oci")
	ctx := context.Background()
	if err := store.SetSecurity(ctx, "registry.example.com/team/llm", llm, "Fail", "rules-1"); err != nil {
		t.Fatalf("SetSecurity() error = %v", err)
	}

	results := search(t, store, Query{Stamp: "rules-1", Security: []string{"fail"}})

	if got := refsOf(results); !slices.Equal(got, []string{"registry.example.com/team/llm:2.0"}) {
		t.Errorf("found %v, want the failing package", got)
	}
	// Counts ignore the filter's own choices, so each option shows how
	// many choosing it would find.
	wantSecurity := []Count{{NotChecked, 2}, {"Fail", 1}}
	if !slices.Equal(results.Security, wantSecurity) {
		t.Errorf("Security = %v, want %v", results.Security, wantSecurity)
	}
	wantRepositories := []Count{{"registry.example.com/team/gitlab", 2}, {"registry.example.com/team/llm", 1}}
	if !slices.Equal(results.Repositories, wantRepositories) {
		t.Errorf("Repositories = %v, want %v", results.Repositories, wantRepositories)
	}
	wantTypes := []Count{{"oci", 3}, {"helm", 2}}
	if !slices.Equal(results.Types, wantTypes) {
		t.Errorf("Types = %v, want %v", results.Types, wantTypes)
	}
	if results.Total != 3 {
		t.Errorf("Total = %d, want 3", results.Total)
	}

	// Under other rules, the judgement no longer counts.
	stale := search(t, store, Query{Stamp: "rules-2"})
	if want := []Count{{NotChecked, 3}}; !slices.Equal(stale.Security, want) {
		t.Errorf("Security under new rules = %v, want %v", stale.Security, want)
	}
}

func TestSetTagsForgetsWhatNoTagNames(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()
	repository := "registry.example.com/team/app"
	old := putPackage(t, store, repository, "app", time.Time{}, []string{"1.0"}, "tool:oci")
	newer := putPackage(t, store, repository, "app-next", time.Time{}, []string{"2.0"}, "tool:oci")

	// 1.0 moves to the newer package: the old one is untagged.
	tags := map[string]digest.Digest{
		"1.0": newer,
		"2.0": newer,
	}
	if err := store.SetTags(ctx, repository, tags); err != nil {
		t.Fatalf("SetTags() error = %v", err)
	}
	if known, _ := store.Known(ctx, repository, old); known {
		t.Error("the untagged package is still known")
	}
	if got := refsOf(search(t, store, Query{Text: "app-next"})); !slices.Equal(got, []string{repository + ":1.0", repository + ":2.0"}) {
		t.Errorf("found %v, want both tags of the newer package", got)
	}

	if err := store.Forget(ctx, repository); err != nil {
		t.Fatalf("Forget() error = %v", err)
	}
	if results := search(t, store, Query{}); results.Matched != 0 {
		t.Errorf("found %v after forgetting the repository", refsOf(results))
	}
	repositories, err := store.Repositories(ctx, func(string) bool { return true })
	if err != nil || len(repositories) != 0 {
		t.Errorf("Repositories() = %v, %v, want none", repositories, err)
	}
}

func TestAPackageThatIsntOneIsKnownButNotFound(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()
	repository := "registry.example.com/team/image"
	dgst := digestOf("image")

	if err := store.PutNotPackage(ctx, repository, dgst); err != nil {
		t.Fatalf("PutNotPackage() error = %v", err)
	}
	if err := store.SetTags(ctx, repository, map[string]digest.Digest{"1.0": dgst}); err != nil {
		t.Fatalf("SetTags() error = %v", err)
	}

	if known, _ := store.Known(ctx, repository, dgst); !known {
		t.Error("not known")
	}
	if results := search(t, store, Query{}); results.Matched != 0 {
		t.Errorf("found %v, want nothing", refsOf(results))
	}
}

func TestTheIndexOutlivesItsStore(t *testing.T) {
	schema := pgtest.Schema(t)
	store := openSchema(t, schema)
	putPackage(t, store, "registry.example.com/team/app", "app", time.Time{}, []string{"1.0"})
	if err := store.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	reopened := openSchema(t, schema)
	if results := search(t, reopened, Query{}); results.Matched != 1 {
		t.Errorf("found %d after reopening, want 1", results.Matched)
	}
}

func TestAnIndexOfAnotherFormatIsBuiltAfresh(t *testing.T) {
	schema := pgtest.Schema(t)
	store := openSchema(t, schema)
	putPackage(t, store, "registry.example.com/team/app", "app", time.Time{}, []string{"1.0"})
	if _, err := store.pool.Exec(context.Background(), `UPDATE format SET version = 0`); err != nil {
		t.Fatal(err)
	}

	reopened := openSchema(t, schema)
	if results := search(t, reopened, Query{}); results.Matched != 0 {
		t.Errorf("found %d in an index of another format, want it dropped", results.Matched)
	}
}

func TestSearchMatchesAnyTextAsItIs(t *testing.T) {
	store := openStore(t)
	putPackage(t, store, "registry.example.com/team/app", "App", time.Time{}, []string{"1.0"})

	for _, text := range []string{`APP`, `'`, `\`, `a'pp`, `:*`, `!app | app`, `app & (`} {
		results := search(t, store, Query{Text: text})
		if text == "APP" && results.Matched != 1 {
			t.Errorf("search %q found %d, want the package, ignoring case", text, results.Matched)
		}
		if text != "APP" && results.Matched != 0 {
			t.Errorf("search %q found %d, want nothing", text, results.Matched)
		}
	}
}

func TestStoresSharingAnIndexWriteOneAtATime(t *testing.T) {
	schema := pgtest.Schema(t)
	first := openSchema(t, schema)
	second := openSchema(t, schema)
	ctx := context.Background()

	// Both index the same repository at once, as two servers would.
	errs := make(chan error, 20)
	for i := range 10 {
		for _, store := range []*Store{first, second} {
			go func() {
				tags := map[string]digest.Digest{
					"1.0": digestOf(fmt.Sprint(i)),
				}
				errs <- store.SetTags(ctx, "registry.example.com/team/app", tags)
			}()
		}
	}
	for range 20 {
		if err := <-errs; err != nil {
			t.Errorf("SetTags() error = %v", err)
		}
	}
	repositories, err := second.Repositories(ctx, func(string) bool { return true })
	if err != nil || !slices.Equal(repositories, []string{"registry.example.com/team/app"}) {
		t.Errorf("Repositories() = %v, %v; want the one", repositories, err)
	}
}

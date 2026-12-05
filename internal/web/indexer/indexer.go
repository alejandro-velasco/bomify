// Package indexer keeps the web UI's index of a registry's packages: it
// crawls the repositories in its scopes, through a CNCF Distribution
// registry's catalog API, records each bomify package their tags name,
// and indexes a repository again whenever it's told the repository
// changed.
package indexer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
	"golang.org/x/sync/errgroup"

	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/index"
)

// Lister lists a registry's repositories, by name without its host,
// sorted, starting after last, a page at a time, as Distribution's
// catalog API does. *remote.Registry is one.
type Lister interface {
	Repositories(ctx context.Context, last string, fn func(repos []string) error) error
}

// Options are what an Indexer is made of.
type Options struct {
	// Store is the index it keeps, Catalog what it reads repositories
	// with, and Scopes what it indexes.
	Store   *index.Store
	Catalog *catalog.Catalog
	Scopes  []Scope
	// Registry opens a registry, by host, to list its repositories.
	Registry func(host string) (Lister, error)
	// Interval is how often it crawls every scope again, to catch any
	// change it wasn't told of.
	Interval time.Duration
	// Concurrency is how many repositories it indexes at once.
	Concurrency int
	// Settle is how long it waits, once told a repository changed, before
	// indexing it: a registry can notify of a push before what was pushed
	// can be read, and one push of a package notifies of many changes,
	// which it then indexes once.
	Settle time.Duration
	Logger *slog.Logger
}

// Indexer keeps an index of its scopes' packages. It's safe for
// concurrent use.
type Indexer struct {
	store       *index.Store
	catalog     *catalog.Catalog
	scopes      []Scope
	registry    func(host string) (Lister, error)
	interval    time.Duration
	concurrency int
	settle      time.Duration
	logger      *slog.Logger

	// changed holds a signal that queued has repositories to index.
	changed chan struct{}
	mutex   sync.Mutex
	queued  map[string]bool
	crawled time.Time
}

// defaultConcurrency is how many repositories an Indexer indexes at once,
// unless its options say otherwise.
const defaultConcurrency = 4

// defaultSettle is how long an Indexer waits to index a changed
// repository, unless its options say otherwise.
const defaultSettle = 2 * time.Second

// New returns an Indexer made of opts.
func New(opts Options) *Indexer {
	concurrency := opts.Concurrency
	if concurrency < 1 {
		concurrency = defaultConcurrency
	}
	settle := opts.Settle
	if settle <= 0 {
		settle = defaultSettle
	}
	indexer := &Indexer{
		store:       opts.Store,
		catalog:     opts.Catalog,
		scopes:      opts.Scopes,
		registry:    opts.Registry,
		interval:    opts.Interval,
		concurrency: concurrency,
		settle:      settle,
		logger:      opts.Logger,
		changed:     make(chan struct{}, 1),
		queued:      map[string]bool{},
	}
	return indexer
}

// Run crawls every scope, then again every Interval, and indexes each
// repository it's told changed, Settle after it's first told, until ctx is
// done.
func (x *Indexer) Run(ctx context.Context) {
	x.crawl(ctx)
	var tick <-chan time.Time
	if x.interval > 0 {
		ticker := time.NewTicker(x.interval)
		defer ticker.Stop()
		tick = ticker.C
	}
	// settled fires Settle after the first change since the queue was
	// last indexed; it's nil while there's none.
	var settled <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			x.crawl(ctx)
		case <-x.changed:
			if settled == nil {
				settled = time.After(x.settle)
			}
		case <-settled:
			settled = nil
			x.indexQueued(ctx)
		}
	}
}

// Changed tells the indexer repository changed, so it's indexed again
// soon. A repository outside its scopes is ignored.
func (x *Indexer) Changed(repository string) {
	if !Covers(x.scopes, repository) {
		return
	}
	x.mutex.Lock()
	x.queued[repository] = true
	x.mutex.Unlock()
	select {
	case x.changed <- struct{}{}:
	default:
	}
}

// Crawled is when the indexer last finished crawling every scope, or the
// zero time if it hasn't.
func (x *Indexer) Crawled() time.Time {
	x.mutex.Lock()
	defer x.mutex.Unlock()
	return x.crawled
}

// crawl crawls every scope, logging what fails.
func (x *Indexer) crawl(ctx context.Context) {
	started := time.Now()
	if err := x.Crawl(ctx); err != nil {
		x.logger.Error("crawl", "error", err)
		return
	}
	x.mutex.Lock()
	x.crawled = time.Now()
	x.mutex.Unlock()
	x.logger.Info("crawled", "scopes", len(x.scopes), "took", time.Since(started).Round(time.Millisecond))
}

// Crawl indexes every repository in every scope, and forgets each indexed
// one that's gone.
func (x *Indexer) Crawl(ctx context.Context) error {
	var errs []error
	for _, scope := range x.scopes {
		if err := x.crawlScope(ctx, scope); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", scope, err))
		}
	}
	return errors.Join(errs...)
}

func (x *Indexer) crawlScope(ctx context.Context, scope Scope) error {
	found, err := x.Repositories(ctx, scope)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, repository := range found {
		present[repository] = true
	}
	x.indexAll(ctx, found)

	indexed, err := x.store.Repositories(ctx, scope.Contains)
	if err != nil {
		return err
	}
	for _, repository := range indexed {
		if present[repository] {
			continue
		}
		x.logger.Info("forget repository", "repository", repository)
		if err := x.store.Forget(ctx, repository); err != nil {
			return err
		}
	}
	return nil
}

// indexAll indexes repositories, a few at once, logging each that fails.
func (x *Indexer) indexAll(ctx context.Context, repositories []string) {
	var group errgroup.Group
	group.SetLimit(x.concurrency)
	for _, repository := range repositories {
		group.Go(func() error {
			if err := x.Index(ctx, repository); err != nil {
				x.logger.Error("index repository", "repository", repository, "error", err)
			}
			return nil
		})
	}
	_ = group.Wait()
}

// indexQueued indexes every repository it's been told changed.
func (x *Indexer) indexQueued(ctx context.Context) {
	x.mutex.Lock()
	var repositories []string
	for repository := range x.queued {
		repositories = append(repositories, repository)
	}
	x.queued = map[string]bool{}
	x.mutex.Unlock()
	x.indexAll(ctx, repositories)
}

// errStop ends a catalog walk early.
var errStop = errors.New("stop")

// Repositories lists the repositories in scope, by full name. It seeks
// the registry's catalog straight to the scope's prefix, and stops at the
// first name past it, which a catalog sorted by name, as Distribution's
// is, makes everything in the scope. A prefix that's a repository itself
// is included, to be indexed if it has any tags.
func (x *Indexer) Repositories(ctx context.Context, scope Scope) ([]string, error) {
	lister, err := x.registry(scope.Registry)
	if err != nil {
		return nil, err
	}
	var found []string
	last := ""
	under := ""
	if scope.Prefix != "" {
		found = append(found, scope.Registry+"/"+scope.Prefix)
		under = scope.Prefix + "/"
		last = under
	}
	err = lister.Repositories(ctx, last, func(names []string) error {
		for _, name := range names {
			if !strings.HasPrefix(name, under) {
				return errStop
			}
			found = append(found, scope.Registry+"/"+name)
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, fmt.Errorf("list repositories: %w", err)
	}
	return found, nil
}

// Index reads repository's tags afresh, reads each package they name
// that the index hasn't, and records its tags.
func (x *Indexer) Index(ctx context.Context, repository string) error {
	x.catalog.Forget(repository)
	tags, err := x.catalog.Tags(ctx, repository)
	if err != nil {
		return err
	}
	named := map[string]digest.Digest{}
	for _, tag := range tags {
		if tag.Digest == "" {
			x.logger.Warn("skip tag", "repository", repository, "tag", tag.Name, "error", tag.Err)
			continue
		}
		known, err := x.store.Known(ctx, repository, tag.Digest)
		if err != nil {
			return err
		}
		if errors.Is(tag.Err, catalog.ErrNotPackage) {
			if !known {
				if err := x.store.PutNotPackage(ctx, repository, tag.Digest); err != nil {
					return err
				}
			}
			named[tag.Name] = tag.Digest
			continue
		}
		if tag.Err != nil {
			x.logger.Warn("skip tag", "repository", repository, "tag", tag.Name, "error", tag.Err)
			continue
		}
		if !known {
			pkg, err := x.catalog.Read(ctx, repository, tag.Digest)
			if err != nil {
				x.logger.Warn("skip package", "repository", repository, "tag", tag.Name, "error", err)
				continue
			}
			if err := x.store.PutPackage(ctx, pkg); err != nil {
				return err
			}
		}
		named[tag.Name] = tag.Digest
	}
	return x.store.SetTags(ctx, repository, named)
}

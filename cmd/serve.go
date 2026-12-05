package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/platform-tooling/bomify/internal/logging"
	"github.com/platform-tooling/bomify/internal/oci/repository"
	"github.com/platform-tooling/bomify/internal/web"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/download"
	"github.com/platform-tooling/bomify/internal/web/index"
	"github.com/platform-tooling/bomify/internal/web/indexer"
	"github.com/platform-tooling/bomify/internal/web/posture"
	"github.com/platform-tooling/bomify/internal/web/signers"
)

const serveShort = "Serve a web UI for browsing packages (experimental)"

const serveLong = `Experimental: serve's flags, pages, and behavior may change in any
release, without a major version.

Serve runs a read-only web server for searching and browsing the bomify
packages in the registries --registry names, and only those: a registry,
or a repository path in one, holding every repository under it. It
assumes a CNCF Distribution registry, whose catalog API it crawls, from
the path on, so the data directory's credentials for it must be allowed
to list the catalog (the registry:catalog:* scope, with token auth).

It keeps an index of their packages in --cache-dir, crawling them when
it starts, and again every --crawl-interval, reading only what's new.
With --hook-token-file, it also takes the registry's notifications, at
/hooks/distribution with "Authorization: Bearer <token>", and indexes a
repository again as soon as it's pushed to. Its home page searches the
index by package, component, purl, repository, or tag, to filter by
repository, security, signatures, and component type, and shows each
package's
components, with the commands that pull them, and its security posture:
whether the scan published with it passes the "bomify security policy"
rule that applies to it, with the VEX bomify pull would apply, from the
data directory and the package, summed up, with a page of its findings
to filter by severity, status, tool, component, and package type.
Reports a "bomify trust" rule can't verify count as none, as they do for
bomify pull. It also shows who
signed each package, as the "bomify trust" rule that applies to it
verifies them, each of the rule's signers in turn, and what its build
provenance says, verified by the same rule.

Each package downloads whole, as a tarball "bomify load" restores: the
package exactly as it's published, its signatures, reports, VEX, and
provenance included, so "bomify load" verifies it as "bomify pull"
would. Each component downloads on its own, as a gzipped tarball of its
files. A download is verified first, as "bomify pull" verifies a
package; one that fails is refused. Packages are copied once into
--cache-dir, which keeps the most recently downloaded, up to
--cache-size.

It reads registries with the data directory's credentials ("bomify
login"), and needs no login of its own, so serve it only where its
audience can reach it: it shows anything those credentials can read
under --registry.

A package's page reads the registry when it's requested, caching what it
reads: a tag's package for --tag-ttl, since a tag can move, and anything
read by digest for as long as it runs. The search page shows a package's
security and signatures once its page has been opened. It stops on SIGINT or SIGTERM, after
finishing the requests in flight.`

const serveExample = `  # Search a team's packages at http://localhost:8080
  bomify serve --registry registry.example.com/team

  # Search a whole registry, indexing each push as the registry notifies
  bomify serve --registry registry.example.com --hook-token-file /run/secrets/hook-token

  # Listen on another address, and crawl more often
  bomify serve --registry registry.example.com/team --listen 127.0.0.1:9000 --crawl-interval 5m`

// serveShutdownTimeout bounds how long serve waits for requests in flight
// once it's told to stop.
const serveShutdownTimeout = 10 * time.Second

// serveReadHeaderTimeout bounds how long a client may take to send a
// request's headers.
const serveReadHeaderTimeout = 10 * time.Second

type serveOptions struct {
	listen        string
	registries    []string
	tagTTL        time.Duration
	crawlInterval time.Duration
	hookTokenFile string
	cacheDir      string
	cacheSize     string
}

// defaultCrawlInterval is how often serve crawls its registries again.
const defaultCrawlInterval = 30 * time.Minute

// defaultServeCacheSize is how much of its download cache serve keeps.
const defaultServeCacheSize = "20GiB"

func serveCmd() *cobra.Command {
	opts := &serveOptions{}
	cmd := &cobra.Command{
		Use:     "serve",
		Short:   serveShort,
		Long:    serveLong,
		Example: serveExample,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := runServe(cmd, opts); err != nil {
				return fmt.Errorf("serve: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.listen, "listen", ":8080", "address to listen on, as host:port")
	cmd.Flags().StringArrayVar(&opts.registries, "registry", nil, "registry to serve, or a repository path in one, such as registry.example.com/team (repeatable; required)")
	cmd.Flags().DurationVar(&opts.tagTTL, "tag-ttl", time.Minute, "how long a package's page uses a repository's tags before listing them again")
	cmd.Flags().DurationVar(&opts.crawlInterval, "crawl-interval", defaultCrawlInterval, "how often to crawl the registries again, for changes no notification told of")
	cmd.Flags().StringVar(&opts.hookTokenFile, "hook-token-file", "", "file holding the token a registry's notifications must send; without it, notifications aren't taken")
	cmd.Flags().StringVar(&opts.cacheDir, "cache-dir", "", "directory to cache downloaded packages in (default: bomify/serve in the user's cache directory)")
	cmd.Flags().StringVar(&opts.cacheSize, "cache-size", defaultServeCacheSize, "most the download cache keeps, such as 500MiB or 20GiB")
	_ = cmd.MarkFlagRequired("registry")

	return cmd
}

func runServe(cmd *cobra.Command, opts *serveOptions) error {
	scopes, err := parseScopes(opts.registries)
	if err != nil {
		return err
	}
	hookToken, err := readHookToken(opts.hookTokenFile)
	if err != nil {
		return err
	}
	logger := logging.FromContext(cmd.Context())

	open := func(name string) (catalog.Repository, error) {
		return repository.New(name)
	}
	cacheSize, err := parseSize(opts.cacheSize)
	if err != nil {
		return fmt.Errorf("--cache-size: %w", err)
	}
	cacheDir, err := serveCacheDir(opts.cacheDir)
	if err != nil {
		return err
	}
	downloads, err := download.New(dataDir, cacheDir, cacheSize, logger)
	if err != nil {
		return err
	}
	store, err := index.Open(filepath.Join(cacheDir, serveIndexFile))
	if err != nil {
		return err
	}
	defer store.Close()
	cat := catalog.New(open, opts.tagTTL)
	registry := func(host string) (indexer.Lister, error) {
		return repository.NewRegistry(host)
	}
	indexerOpts := indexer.Options{
		Store:    store,
		Catalog:  cat,
		Scopes:   scopes,
		Registry: registry,
		Interval: opts.crawlInterval,
		Logger:   logger,
	}
	crawler := indexer.New(indexerOpts)
	postures := posture.New(dataDir, opts.tagTTL, logger)
	signatures := signers.New(dataDir, opts.tagTTL, logger)
	serverOpts := web.Options{
		Catalog:    cat,
		Scopes:     scopes,
		Index:      store,
		Indexer:    crawler,
		Postures:   postures,
		Signatures: signatures,
		Downloads:  downloads,
		DataDir:    dataDir,
		HookToken:  hookToken,
		Logger:     logger,
	}
	server, err := web.New(serverOpts)
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", opts.listen)
	if err != nil {
		return err
	}
	httpServer := &http.Server{
		Handler:           server.Handler(),
		ReadHeaderTimeout: serveReadHeaderTimeout,
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	served := make(chan error, 1)
	go func() {
		served <- httpServer.Serve(listener)
	}()
	go crawler.Run(ctx)
	logger.Info("serving", "address", "http://"+listener.Addr().String(), "registries", len(scopes))

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	logger.Info("stopping")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), serveShutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// serveCacheDir is the download cache's directory: dir, or else
// bomify/serve in the user's cache directory.
func serveCacheDir(dir string) (string, error) {
	if dir != "" {
		return dir, nil
	}
	userCache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("find a directory to cache downloads in (pass --cache-dir): %w", err)
	}
	return filepath.Join(userCache, "bomify", "serve"), nil
}

// sizeUnits are the binary units parseSize takes, largest first, so
// "GiB" isn't read as "B".
var sizeUnits = []struct {
	suffix string
	bytes  int64
}{
	{"TiB", 1 << 40},
	{"GiB", 1 << 30},
	{"MiB", 1 << 20},
	{"KiB", 1 << 10},
	{"B", 1},
}

// parseSize parses a size in bytes, with an optional binary unit, such as
// "500MiB", "20GiB", or "1048576".
func parseSize(size string) (int64, error) {
	number := size
	var unit int64 = 1
	for _, candidate := range sizeUnits {
		if trimmed, ok := strings.CutSuffix(size, candidate.suffix); ok {
			number = trimmed
			unit = candidate.bytes
			break
		}
	}
	value, err := strconv.ParseInt(strings.TrimSpace(number), 10, 64)
	if err != nil || value < 0 {
		return 0, fmt.Errorf("%q isn't a size, such as 500MiB or 20GiB", size)
	}
	return value * unit, nil
}

// serveIndexFile is the index's file in the cache directory.
const serveIndexFile = "index.db"

// parseScopes parses each --registry.
func parseScopes(registries []string) ([]indexer.Scope, error) {
	scopes := make([]indexer.Scope, 0, len(registries))
	for _, name := range registries {
		scope, err := indexer.ParseScope(name)
		if err != nil {
			return nil, fmt.Errorf("--registry: %w", err)
		}
		scopes = append(scopes, scope)
	}
	return scopes, nil
}

// readHookToken reads the notification token from path, or returns ""
// for no path.
func readHookToken(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("--hook-token-file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("--hook-token-file: %s is empty", path)
	}
	return token, nil
}

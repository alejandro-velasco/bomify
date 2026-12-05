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
	"oras.land/oras-go/v2/registry"

	"github.com/platform-tooling/bomify/internal/logging"
	"github.com/platform-tooling/bomify/internal/oci/repository"
	"github.com/platform-tooling/bomify/internal/web"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/download"
	"github.com/platform-tooling/bomify/internal/web/posture"
	"github.com/platform-tooling/bomify/internal/web/signers"
)

const serveShort = "Serve a web UI for browsing packages (experimental)"

const serveLong = `Experimental: serve's flags, pages, and behavior may change in any
release, without a major version.

Serve runs a read-only web server for browsing the packages in the
repositories --repository names, and only those: it lists their
packages, by tag, newest first, to filter by repository, security, and
signatures, and shows each package's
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
audience can reach it.

It reads registries as pages are requested, caching what it reads: a
tag's package for --tag-ttl, since a tag can move, and anything read by
digest for as long as it runs. It stops on SIGINT or SIGTERM, after
finishing the requests in flight.`

const serveExample = `  # Browse two repositories at http://localhost:8080
  bomify serve --repository registry.example.com/team/app --repository registry.example.com/team/llm

  # Listen on another address, and check tags more often
  bomify serve --repository registry.example.com/team/app --listen 127.0.0.1:9000 --tag-ttl 10s`

// serveShutdownTimeout bounds how long serve waits for requests in flight
// once it's told to stop.
const serveShutdownTimeout = 10 * time.Second

// serveReadHeaderTimeout bounds how long a client may take to send a
// request's headers.
const serveReadHeaderTimeout = 10 * time.Second

type serveOptions struct {
	listen       string
	repositories []string
	tagTTL       time.Duration
	cacheDir     string
	cacheSize    string
}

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
	cmd.Flags().StringArrayVar(&opts.repositories, "repository", nil, "repository to serve, such as registry.example.com/team/app (repeatable; required)")
	cmd.Flags().DurationVar(&opts.tagTTL, "tag-ttl", time.Minute, "how long to use a repository's tags before listing them again")
	cmd.Flags().StringVar(&opts.cacheDir, "cache-dir", "", "directory to cache downloaded packages in (default: bomify/serve in the user's cache directory)")
	cmd.Flags().StringVar(&opts.cacheSize, "cache-size", defaultServeCacheSize, "most the download cache keeps, such as 500MiB or 20GiB")
	_ = cmd.MarkFlagRequired("repository")

	return cmd
}

func runServe(cmd *cobra.Command, opts *serveOptions) error {
	if err := checkRepositories(opts.repositories); err != nil {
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
	cat := catalog.New(open, opts.tagTTL)
	postures := posture.New(dataDir, opts.tagTTL, logger)
	signatures := signers.New(dataDir, opts.tagTTL, logger)
	serverOpts := web.Options{
		Catalog:      cat,
		Repositories: opts.repositories,
		Postures:     postures,
		Signatures:   signatures,
		Downloads:    downloads,
		Logger:       logger,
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
	logger.Info("serving", "address", "http://"+listener.Addr().String(), "repositories", len(opts.repositories))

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

// checkRepositories fails unless each of repositories names a repository
// alone, with no tag or digest.
func checkRepositories(repositories []string) error {
	for _, name := range repositories {
		ref, err := registry.ParseReference(name)
		if err != nil {
			return fmt.Errorf("--repository %s: %w", name, err)
		}
		if ref.Reference != "" {
			return fmt.Errorf("--repository %s: name a repository, without a tag or digest", name)
		}
	}
	return nil
}

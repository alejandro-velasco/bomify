package main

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

// shutdownTimeout bounds how long bomify-ui waits for requests in flight
// once it's told to stop.
const shutdownTimeout = 10 * time.Second

// readHeaderTimeout bounds how long a client may take to send a
// request's headers.
const readHeaderTimeout = 10 * time.Second

// run serves the web UI until cmd's context ends.
func run(cmd *cobra.Command, opts *options) error {
	scopes, err := parseScopes(opts.registries)
	if err != nil {
		return err
	}
	hookToken, err := readHookToken(opts.hookTokenFile)
	if err != nil {
		return err
	}
	logger := logging.FromContext(cmd.Context())
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	open := func(name string) (catalog.Repository, error) {
		return repository.New(name)
	}
	cacheSize, err := parseSize(opts.cacheSize)
	if err != nil {
		return fmt.Errorf("--cache-size: %w", err)
	}
	cacheDir, err := cacheDirOf(opts.cacheDir)
	if err != nil {
		return err
	}
	downloads, err := download.New(opts.dataDir, cacheDir, cacheSize, logger)
	if err != nil {
		return err
	}
	schema := opts.schema
	if schema == "" {
		schema = index.DefaultSchema
	}
	store, err := index.Open(ctx, opts.databaseURL, schema)
	if ctx.Err() != nil {
		// Told to stop while connecting.
		return nil
	}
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
	postures := posture.New(opts.dataDir, opts.tagTTL, logger)
	signatures := signers.New(opts.dataDir, opts.tagTTL, logger)
	serverOpts := web.Options{
		Catalog:    cat,
		Scopes:     scopes,
		Index:      store,
		Indexer:    crawler,
		Postures:   postures,
		Signatures: signatures,
		Downloads:  downloads,
		DataDir:    opts.dataDir,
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
		ReadHeaderTimeout: readHeaderTimeout,
	}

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
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// cacheDirOf is the directory of the index and download cache: dir, or
// else bomify-ui in the user's cache directory.
func cacheDirOf(dir string) (string, error) {
	if dir != "" {
		return dir, nil
	}
	userCache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("find a directory to cache downloads in (pass --cache-dir): %w", err)
	}
	return filepath.Join(userCache, "bomify-ui"), nil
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

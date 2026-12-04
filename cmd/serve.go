package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"oras.land/oras-go/v2/registry"

	"github.com/platform-tooling/bomify/internal/logging"
	"github.com/platform-tooling/bomify/internal/oci/repository"
	"github.com/platform-tooling/bomify/internal/web"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/posture"
	"github.com/platform-tooling/bomify/internal/web/signers"
)

const serveShort = "Serve a web UI for browsing packages (experimental)"

const serveLong = `Experimental: serve's flags, pages, and behavior may change in any
release, without a major version.

Serve runs a read-only web server for browsing the packages in the
repositories --repository names, and only those: it lists each
repository's packages, by tag, newest first, and shows each package's
components, with the commands that pull them, and its security posture:
whether the scan published with it passes the "bomify security policy"
rule that applies to it, with the VEX bomify pull would apply, from the
data directory and the package. Reports a "bomify trust" rule can't
verify count as none, as they do for bomify pull. It also shows who
signed each package, as the "bomify trust" rule that applies to it
verifies them, each of the rule's signers in turn, and what its build
provenance says, verified by the same rule. It reads registries with
the data directory's credentials ("bomify login"), and needs no login of
its own, so serve it only where its audience can reach it.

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
}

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
	cat := catalog.New(open, opts.tagTTL)
	postures := posture.New(dataDir, opts.tagTTL, logger)
	signatures := signers.New(dataDir, opts.tagTTL, logger)
	server, err := web.New(cat, postures, signatures, opts.repositories, logger)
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

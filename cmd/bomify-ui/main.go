// Command bomify-ui serves bomify's experimental web UI. It's a binary of
// its own, not a bomify command, so the CLI doesn't carry the UI or its
// index, and the UI can change while it's experimental.
package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"

	"github.com/platform-tooling/bomify/internal/buildinfo"
	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/logging"
)

func main() {
	rootCmd, err := newRootCmd()
	if err != nil {
		fail(err)
	}

	if err := rootCmd.Execute(); err != nil {
		fail(err)
	}
}

// fail logs err as an error line, formatted like bomify's, and exits 1.
func fail(err error) {
	message := strings.ReplaceAll(err.Error(), "\n", "\n    ")
	logging.New(false).Error(message)
	os.Exit(1)
}

const rootShort = "Serve a web UI for searching and browsing bomify packages (experimental)"

const rootLong = `Experimental: bomify-ui's flags, pages, and behavior may change in any
release, without a major version.

bomify-ui serves a read-only web UI over the bomify packages under each
--registry: a registry, or a repository path in one. It searches them,
and shows each package's components and the commands that pull them,
its security posture, its signatures and provenance, and downloads.

It judges packages as "bomify pull" would, with the data directory's
rules, keys, VEX, plugins, and registry credentials ("bomify login").
It has no login of its own, so it shows anyone who can reach it whatever
those credentials can read under --registry.

It assumes a CNCF Distribution registry: it indexes the packages by
crawling the registry's catalog API, when it starts and every
--crawl-interval, so the credentials need the registry:catalog:* scope
under token auth. With --hook-token-file, it also indexes a repository
as soon as the registry's notifications, at /hooks/distribution, say it
changed.

It keeps the index in PostgreSQL, in the bomify_ui schema of the
database --database-url names, or else libpq's PG* environment variables
(PGHOST, PGUSER, PGPASSWORD, and so on). Several servers can share it.
Pass a password in PGPASSWORD or a PGPASSFILE, not in the URL, which
anyone listing processes can read.

It stops on SIGINT or SIGTERM, after finishing the requests in flight.`

const rootExample = `  # Search a team's packages at http://localhost:8080, indexed in a local database
  bomify-ui --registry registry.example.com/team --database-url postgres://bomify@localhost/bomify

  # Take the database from libpq's environment variables
  PGHOST=db.example.com PGUSER=bomify PGPASSFILE=/run/secrets/pgpass bomify-ui --registry registry.example.com/team

  # Search a whole registry, indexing each push as the registry notifies
  bomify-ui --registry registry.example.com --hook-token-file /run/secrets/hook-token

  # Listen on another address, and crawl more often
  bomify-ui --registry registry.example.com/team --listen 127.0.0.1:9000 --crawl-interval 5m`

type options struct {
	dataDir       string
	verbose       bool
	docsDir       string
	listen        string
	registries    []string
	tagTTL        time.Duration
	crawlInterval time.Duration
	hookTokenFile string
	cacheDir      string
	databaseURL   string
	// schema is the index's schema: index.DefaultSchema, unless a test
	// sets its own.
	schema    string
	cacheSize string
}

// defaultCrawlInterval is how often bomify-ui crawls its registries again.
const defaultCrawlInterval = 30 * time.Minute

// defaultCacheSize is how much of its download cache bomify-ui keeps.
const defaultCacheSize = "20GiB"

// newRootCmd builds bomify-ui's command.
func newRootCmd() (*cobra.Command, error) {
	defaultDataDir, err := layout.DefaultDataDir()
	if err != nil {
		return nil, fmt.Errorf("determine default data dir: %w", err)
	}

	opts := &options{}
	buildInfo := buildinfo.GetBuildInfo()
	cmd := &cobra.Command{
		Use:           "bomify-ui",
		Short:         rootShort,
		Long:          rootLong,
		Example:       rootExample,
		Version:       buildInfo.Version,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.docsDir != "" {
				cmd.DisableAutoGenTag = true
				if err := doc.GenMarkdownTree(cmd, opts.docsDir); err != nil {
					return fmt.Errorf("generate docs: %w", err)
				}
				return nil
			}
			// Checked here, not with MarkFlagRequired, so --docs-dir
			// needs no --registry.
			if len(opts.registries) == 0 {
				return fmt.Errorf("--registry is required")
			}
			logger := logging.New(opts.verbose)
			cmd.SetContext(logging.WithContext(cmd.Context(), logger))
			if opts.dataDir == "" {
				opts.dataDir = defaultDataDir
			}
			// internal/auth and plugins (through pkg/auth) find
			// conf/auth.json from this.
			if err := os.Setenv(layout.DataDirEnv, opts.dataDir); err != nil {
				return fmt.Errorf("set %s: %w", layout.DataDirEnv, err)
			}
			if err := layout.CheckVersion(opts.dataDir); err != nil {
				return err
			}
			return run(cmd, opts)
		},
	}

	cmd.Flags().StringVar(&opts.dataDir, "data-dir", "", "bomify's data directory, whose rules, keys, VEX, plugins, and credentials it uses (default $HOME/.bomify, or the BOMIFY_DATA_DIR environment variable)")
	cmd.Flags().BoolVar(&opts.verbose, "verbose", false, "enable verbose (debug) logging")
	cmd.Flags().StringVar(&opts.docsDir, "docs-dir", "", "directory to write documentation to, instead of serving")
	cmd.Flags().StringVar(&opts.listen, "listen", ":8080", "address to listen on, as host:port")
	cmd.Flags().StringArrayVar(&opts.registries, "registry", nil, "registry to serve, or a repository path in one, such as registry.example.com/team (repeatable; required)")
	cmd.Flags().DurationVar(&opts.tagTTL, "tag-ttl", time.Minute, "how long a package's page uses a repository's tags before listing them again")
	cmd.Flags().DurationVar(&opts.crawlInterval, "crawl-interval", defaultCrawlInterval, "how often to crawl the registries again, for changes no notification told of")
	cmd.Flags().StringVar(&opts.hookTokenFile, "hook-token-file", "", "file holding the token a registry's notifications must send; without it, notifications aren't taken")
	cmd.Flags().StringVar(&opts.cacheDir, "cache-dir", "", "directory to keep downloaded packages in (default: bomify-ui in the user's cache directory)")
	cmd.Flags().StringVar(&opts.databaseURL, "database-url", "", "PostgreSQL database to keep the index in, such as postgres://bomify@db.example.com/bomify (default: from libpq's PG* environment variables)")
	cmd.Flags().StringVar(&opts.cacheSize, "cache-size", defaultCacheSize, "most the download cache keeps, such as 500MiB or 20GiB")

	return cmd, nil
}

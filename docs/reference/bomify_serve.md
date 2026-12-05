## bomify serve

Serve a web UI for browsing packages (experimental)

### Synopsis

Experimental: serve's flags, pages, and behavior may change in any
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
finishing the requests in flight.

```
bomify serve [flags]
```

### Examples

```
  # Search a team's packages at http://localhost:8080
  bomify serve --registry registry.example.com/team

  # Search a whole registry, indexing each push as the registry notifies
  bomify serve --registry registry.example.com --hook-token-file /run/secrets/hook-token

  # Listen on another address, and crawl more often
  bomify serve --registry registry.example.com/team --listen 127.0.0.1:9000 --crawl-interval 5m
```

### Options

```
      --cache-dir string          directory to cache downloaded packages in (default: bomify/serve in the user's cache directory)
      --cache-size string         most the download cache keeps, such as 500MiB or 20GiB (default "20GiB")
      --crawl-interval duration   how often to crawl the registries again, for changes no notification told of (default 30m0s)
  -h, --help                      help for serve
      --hook-token-file string    file holding the token a registry's notifications must send; without it, notifications aren't taken
      --listen string             address to listen on, as host:port (default ":8080")
      --registry stringArray      registry to serve, or a repository path in one, such as registry.example.com/team (repeatable; required)
      --tag-ttl duration          how long a package's page uses a repository's tags before listing them again (default 1m0s)
```

### Options inherited from parent commands

```
      --data-dir string   directory to store bomify data (e.g., built packages). default is $HOME/.bomify or the value of the BOMIFY_DATA_DIR environment variable
      --docs-dir string   directory to write documentation to (if empty, no docs are generated)
      --verbose           enable verbose (debug) logging
```

### SEE ALSO

* [bomify](bomify.md)	 - bomify packages, verifies, and ships whole platforms as one OCI artifact


## bomify-ui

Serve a web UI for searching and browsing bomify packages (experimental)

### Synopsis

Experimental: bomify-ui's flags, pages, and behavior may change in any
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

It stops on SIGINT or SIGTERM, after finishing the requests in flight.

```
bomify-ui [flags]
```

### Examples

```
  # Search a team's packages at http://localhost:8080, indexed in a local database
  bomify-ui --registry registry.example.com/team --database-url postgres://bomify@localhost/bomify

  # Take the database from libpq's environment variables
  PGHOST=db.example.com PGUSER=bomify PGPASSFILE=/run/secrets/pgpass bomify-ui --registry registry.example.com/team

  # Search a whole registry, indexing each push as the registry notifies
  bomify-ui --registry registry.example.com --hook-token-file /run/secrets/hook-token

  # Listen on another address, and crawl more often
  bomify-ui --registry registry.example.com/team --listen 127.0.0.1:9000 --crawl-interval 5m
```

### Options

```
      --cache-dir string          directory to keep downloaded packages in (default: bomify-ui in the user's cache directory)
      --cache-size string         most the download cache keeps, such as 500MiB or 20GiB (default "20GiB")
      --crawl-interval duration   how often to crawl the registries again, for changes no notification told of (default 30m0s)
      --data-dir string           bomify's data directory, whose rules, keys, VEX, plugins, and credentials it uses (default $HOME/.bomify, or the BOMIFY_DATA_DIR environment variable)
      --database-url string       PostgreSQL database to keep the index in, such as postgres://bomify@db.example.com/bomify (default: from libpq's PG* environment variables)
      --docs-dir string           directory to write documentation to, instead of serving
  -h, --help                      help for bomify-ui
      --hook-token-file string    file holding the token a registry's notifications must send; without it, notifications aren't taken
      --listen string             address to listen on, as host:port (default ":8080")
      --registry stringArray      registry to serve, or a repository path in one, such as registry.example.com/team (repeatable; required)
      --tag-ttl duration          how long a package's page uses a repository's tags before listing them again (default 1m0s)
      --verbose                   enable verbose (debug) logging
  -v, --version                   version for bomify-ui
```


## bomify serve

Serve a web UI for browsing packages (experimental)

### Synopsis

Experimental: serve's flags, pages, and behavior may change in any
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
finishing the requests in flight.

```
bomify serve [flags]
```

### Examples

```
  # Browse two repositories at http://localhost:8080
  bomify serve --repository registry.example.com/team/app --repository registry.example.com/team/llm

  # Listen on another address, and check tags more often
  bomify serve --repository registry.example.com/team/app --listen 127.0.0.1:9000 --tag-ttl 10s
```

### Options

```
  -h, --help                     help for serve
      --listen string            address to listen on, as host:port (default ":8080")
      --repository stringArray   repository to serve, such as registry.example.com/team/app (repeatable; required)
      --tag-ttl duration         how long to use a repository's tags before listing them again (default 1m0s)
```

### Options inherited from parent commands

```
      --data-dir string   directory to store bomify data (e.g., built packages). default is $HOME/.bomify or the value of the BOMIFY_DATA_DIR environment variable
      --docs-dir string   directory to write documentation to (if empty, no docs are generated)
      --verbose           enable verbose (debug) logging
```

### SEE ALSO

* [bomify](bomify.md)	 - bomify packages, verifies, and ships whole platforms as one OCI artifact


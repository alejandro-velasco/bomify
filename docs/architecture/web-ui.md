# Web UI

`bomify-ui` (`cmd/bomify-ui`) serves a read-only web UI over the
registries `--registry` names: a registry, or a repository path in one.
It's **experimental**: its flags, pages, and behavior may change in any
release, without a major version. It's a binary of its own, not a
`bomify` command, so the CLI (`cmd/bomify`) carries neither it nor a
database driver. It's server-rendered from `internal/web`:

| Package | What it does |
| --- | --- |
| `internal/web` | Routes, handlers, `html/template` pages and their stylesheet and script, all embedded (`templates/`, `static/`) |
| `internal/web/catalog` | Reads repositories: their tags, and each package's SBOM and components |
| `internal/web/index` | Stores what's known of the registry's packages in PostgreSQL, and searches it |
| `internal/web/indexer` | Crawls the registry into the index, and indexes a repository again when it changes |
| `internal/web/posture` | Judges a package's scan against the scan policy rule that applies to it |
| `internal/web/signers` | Verifies a package's signatures and provenance against its trust rule |
| `internal/web/download` | Prepares downloads: a package's tarball, or one component's files |
| `internal/web/stamp` | Says when the data directory's rules last changed, for caching |

Everything it judges, it judges with the code `bomify pull` uses, and
the data directory's own rules: `conf/scan.json`, `conf/trust.json`, the
`keys/` and `vex/` stores, `plugins/`, and the registry credentials. So
the UI and the CLI can't disagree about a package.

## Reading packages

The server reads only the repositories in its scopes, each a
`--registry` (`indexer.Scope`): a request for any other is a 404 before
anything is read, so it never reaches an arbitrary registry. A scope's
path holds itself and the repositories under it, so `team` holds
`team/app`, but not `teammate/app`. `catalog.Catalog` opens each with `repository.New`
(`internal/oci/repository`), the client every registry command uses.

- **Tags** (`Catalog.Tags`): listed with the registry's tags API,
  leaving out the referrers tag schema's `sha256-<digest>` tags, which
  name signatures and reports, not packages. Each is resolved, and its
  index read for its `org.opencontainers.image.created`, up to eight at
  once. A tag naming something else, such as an image, is marked
  `ErrNotPackage`. A repository the registry doesn't know, as one
  nothing has been pushed to yet, has no tags. The list is cached for
  `--tag-ttl`, since tags move.
- **Packages** (`Catalog.Package`): read by digest with
  `transfer.FetchPackage`, `pull.Components`, and the SBOM's
  `metadata.component`, and cached for as long as the server runs, since
  a digest's content never changes. A component's platform is its purl's
  `os`/`arch` qualifiers, which tell a package's builds of one component
  for several platforms apart.

A package's page is addressed by digest, `/p/<repository>@<digest>`; a
tag, `/p/<repository>:<tag>`, redirects there, so a page's address
always names the package it shows.

Each component's pull command (`componentCommand`) is pinned by the
digest of its manifest in the package, at the repository push tagged it
in beside the package (`land.bomify.component.reference`): `docker pull`
for an image, `helm pull` for a chart (by version, as Helm takes it),
and `oras pull` for anything else. A component push didn't tag gets
`bomify component pull` instead.

## Security posture

`posture.Evaluator` judges the scan published with a package as
`bomify pull`'s gate would judge a scan:

1. The scan policy rule is the one `security.Resolve` matches, and its
   gate is `Rule.Gate`.
2. The scan is the newest reports referrer, verified with the trust
   policy as the package is (`security.NewestReports`, which pull's
   `restoreReports` also calls). Reports that fail verification count
   as none, as they do on pull.
3. The VEX is the package's published VEX, counted only where a trust
   rule verifies the package (`security.PublishedVEX`), then the rule's
   own, which wins where they disagree (`security.CombineVEX`).
4. `Gate.Evaluate` and `Evaluation.Err` decide Pass or Fail. A component
   with no report in the scan counts as unscanned, for `failOnUnscanned`.

The difference from pull: pull's gate scans afresh, and never trusts a
published scan. The page judges the published one, and says so.

A package with no rule, or a rule with no failing condition, is
**No rule**. One with no usable scan is **No reports**, with why.

The posture also lists every finding (`posture.Detail`): one per
vulnerability, scanner, and package a report says it affects (a
report's `affects` refs, resolved against the packages it unpacked its
component into), with the scanner's recommendation. Each is judged with
the same evaluations: **Exempted** if VEX exempts it at any severity
(`security.Gate{FailOn: SeverityInfo}`), **Failing** if the rule's
evaluation fails it, **Below threshold** if not, and **Not judged**
where no rule can fail the package. Its severity is
`security.SeverityOf`, the gate's own.

A package's **findings page** (`/findings/<repository>@<digest>`)
filters these by severity, status, tool, component, and package type,
each to any of the values its query repeats, and by a search of IDs and
packages, then groups what's left by
vulnerability, 200 at a time. A vulnerability takes its worst status
and highest severity among its findings, lists the components and
packages they're in, and shows only recommendations that offer a fix
(`fixAdvice`), not grype's note that none will come. The package's page
sums them up: its vulnerabilities by severity, how many fail and how
many VEX exempts, each linking to the findings page filtered to it.
Every count, on both pages and in the filter's options, is of distinct
vulnerabilities, so each matches the list it links to.

## Signatures and provenance

`signers.Evaluator` verifies a package with the trust rule
`signature.Resolve` matches:

- **Signatures**: `signature.VerifiedSigners` verifies each of the
  rule's signers in turn, returning the identity each verified, or why
  it didn't. Pull's `VerifySigners` stops at as many as the rule
  requires; the page carries on, to say who signed. The package is
  **Verified** if at least `Requirement.Required` did. Without a rule,
  the page lists the package's signature referrers by
  `land.bomify.signature.plugin`, unverified.
- **Provenance**: `signature.VerifyProvenance`, which pull's provenance
  verifier also calls, verifies it with the rule's signers and returns
  its statement, which `provenance.Describe` reads: the builder, what
  built it, the run, and when. Unsigned provenance is read as it is,
  and marked so; signed provenance no rule verifies isn't read.

## Caching judgments

Postures and signatures are cached per package for `--tag-ttl`, since a
scan can be published, or a package signed, at any time. Each cache key
includes `stamp.Rules`, when `conf/scan.json`, `conf/trust.json`, and
the `vex/` and `keys/` indexes last changed, so changing a rule judges a
package again on its next request.

## Searching

A registry can hold far more tags than a page request can read, and no
OCI API searches one, so the home page searches an index the server
keeps instead: `index.Store`, in PostgreSQL, through the pure Go `pgx`,
so builds stay CGO-free. It holds each repository's tags, and each
package's SBOM name and version, its components, and its statuses.

- **Its SQL** is `internal/web/index/sql`: `schema.sql`, its tables,
  and `queries.sql`, every query it makes. sqlc generates typed Go from
  them into `internal/web/index/db` (`make sqlc`), checked against the
  schema as it's generated; CI fails if the committed code is stale
  (`make sqlc-check`). A search's optional filters are written as
  conditions that hold when their argument is empty, since sqlc's SQL
  is static, so connections plan each query for its arguments
  (`plan_cache_mode=force_custom_plan`).
- **Its schema** is `bomify_ui`, so it can share a database. `Open`
  creates it, and drops and recreates one of another format, recorded
  in its `format` table: the index is a cache, which a crawl rebuilds.
- **Searching**: each package's `words` are a `tsvector`, GIN-indexed,
  of its repository, tags, name, and version, and its components'
  names, versions, types, and purls, lowercased, each with its pieces
  split at `-_.@:/` as words of their own. They're lexemes as they are
  (`array_to_tsvector`), not run through a text search dictionary, so
  nothing is stemmed or dropped. A search is a `tsquery` matching each
  of its words, quoted, as a prefix of one of them, so `gitlab-exp`
  finds `gitlab-exporter`, and `exporter` finds it too. Its counts and
  page are read in one read-only, repeatable-read transaction, so they
  agree.
- **Several servers** can share the index. Each write to a repository
  holds a transaction-scoped advisory lock on it, so two servers indexing
  it at once take turns.

`indexer.Indexer` keeps the index:

- **Crawling** (`Indexer.Crawl`): when the server starts, then every
  `--crawl-interval`, it lists each scope's repositories through
  Distribution's catalog API, `/v2/_catalog`. That's sorted by name, and
  its `last` parameter means "start after", so a scope's crawl starts at
  `last=<path>/` and stops at the first name outside it, reading only
  the scope's part of the catalog. Repositories are indexed four at
  once. An indexed repository the catalog no longer lists is forgotten.
- **Indexing a repository** (`Indexer.Index`): it lists the tags afresh
  (`Catalog.Forget`, then `Catalog.Tags`), reads each package a tag
  names that the index doesn't know (`Catalog.Read`, which doesn't cache
  it, so a crawl doesn't hold the registry in memory), and records the
  tags in place of the old ones, forgetting digests no tag names any
  more. A digest that isn't a package is recorded as such, so it isn't
  read again.
- **Notifications**: with `--hook-token-file`, `POST /hooks/distribution`
  takes a Distribution registry's notifications, with the token as a
  bearer token, and indexes each repository in a scope that an event
  says was pushed to (a manifest or tag) or deleted from, as soon as it
  can (`Indexer.Changed`).

A package's statuses are recorded when its page or findings page judges
it, with the rules stamp they were judged under. A status judged under
other rules shows, and filters, as **Not checked**, as does one never
judged: judging every package, each a scan to read and signatures to
verify, which runs plugins, would make crawling slow.

Results list one row per tag, newest package first, 200 at a time. Each
filter's options count the packages matching the search text with each
value, ignoring the other filters, as the findings page counts them.
`/r/<repository>` redirects to the search filtered to that repository,
and `?scope=` searches within one scope, as the sidebar links do.

## Downloads

`download.Downloader` verifies every download first, as `bomify pull`
verifies a package: with `signature.NewVerifier` and
`signature.NewProvenanceVerifier`, from the trust rules as they are now,
even for a package it's already cached. One that fails is refused with a
403 before anything is written.

- **A package** (`/download/<repository>@<digest>`) is a tarball
  `bomify load` restores. It holds the package exactly as it's
  published, so `bomify load` verifies it as pull would:
  1. `oras.ExtendedCopyGraph` copies the package's index, and every
     manifest referring to it (signatures, reports, VEX, provenance,
     and their own signatures), into an OCI image layout under
     `--cache-dir`, one per digest, recording the referrers it finds.
  2. The tarball is that layout's blobs, and an `index.json` naming the
     package, tagged as `?tag=` says, and its referrers, so whatever
     reads it finds them.

  `save.Save` isn't used: it packs a package again from a data
  directory, which gives a different index and none of its published
  signatures.
- **A component** (`?component=<purl hash>`) is pulled with
  `pull.PullComponent` into a temporary directory and streamed as a
  gzipped tarball of its files.

The cache keeps the most recently downloaded packages, up to
`--cache-size`. Each package's directory has its own lock, held to read
while its tarball streams, and to write while it's copied or removed, so
a package being downloaded is never removed. `--cache-dir` defaults to
`bomify-ui` in the user's cache directory, outside the data
directory.

## Pages

Pages are `html/template`s rendered whole before any of it is written,
so a template error never sends half a page. Every response carries a
Content-Security-Policy allowing only the server's own stylesheet and
script (`script-src 'self'`, never inline), and refusing framing.

The one script, `static/copy.js`, copies a pull command to the
clipboard: through the Clipboard API in a secure context, and otherwise
by selecting the command in a textarea. Its buttons are hidden until it
shows them, so without scripts the pages still show every command, to
select.

## What it doesn't do

- **Log anyone in.** It reads registries with the data directory's
  credentials, so anyone who can reach it sees what it serves.
- **Scan.** It judges the scan published with a package.
- **Crawl registries other than Distribution.** It needs the catalog
  API, sorted by name; GHCR and Docker Hub don't serve one.
- **Judge every package up front.** A package's statuses show once its
  page has been opened.
- **Write.** It never pushes, signs, or deletes anything.

---
icon: lucide/monitor
status: experimental
---

# Browsing packages in a web UI

`bomify-ui` runs a read-only web UI over a registry, or part of one:
it searches every bomify package there, and for each, it shows:
- its components, and the commands that pull each one, ready to copy;
- whether it passes your security rules;
- who signed it, and its build provenance.

Each package, and each component, also downloads from it, verified
first. It judges everything with your data directory's own rules, as
`bomify pull` would, so the UI and the CLI agree.

!!! warning "Experimental"
    `bomify-ui` isn't part of what bomify keeps
    [stable](https://github.com/platform-tooling/bomify#status): its
    flags, pages, and behavior may change in any release, without a
    major version.

## 1. Serve your registry

`bomify-ui` is a binary of its own, beside `bomify`: each release
publishes it for every platform bomify's published for, and
[Installation](../getting-started/installation.md#download-a-release)
covers downloading it.

It keeps its search index in [PostgreSQL](https://www.postgresql.org/),
14 or later: give it a database, and a user who can create a schema in
it, where it creates `bomify_ui` and its tables when it starts. Name the
database with `--database-url`, or with libpq's environment variables
(`PGHOST`, `PGDATABASE`, `PGUSER`, and so on); keep the password in
`PGPASSWORD` or a `PGPASSFILE`, not the URL, where anyone listing
processes could read it.

Name the registry it serves with `--registry`: a whole registry, or a
repository path in one, such as a team's, serving every repository
under it. It serves only those, and you can name several:

```sh
bomify-ui --registry registry.example.com/team \
  --database-url postgres://bomify@db.example.com/bomify
```

It assumes a [CNCF Distribution](https://distribution.github.io/distribution/)
registry, and crawls its catalog to find the repositories. Other
registries that serve the same catalog API may work, untested; GHCR and
Docker Hub don't serve it. It reads the registry with your data
directory's credentials, so log in first (see
[`bomify login`](../usage/reference/bomify_login.md)). With token auth,
they need the `registry:catalog:*` scope, which a token server often
grants only to admins.

Open <http://localhost:8080>. The home page searches every package it's
found, by package name, component, purl, repository, or tag, each word
matching the start of one. Filter the results by repository, security,
signatures, and component type; check several values of one filter to
see packages with any of them. The sidebar leads back to the search,
or to one registry's packages. `--listen` picks another address, such
as `127.0.0.1:9000`.

The first time it starts, it crawls the registry, and the home page
fills in as it goes. Since the index is kept in the database, a restart
searches at once, and several servers can share one index, for
availability. It crawls again every `--crawl-interval` (30 minutes by
default), reading only what's new.

The bomify container image doesn't include it, but its plugins are
what it needs to judge packages, so it runs in that image with the
Linux binary mounted in:

```sh
docker run --rm -p 8080:8080 \
  -v "$(pwd)/bomify-ui-<version>-linux-amd64:/usr/local/bin/bomify-ui:ro" \
  -e PGPASSWORD --entrypoint bomify-ui ghcr.io/platform-tooling/bomify:<version> \
  --registry registry.example.com/team \
  --database-url postgres://bomify@db.example.com/bomify
```

### See pushes as they happen

Between crawls, a push shows once the next one finds it. To show it
within seconds, have the registry tell the server: give the server a
token in a file,

```sh
bomify-ui --registry registry.example.com/team --hook-token-file /run/secrets/hook-token
```

and add an endpoint to the registry's `config.yml` sending it:

```yaml
notifications:
  endpoints:
    - name: bomify-ui
      url: http://bomify-ui:8080/hooks/distribution
      headers:
        Authorization:
          - Bearer <the token>
      timeout: 5s
      threshold: 5
      backoff: 10s
```

## 2. Give it rules to judge by

A package page judges the package by the rules in the data directory, as
`bomify pull` would. Without any, a package shows **No rule** and **No
trust rule**.

- **Security posture**: whether the scan published with the package
  passes the [`bomify security policy`](../usage/reference/bomify_security_policy_create.md)
  rule that matches it, with the VEX it names:

    ```sh
    bomify security vex add team team.openvex.json
    bomify security policy create grype --match registry.example.com/team --fail-on high --vex team
    ```

- **Signatures**: who signed the package, as the
  [`bomify trust`](../usage/reference/bomify_trust_create.md) rule that
  matches it verifies them. This one trusts bomify's own release
  workflow, which signs its plugin packages keyless:

    ```sh
    bomify trust create sigstore \
      --match ghcr.io/platform-tooling/bomify/plugins \
      --option certificate-identity=https://github.com/platform-tooling/bomify/.github/workflows/release.yml@refs/heads/main \
      --option certificate-oidc-issuer=https://token.actions.githubusercontent.com \
      --require-provenance
    ```

    Verifying runs the rule's signing plugin, so it must be installed
    (see [Installing plugins](../getting-started/installing-plugins.md)).

A change to a rule applies from the next page you open.

## 3. Read a package's page

Open a tag on the packages page. Its page shows:

| Section | What it says |
| --- | --- |
| **Pull** | The command pulling the package, pinned by digest, and its download. |
| **Security** | Pass or Fail against the matching rule, with a summary of the published scan: its vulnerabilities by severity, how many fail the rule, how many VEX exempts, and the components it has no report of, each linking to its findings. **No reports** means there's no published scan, or none a trust rule can verify. |
| **Signatures** | Each of the matching trust rule's signers, with the identity it verified, such as a keyless certificate's workflow, or why it didn't, and whether enough did. Then the build provenance: who attested it, and what built the package, where, and when. |
| **Components** | Each component's version, type, platform, and size, the command pulling it with its own tool (`docker pull`, `helm pull`, or `oras pull`), and its download. |

The Security section judges the scan the publisher attached to the
package. When a rule asks it to, `bomify pull` scans the package afresh
instead, so the two can differ once new vulnerabilities are known.

Once you've opened a package, the packages page shows its security and
signature status too, and filters by them. Until then, it's **Not
checked**.

## 4. Look into its findings

A package's **findings** page lists every vulnerability its published
scan finds, once each, most severe first:

- its severity;
- how the rule judges it: **Failing**, **Exempted by VEX**, **Below
  threshold**, or **Not judged** where no rule applies. One found in
  several places takes the worst;
- its **affected components**, each with the packages inside it that
  have it, and the VEX statement where VEX exempts it there;
- the fix the scanner offers, or `-` if it offers none;
- the scanners that found it.

Filter it, from the top of the page, by severity, status, tool,
component, and package type, such as `deb` or `golang`, or search by
vulnerability ID or package name. Check several values of one filter to
see vulnerabilities with any of them; each filter you use narrows the
list further. Each value shows how many vulnerabilities have it. A filtered page's address keeps its filter, so
it can be shared.

## 5. Download a package

**Download the package** gives a tarball holding the package exactly as
it's published, its signatures, scan reports, VEX, and provenance
included. [`bomify load`](../usage/reference/bomify_load.md) restores
it, and verifies it as `bomify pull` would. Take it where there's no
registry (see [Saving packages for airgapped environments](saving-packages-for-airgapped-environments.md)).

Each component's **Download** gives just its files, as a `.tar.gz`, such
as a model's files for a server to load.

Every download is verified against your trust rules first, and refused
if it doesn't verify. The server copies each package it downloads once,
into `--cache-dir`, keeping the most recently downloaded up to
`--cache-size` (`20GiB` by default).

## Who can reach it

The UI has no login: anyone who can reach it sees every package your
credentials can read under `--registry`, so name only the part of the
registry its audience should see. Serve it only where its audience
can reach it, such as behind your network's boundary, or a reverse
proxy that adds TLS and authentication.

For how it works, see the [web UI's architecture](../development/architecture/web-ui.md).

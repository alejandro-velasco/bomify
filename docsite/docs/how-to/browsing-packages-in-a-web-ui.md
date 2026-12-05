---
icon: lucide/monitor
status: experimental
---

# Browsing packages in a web UI

`bomify serve` runs a read-only web UI over the repositories you give
it. For each package, it shows:
- its components, and the commands that pull each one, ready to copy;
- whether it passes your security rules;
- who signed it, and its build provenance.

Each package, and each component, also downloads from it, verified
first. It judges everything with your data directory's own rules, as
`bomify pull` would, so the UI and the CLI agree.

!!! warning "Experimental"
    `bomify serve` isn't part of what bomify keeps
    [stable](https://github.com/platform-tooling/bomify#status): its
    flags, pages, and behavior may change in any release, without a
    major version.

## 1. Serve your repositories

Name each repository it serves with `--repository`. It serves only
those:

```sh
bomify serve \
  --repository registry.example.com/team/app \
  --repository registry.example.com/team/llm-serving
```

Open <http://localhost:8080>. The home page lists the packages in every
repository, by tag, newest first. Filter them, from the top of the page,
by repository, security status, and signature status, or search by
repository or tag. Check several values of one filter to see packages
with any of them. The sidebar, on every page, leads back to the
packages, or to one repository's. `--listen` picks another address,
such as `127.0.0.1:9000`.

It reads registries with your data directory's credentials, so log in
first for a private one (see [`bomify login`](../usage/reference/bomify_login.md)).
It caches what it reads: a repository's tags for `--tag-ttl` (a minute
by default), and anything read by digest for as long as it runs.

From the container image, which has every plugin installed:

```sh
docker run --rm -p 8080:8080 ghcr.io/platform-tooling/bomify:<version> \
  serve --repository registry.example.com/team/app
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

The UI has no login: anyone who can reach it sees every package it
serves, read with your credentials. Serve it only where its audience
can reach it, such as behind your network's boundary, or a reverse
proxy that adds TLS and authentication.

For how it works, see the [web UI's architecture](../development/architecture/web-ui.md).

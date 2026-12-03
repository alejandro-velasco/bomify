---
icon: lucide/refresh-cw
status: experimental
---

# Updating a composition with Renovate

[Renovate](https://docs.renovatebot.com) can keep the versions a
[composition file](composing-a-multi-medium-package.md) pins up to date.
bomify ships a Renovate preset that opens one pull request per run for a
composition. The PR bumps its inputs and includes the SBOM recomposed from
them, so reviewers see what the package will contain, including images a
new chart version renders. Run Renovate on a schedule in your CI, on
GitHub, GitLab (GitLab.com or self-managed), or Bitbucket Data Center.

!!! warning "Experimental"
    The Renovate preset and image aren't part of what bomify keeps
    [stable](https://github.com/platform-tooling/bomify#status): their
    arguments and behavior may change in any release, without a major
    version. Pin the preset and the image to the same bomify release,
    and read the release notes before moving both.

!!! note "Self-hosted Renovate only"
    The preset runs `bomify sbom compose` after updating, which the
    hosted Mend Renovate app doesn't allow. Run Renovate yourself, from
    the image below.

## What gets updated

| Input | Where | Updated to |
| --- | --- | --- |
| Helm charts, from `https://` or `oci://` repositories | a `medium: helm` source's `options.version` | the latest version |
| Images | values files, in the `image.repository`/`image.tag` shape most charts use | the latest tag |
| `pkg:oci` components | the version in their `purl` | the latest tag |
| `pkg:huggingface` components | the commit in their `purl` | `main`'s latest commit |

`pkg:generic` components aren't updated, since their hashes would have to
change too. Sources without a `version` already take the latest version
whenever you compose.

Give a component its version only in its `purl`, not in `version` too: the
preset updates the purl, and `bomify sbom compose` copies components as
written, so a separate `version` would go stale:

```yaml
components:
  - type: container
    name: busybox
    purl: pkg:oci/busybox@1.36.0?repository_url=index.docker.io%2Flibrary%2Fbusybox
```

## 1. Extend the preset

Compose and commit the SBOM once, then add the preset to the repository's
Renovate config (`renovate.json`). It takes three arguments, relative to
the repository root:

1. The composition file.
2. The SBOM file it composes to.
3. A glob matching the composition's other inputs, such as its values
   files.

```json
{
  "extends": [
    "config:recommended",
    "github>platform-tooling/bomify//renovate/bomify#v<version>(bomify.yaml, myapp.cdx.json, values/*.yaml)"
  ]
}
```

`#v<version>` pins the preset to a bomify release; use the same version
as the image below.

Renovate reads the files the glob matches for images, in the shape the
table above describes. An update to them or to the composition file, from
any manager, including custom managers of your own, joins the
composition's PR and recomposes its SBOM.

For several compositions in one repository, extend the preset once for
each. Each gets its own PR:

```json
{
  "extends": [
    "github>platform-tooling/bomify//renovate/bomify#v<version>(packages/web/bomify.yaml, packages/web/web.cdx.json, packages/web/values*.yaml)",
    "github>platform-tooling/bomify//renovate/bomify#v<version>(packages/llm/bomify.yaml, packages/llm/llm.cdx.json, packages/llm/values*.yaml)"
  ]
}
```

If Renovate can't reach github.com, copy
[`renovate/bomify.json`](https://github.com/platform-tooling/bomify/blob/main/renovate/bomify.json)
into a repository on your own server, say `platform/renovate-presets`,
and extend it from there instead:
`local>platform/renovate-presets//bomify(bomify.yaml, myapp.cdx.json, values/*.yaml)`.

## 2. Run Renovate on a schedule

Use bomify's Renovate image,
`ghcr.io/platform-tooling/bomify/renovate:<version>`: Renovate with
bomify and its plugins. Each setup below runs it weekly, for the
repository it's in, and sets the one option the preset needs from your
Renovate setup itself:

```sh
RENOVATE_ALLOWED_COMMANDS='["^bomify sbom compose "]'
```

Renovate doesn't run post-upgrade commands the allowlist doesn't match.
Off GitHub, also give Renovate a read-only github.com token as
`RENOVATE_GITHUB_COM_TOKEN`, so it can fetch the preset and release notes
from github.com without hitting its anonymous rate limit.

=== "GitHub"

    The [Renovate action](https://github.com/renovatebot/github-action)
    runs the image. Authenticate it as a
    [GitHub App](https://docs.github.com/en/apps/creating-github-apps)
    with read and write access to contents, pull requests, and issues,
    installed on the repository. A personal access token works too, but
    acts as you.

    ```yaml
    # .github/workflows/renovate.yml
    name: Renovate
    on:
      schedule:
        - cron: "0 3 * * 1" # Mondays, 03:00 UTC
      workflow_dispatch:
    permissions:
      contents: read
    jobs:
      renovate:
        runs-on: ubuntu-latest
        steps:
          - name: Create a GitHub App token
            id: app-token
            uses: actions/create-github-app-token@v2
            with:
              app-id: ${{ vars.RENOVATE_APP_ID }}
              private-key: ${{ secrets.RENOVATE_APP_PRIVATE_KEY }}
          - name: Renovate
            uses: renovatebot/github-action@v48.0.1
            with:
              renovate-image: ghcr.io/platform-tooling/bomify/renovate
              renovate-version: <version>
              token: ${{ steps.app-token.outputs.token }}
            env:
              RENOVATE_REPOSITORIES: ${{ github.repository }}
              RENOVATE_ALLOWED_COMMANDS: '["^bomify sbom compose "]'
    ```

=== "GitLab"

    A scheduled job runs the image. It uses only GitLab's predefined
    variables, so it works the same on GitLab.com and on a self-managed
    instance, whose runners must be able to pull the image (or a mirror
    of it).

    ```yaml
    # .gitlab-ci.yml
    renovate:
      image: ghcr.io/platform-tooling/bomify/renovate:<version>
      rules:
        - if: $CI_PIPELINE_SOURCE == "schedule"
      variables:
        RENOVATE_PLATFORM: gitlab
        RENOVATE_ENDPOINT: $CI_API_V4_URL
        RENOVATE_REPOSITORIES: $CI_PROJECT_PATH
        RENOVATE_ALLOWED_COMMANDS: '["^bomify sbom compose "]'
      script:
        - renovate
    ```

    Then, under **Settings > CI/CD > Variables**, add masked variables:

    - `RENOVATE_TOKEN`: a personal or group access token, at least
      Developer, with the `api`, `read_user`, and `write_repository`
      scopes.
    - `RENOVATE_GITHUB_COM_TOKEN`, as above.

    Finally, under **Build > Pipeline schedules**, add a schedule, e.g.
    `0 3 * * 1`.

=== "Bitbucket Data Center"

    Bitbucket Data Center has no pipelines of its own, so run the image
    from whatever schedules your jobs, such as Jenkins, Bamboo, or cron:

    ```sh
    docker run --rm \
      -e RENOVATE_PLATFORM=bitbucket-server \
      -e RENOVATE_ENDPOINT=https://bitbucket.example.com \
      -e RENOVATE_TOKEN \
      -e RENOVATE_GITHUB_COM_TOKEN \
      -e RENOVATE_REPOSITORIES=PROJ/myapp \
      -e RENOVATE_ALLOWED_COMMANDS='["^bomify sbom compose "]' \
      ghcr.io/platform-tooling/bomify/renovate:<version>
    ```

    `RENOVATE_TOKEN` is an
    [HTTP access token](https://docs.renovatebot.com/modules/platform/bitbucket-server/)
    with write access to the repository.

### Private registries

Renovate and bomify each need credentials for private chart repositories
and registries:

- Renovate, to look up new versions, through its
  [`hostRules`](https://docs.renovatebot.com/configuration-options/#hostrules)
  (e.g. `RENOVATE_HOST_RULES`).
- bomify, to compose, from
  [`bomify login`](../usage/reference/bomify_login.md) or else Docker's
  `config.json`. Run `bomify login` in the step's script before
  `renovate`; with the GitHub action, put both in a script passed as
  `docker-cmd-file`.

## 3. Review the PR

Each run opens or updates one PR, *Update bomify composition
\<file\>*, holding every update and the recomposed SBOM. Review the
SBOM's diff: besides the bumped versions, it shows the images a new chart
version renders, which nothing else in the PR does. Once merged,
[build](building-a-package.md) the package from the new SBOM.

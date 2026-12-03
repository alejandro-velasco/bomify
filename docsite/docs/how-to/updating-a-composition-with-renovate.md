---
icon: lucide/refresh-cw
---

# Updating a composition with Renovate

[Renovate](https://docs.renovatebot.com) can keep the versions a
[composition file](composing-a-multi-medium-package.md) pins up to date.
bomify ships a Renovate preset that opens one pull request per run for a
composition. The PR bumps its inputs and includes the SBOM recomposed from
them, so reviewers see what the package will contain, including images a
new chart version renders. Run Renovate on a schedule in your CI, on
GitHub, GitLab, or Bitbucket.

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
Renovate config (`renovate.json`), with two arguments, the composition
file and the SBOM, both relative to the repository root:

```json
{
  "extends": [
    "config:recommended",
    "github>platform-tooling/bomify//renovate/bomify#v<version>(bomify.yaml, myapp.cdx.json)"
  ]
}
```

`#v<version>` pins the preset to a bomify release; use the same version
as the image below.

Renovate only reads values files named `values.yaml` by default. Add the
paths of any others:

```json
{
  "helm-values": {
    "managerFilePatterns": ["/^values/.+\\.ya?ml$/"]
  }
}
```

Every values-file update in the repository joins the composition's PR,
so keep one composition per repository.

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

    Renovate's [runner template](https://gitlab.com/renovate-bot/renovate-runner)
    runs the image, set by `CI_RENOVATE_IMAGE`, on scheduled pipelines.
    On a self-managed instance, import that project and include your
    copy.

    ```yaml
    # .gitlab-ci.yml
    include:
      - project: renovate-bot/renovate-runner
        file: /templates/renovate.gitlab-ci.yml
        ref: v26.1.0

    variables:
      CI_RENOVATE_IMAGE: ghcr.io/platform-tooling/bomify/renovate:<version>
      RENOVATE_EXTRA_FLAGS: $CI_PROJECT_PATH
      RENOVATE_ALLOWED_COMMANDS: '["^bomify sbom compose "]'
    ```

    Then, under **Settings > CI/CD > Variables**, add masked variables:

    - `RENOVATE_TOKEN`: a personal or group access token, at least
      Developer, with the `api`, `read_user`, and `write_repository`
      scopes.
    - `RENOVATE_GITHUB_COM_TOKEN`: a read-only github.com token, so
      Renovate can fetch the preset and release notes from github.com
      without hitting its anonymous rate limit.

    Finally, under **Build > Pipeline schedules**, add a schedule, e.g.
    `0 3 * * 1`.

=== "Bitbucket Cloud"

    A custom pipeline runs the image as its step's image:

    ```yaml
    # bitbucket-pipelines.yml
    pipelines:
      custom:
        renovate:
          - step:
              name: Renovate
              image: ghcr.io/platform-tooling/bomify/renovate:<version>
              size: 2x
              script:
                - export RENOVATE_PLATFORM=bitbucket
                - export RENOVATE_REPOSITORIES="$BITBUCKET_REPO_FULL_NAME"
                - export RENOVATE_ALLOWED_COMMANDS='["^bomify sbom compose "]'
                - renovate
    ```

    Then, under **Repository settings > Repository variables**, add:

    - `RENOVATE_USERNAME`: the Renovate account's Atlassian email.
    - `RENOVATE_PASSWORD` (secured): an
      [API token](https://docs.renovatebot.com/modules/platform/bitbucket/)
      for that account, with the `read:repository:bitbucket`,
      `write:repository:bitbucket`, `read:pullrequest:bitbucket`,
      `write:pullrequest:bitbucket`, `read:user:bitbucket`, and
      `read:workspace:bitbucket` scopes.
    - `RENOVATE_GITHUB_COM_TOKEN` (secured): a read-only github.com
      token, as for GitLab.

    Finally, under **Pipelines > Schedules**, add a weekly schedule for the
    `renovate` pipeline.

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

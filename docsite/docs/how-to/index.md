---
icon: lucide/list-checks
---

# How-to guides

Task-focused guides. They assume bomify and the plugins you need are
[installed](../getting-started/index.md), and link to the
[command reference](../usage/index.md) rather than repeat it.

- [Building a package](building-a-package.md) from an SBOM.
- [Publishing and pulling packages](publishing-and-pulling-packages.md)
  through an OCI registry.
- [Pulling one component into a directory](pulling-one-component.md),
  such as a model for a server to load.
- [Building an SBOM from a Helm chart](building-an-sbom-from-a-helm-chart.md).
- [Composing a multi-medium package](composing-a-multi-medium-package.md)
  from several mediums' SBOMs.
- [Packaging a model with its serving stack](packaging-a-model-with-its-serving-stack.md):
  a model, its runtime image, and its Helm chart.
- [Scanning with grype](scanning-with-grype.md), and gating on the
  results.
- [Saving packages for airgapped environments](saving-packages-for-airgapped-environments.md).
- [Signing and verifying packages](signing-and-verifying-packages.md).
- [Updating a composition with Renovate](updating-a-composition-with-renovate.md)
  (experimental): scheduled PRs that bump its versions and recompose its
  SBOM.
- [Browsing packages in a web UI](browsing-packages-in-a-web-ui.md)
  (experimental): each package's components and pull commands, security
  posture, and signers, and verified downloads.

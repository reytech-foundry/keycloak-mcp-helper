# Releasing

Maintainers publish immutable GitHub Releases from signed or reviewed tags on
the public repository. Hosted workflow definitions are source deliverables;
they are not runtime or compatibility evidence.

1. Update `CHANGELOG.md` and set the matching semantic `version` in
   `package.json`.
2. Confirm `npm test` and `npm run build` pass on Node 24 inside the qualifying environment.
3. Create and push a `vX.Y.Z` tag whose value matches the package version.
4. Run the release workflow. It re-runs checks, verifies tag/version/source
   commit agreement, packs the tarball, inspects the allowlisted contents,
   installs and invokes the CLI in a clean Node 24 consumer, writes
   `SHA256SUMS`, and attaches Sigstore provenance.
5. Never overwrite existing release assets. If a release is wrong, delete the
   tag and release only by maintainer decision and publish a new patch version.
6. Release notes state the source commit, Node runtime, Keycloak and
   Agentgateway compatibility, and the evidence actually observed. Do not claim
   hosted-CI results as compatibility evidence.

## Release automation foundation policy

This repository is being migrated to Conventional Commits plus Release Please
(draft releases only) under the approved release-automation plan. Until the
pipeline implementation lands, these conventions are already enforced:

- Every pull request title is validated as a Conventional Commit title
  (`feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `ci`, `build`, `perf`,
  `revert`; optional scope; `!` or `BREAKING CHANGE:` for a major change).
  Squash merging preserves that title. Release Please will map `fix:` to patch,
  `feat:` to minor, and a breaking-change marker to major, and will create a
  **draft** GitHub Release that only a person may publish.
- Protect `main` and `v*` tags; require an up-to-date branch and the named
  required checks for every dependency pull request. Dependabot and release
  automation receive no bypass, and no dependency pull request auto-merges or
  auto-publishes.
- Signing keys and passphrases live only in protected GitHub `release`
  environment secrets (`COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD`). Values are
  never written to source, logs, release notes, or comments; tracked public
  keys remain the consumer verification keys.
- Pin every third-party Action by full 40-character commit SHA and every
  downloaded tool by version and digest. Checkouts use
  `persist-credentials: false`. Release jobs never use overwrite flags such as
  `--clobber`; a missing, published, or already-populated draft fails closed.
- Dependabot version updates are configured in `.github/dependabot.yml` for
  GitHub Actions and npm. It only opens reviewable pull requests.

## Candidate provenance verification

Pre-publication release candidates are signed with the repository verification
key committed at `release/cosign.pub` (public key only). Its identity is
`key:release/cosign.pub@sha256:37f13c9dc614ae278201fe89850254f4c295742ee926daf022ea38be0bbb1cf2`.

Verify a candidate tarball and its Sigstore bundle from the repository checkout:

```sh
cosign verify-blob \
  --key release/cosign.pub \
  --bundle keycloak-mcp-helper-1.0.0.tgz.sigstore.json \
  --insecure-ignore-tlog=true \
  keycloak-mcp-helper-1.0.0.tgz
```

Published releases use the GitHub Actions release workflow's keyless attestation
identity and canonical release assets.

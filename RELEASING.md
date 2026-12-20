# Releasing

Maintainers publish immutable GitHub Releases from Conventional Commits through
Release Please and the tag-driven release workflow. Hosted workflow results are
build and release-asset evidence only; they are not live-host or integrated
compatibility evidence.

## Release automation flow

1. Every pull request title is validated as a Conventional Commit title
   (`feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `ci`, `build`, `perf`,
   `revert`; optional scope; `!` or `BREAKING CHANGE:` for a major change).
   Squash merging preserves that title as the commit Release Please reads.
2. Merging to `main` runs `.github/workflows/release-please.yml`. It mints a
   short-lived token for the scoped `reytech-release-automation` GitHub App and
   updates one Release Please pull request with the next semantic version and
   `CHANGELOG.md`. `fix:` selects a patch, `feat:` a minor bump, and a
   breaking-change marker a major bump. Non-release commit types are listed in
   the configured changelog sections but do not independently force a release.
3. Merging the Release Please pull request creates the version tag and a
   **draft** GitHub Release (`draft: true`, `force-tag-creation: true`). No
   manual tag is created. Keep at most one unpublished versioned draft per
   repository; new commits accumulate in the next Release Please pull request,
   which is not merged until the previous draft is published or explicitly
   discarded before publication.
4. Tag creation triggers `.github/workflows/release.yml` against the exact tag
   commit. The workflow runs in the protected `release` environment, which is
   limited to `v*` tags and requires a designated reviewer. It reruns checks,
   packs and archives reproducibly, signs and attests, uploads the exact asset
   set to the existing draft without overwriting anything, reads every asset
   back, and updates the draft notes. It never publishes the release and never
   changes repository or package visibility.
5. A person reviews the draft notes, asset inventory, checksums, signature,
   provenance, and qualification evidence, then clicks **Publish release**.
   Publication is the only human gate that makes the release public; immutable
   releases lock the tag and assets. Never edit or replace a published release;
   fix forward with a new patch version. An unpublished draft may be discarded
   and recreated only through this documented maintainer flow.

The initial cutover is bootstrapped at `v1.0.0` in
`release-please-config.json` (`initial-version: 1.0.0`) with an empty
`.release-please-manifest.json`. Release Please then records `1.0.0` in the
manifest when the first release pull request merges.

## Required checks for dependency pull requests

Dependabot version updates are configured in `.github/dependabot.yml` for
`npm` at `/` and `github-actions` at `/`. It only opens reviewable pull
requests; no dependency pull request auto-merges, and release secrets are
absent from dependency jobs. Dependabot PR titles use `fix(deps):` for
production updates and `chore(deps):`/`chore(deps-dev):` for development or CI
updates; a maintainer may retitle a pull request before squash when the real
change warrants another Conventional Commit type.

The `protect-main` ruleset must require an up-to-date branch and these exact
check names for every pull request, including `dependabot[bot]`, with no bot
bypass and no auto-merge:

- `Conventional PR title`
- `Pinned actions and no-overwrite`
- `Checks / Node 24 tests` — `npm test` (including release-tool negative tests)
  and `npm run build`
- `Checks / Package and consumer checks` — clean twice-pack reproducibility,
  tarball allowlist inspection, and clean Node 24 consumer install and CLI
  invocation
- `Checks / Source and secret scans` — secret, private-key, vault/password,
  and forbidden-path scan of all tracked files

A failed, missing, cancelled, or stale required check blocks merge.

## Draft assets and checksum layout

The tag-driven workflow produces exactly six assets for
`keycloak-mcp-helper-X.Y.Z`:

| Draft asset | Production |
|---|---|
| `keycloak-mcp-helper-X.Y.Z.tgz` | `npm pack` from the exact tag after a clean build, packed twice with identical SHA-256 |
| `keycloak-mcp-helper-X.Y.Z.tgz.sigstore.json` | Key-based Cosign blob signature for that exact tarball (`--tlog-upload=false`, no transparency log) |
| `keycloak-mcp-helper-source-<short-sha>.tar.gz` | Deterministic `git archive` of the tagged commit with a single root prefix, built twice identically; includes tracked `release/cosign.pub` and excludes `.git` and generated output |
| `SHA256SUMS` | Exactly three lines in this order: package tarball, source archive, package signature bundle |
| `RELEASE-NOTES.md` | Release Please changelog plus source commit, Node runtime, Keycloak/Agentgateway compatibility, checksum/signature/provenance links, digests for the other five assets, and qualification status; the draft body adds the digest of the uploaded `RELEASE-NOTES.md` asset so all six asset digests are present |
| `cosign-release.pub` | Byte-for-byte copy of tracked `release/cosign.pub` |

`SHA256SUMS` layout (three entries, two-space delimiter):

```text
<sha256>  keycloak-mcp-helper-X.Y.Z.tgz
<sha256>  keycloak-mcp-helper-source-<short-sha>.tar.gz
<sha256>  keycloak-mcp-helper-X.Y.Z.tgz.sigstore.json
```

## Workflow verification gates

- The tag resolves to one full source commit; `package.json` version, a
  `CHANGELOG.md` heading for the version, and the draft release
  `target_commitish` all agree with the checked-out commit.
- The tag workflow requires exactly one existing draft for the tag, not a
  published release or prerelease, with no existing assets. A missing,
  published, or already-populated draft fails closed before upload. Uploads
  never use overwrite flags; duplicate upload is rejected and the workflow also
  proves that rejection against the uploaded tarball before proceeding.
- Tests and scans from `.github/workflows/checks.yml` rerun before packaging.
  The package tarball allowlist rejects traversal, symlinks, unexpected files,
  secrets, and forbidden content. The source archive inventory is compared with
  the tracked tree at the exact tag and scanned for secrets.
- The signature is verified with tracked `release/cosign.pub`, whose SHA-256
  identity is `37f13c9dc614ae278201fe89850254f4c295742ee926daf022ea38be0bbb1cf2`.
  The workflow also verifies that a tampered tarball and a wrong key both fail
  verification.
- GitHub SLSA build provenance is created for the package tarball and source
  archive with the pinned `actions/attest` action. The attesting workflow
  verifies both attestations with the repository and signer workflow pinned
  before upload and again after authenticated draft readback.
- After upload, all six assets are downloaded back with authenticated read
  access and checked for exact filenames, byte lengths, checksums, tracked-key
  signature, provenance, and byte-for-byte public-key copy. The draft body is
  then updated with all six asset digests (the uploaded `RELEASE-NOTES.md`
  asset itself lists the other five because a file cannot contain its own
  SHA-256), re-checked for every digest row, and re-asserted as still
  unpublished.

All third-party Actions are pinned by full 40-character commit SHA with a
`# vX.Y.Z` label; the policy check resolves the upstream repository tag and
fails closed on a missing label, a label/SHA mismatch, an unreachable or
missing tag, or multiple pins for one action. Downloaded tools are pinned by
version and digest (Cosign v2.5.2), checkouts use
`persist-credentials: false`, and only the protected `release` tag job receives
draft write, attestation, or signing permissions. Pull-request and dependency
jobs are read-only and receive no signing or environment secrets.

## Consumer verification

Download the published release assets and verify from a checkout containing
`release/cosign.pub`:

```sh
sha256sum -c SHA256SUMS
cosign verify-blob \
  --key release/cosign.pub \
  --bundle keycloak-mcp-helper-1.0.0.tgz.sigstore.json \
  --insecure-ignore-tlog=true \
  keycloak-mcp-helper-1.0.0.tgz
gh attestation verify keycloak-mcp-helper-1.0.0.tgz \
  --repo reytech-foundry/keycloak-mcp-helper \
  --signer-workflow reytech-foundry/keycloak-mcp-helper/.github/workflows/release.yml
```

Compatibility statement: the Profile-A contract targets pinned Keycloak 26.8.2
token behavior and synthetic Agentgateway 1.7.0 policy/transport coverage as
documented in `README.md`. Live integrated compatibility is qualified only on
the separate disposable-host gate; hosted CI and release-workflow success is not
a substitute for that evidence.

## Signing key and environment boundary

Signing material lives only in the protected GitHub `release` environment
secrets `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD`; values are never written to
source, logs, release notes, or comments, and are materialized only as a mode
`0600` temporary key file inside the signing step and removed on exit. Tracked
`release/cosign.pub` remains the consumer verification key. The scoped GitHub
App only creates Release Please branches, pull requests, labels, tags, and
drafts; it has no package/registry or environment secret access. Only a human
can click **Publish release**.

## Published-release notification to the adapter

`.github/workflows/notify-adapter-release.yml` runs only on a human-published,
non-prerelease `release: published` event. It uses a short-lived scoped GitHub
App token restricted to `paperclip-podman-adapter` and sends a
`repository_dispatch` with event type `helper-release-published` and a payload
containing only `source_repository` (`reytech-foundry/keycloak-mcp-helper`) and
the explicit `tag`. It receives no signing secrets or draft permissions and
does not send artifacts, digests, keys, or trust decisions. The adapter
receiver resolves the published release and verifies its exact assets
independently.

## Local checks

```sh
node --version   # v24.x
npm test
npm run build
node scripts/scan-source.mjs
node scripts/release-tools.mjs verify-package --version "$(node -p "require('./package.json').version")"
```

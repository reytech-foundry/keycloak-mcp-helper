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

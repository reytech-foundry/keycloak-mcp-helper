# CI notes

CI runs `.github/workflows/checks.yml`: pinned `actions/checkout` and
`actions/setup-node` commits, Node 24, `npm test` (native TypeScript type
stripping, no network), and `npm run build` to prove the compiled package
runtime builds. Workflows are source definitions only; release
qualification is performed in the approved execution environment, not on
GitHub-hosted runners.

The release workflow is tag-driven and pinned by full commit SHA. It verifies
tag, `package.json` version, and checked-out source commit agreement; packs and
inspects the allowlisted tarball; rejects unexpected contents; installs and
invokes the CLI in a clean Node 24 consumer; writes `SHA256SUMS`; attests
build provenance; and never overwrites existing release assets.

# CI notes

CI runs `.github/workflows/checks.yml` through `.github/workflows/ci.yml` on
pull requests, pushes to `main`, and `workflow_dispatch`. It uses pinned
`actions/checkout` and `actions/setup-node` commit SHAs and Node 24.

Required host-independent checks:

- `Checks / Node 24 tests` — `npm test` (native TypeScript type stripping, no
  network) and `npm run build`.
- `Checks / Package and consumer checks` — clean twice-pack reproducibility,
  tarball allowlist inspection, and clean Node 24 consumer install and CLI
  invocation.
- `Checks / Source and secret scans` — secret, private-key, vault/password, and
  forbidden-path scan of tracked files, plus the publication gate for proposed
  changes.

### Publication gate

`scripts/publication-gate.mjs` runs as a step inside
`Checks / Source and secret scans` for pull requests and branch pushes. It scans
only the proposed new commits and the files they touch for generic secret
patterns and generic tenant-reference rules; existing history and already-merged
content are never scanned, rewritten or touched. The gate requires no
operator-supplied secret or manual configuration beyond the repository identity
provided by GitHub Actions. It fails closed on any proposed line, path, touched
file or commit message that matches a secret pattern or a tenant-reference rule:
non-placeholder email addresses (outside the `example.com`, `example.org`,
`example.net`, `.example`, `.test`, `.invalid` and `.localhost` placeholders and
GitHub noreply addresses), GitHub repository URLs for the repository owner
outside the three public repositories, internal-only hostname URLs, and
non-example inventory or export file paths. Specific installation, agent and
project names that cannot be matched by a generic rule remain the
responsibility of the pull-request checklist and review. Merge commits are
excluded from the per-commit scan so already-merged base content is not
evaluated; the net proposed diff and touched files are still checked. Findings
print only rule identifiers and a non-sensitive location (path/line, commit, or
a `path-sha256:` anchor when a path itself matches a secret or tenant-reference
rule), never the matched value. Issue identifiers such as `REYA-591` remain
allowed in commit messages and comments. Pull requests use
`.github/pull_request_template.md` for the public-repository hygiene checklist.

The `Conventional PR title` and `Pinned actions and no-overwrite` policy checks
run in `.github/workflows/policy.yml` for every pull request, including
Dependabot pull requests. The pinned-actions check requires each third-party
Action to use a full commit SHA with a `# vX.Y.Z` label that matches the
upstream repository tag, to use a single pin per Action, and to avoid overwrite
flags. Dependency pull requests receive no signing secrets, draft write
permissions, or bypass, and never auto-merge.

Release automation:

- `.github/workflows/release-please.yml` maintains one Release Please pull
  request and creates a draft release and version tag when it merges.
- `.github/workflows/release.yml` is tag-driven, runs in the protected
  `release` environment, verifies reproducibility, consumer behavior, tracked
  key signature, tamper/wrong-key rejection, provenance, exact asset inventory,
  and authenticated draft readback. It fills the existing unpublished draft and
  never publishes or changes visibility.
- `.github/workflows/notify-adapter-release.yml` notifies the adapter only
  after a human publishes a non-prerelease helper release.

Workflows are release and build evidence only; integrated compatibility is
qualified separately on the disposable-host gate. See `RELEASING.md`.

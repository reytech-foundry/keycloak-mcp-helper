# Changelog

All notable changes are documented here. The project follows semantic
versioning.

## 1.0.0

- Release-candidate provenance signing key rotated: `release/cosign.pub` and
  the documented release-key identity now identify the current candidate
  verification key.
- First public release of the CLI-first `keycloak-mcp-helper` package.
- Published package ships compiled ESM `.js` files from the retained TypeScript
  sources, so a clean Node 24 consumer install does not rely on TypeScript
  stripping inside `node_modules`.
- Revised Profile-A access-token contract: `nbf` is optional because pinned
  Keycloak 26.8.2 mints `iat`/`exp` without `nbf`; when present it is validated
  strictly.
- Revised Profile-A audience contract (user-approved): `aud` is the exact
  two-element set `{gatewayAudience, selectedServiceAudience}`; array order is
  not significant because stock Keycloak 26.8.2 mapper order is unstable.
  Duplicates, extras, and missing audiences remain rejected.
- `keycloak-mcp-bridge` stdio MCP bridge with strict Profile-A validation and
  `private_key_jwt` client assertions.
- Explicit operator-supplied identity configuration; no bundled identity
  fallback.
- Host-local `0600` key checks, symlink/regular-file checks, HTTPS/loopback
  endpoint validation, redirect refusal, request timeouts, proxy environment
  enforcement, and SSRF-safe target mapping.
- Bounded one-retry handling for replay-safe reads only.

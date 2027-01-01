# Changelog

All notable changes are documented here. The project follows semantic
versioning.

## [1.2.0](https://github.com/reytech-foundry/keycloak-mcp-helper/compare/v1.1.2...v1.2.0) (2027-01-01)


### Features

* **llm:** authorize exact model aliases per role map (REYA-581) ([efa0e8a](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/efa0e8a3e738f90cbdeee8a39ab9c8685be993fb))
* **llm:** per-alias LLM authorization map (REYA-581) ([f4e9ccf](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/f4e9ccf5654e10e1d6e70a1e8e9cb6be7687e874))
* **security:** add future-change publication gate (REYA-591) ([a7d77b2](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/a7d77b263899d283c64859a2472255df33aec4f0))
* **security:** add public repository publication gate (REYA-591) ([1d5ee59](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/1d5ee593f98ec1f78bfb8134eff36ce06cb8003b))
* **security:** run publication gate in helper CI checks (REYA-591) ([355fcc6](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/355fcc6ceb5e2c80562965e2fb52fd527d2db207))


### Bug Fixes

* **security:** redact sensitive paths and skip merge commits in publication gate (REYA-591) ([708cf1e](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/708cf1ec7da368a25b8e7da09da523c6f71ce7a5))


### Code Refactoring

* **security:** drop publication denylist secret for built-in tenant rules (REYA-591) ([3f20e94](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/3f20e947cfa559ef277a04e8a8c021f5b89d4eec))


### Tests

* **acceptance:** add GAP-11 helper per-alias contract checks (REYA-589) ([6aa340e](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/6aa340e41fbc006676bf2e0016d54190f538632c))
* **acceptance:** add GAP-11 helper per-alias contract checks (REYA-589) ([0ca2f05](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/0ca2f05bd11fcd77c7d2bee27a18c1c47760fb7f))


### Continuous Integration

* **security:** remove publication denylist secret handoff (REYA-591) ([70b3dba](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/70b3dbaa89a570598489e772dcb7d178a3f6eddc))

## [1.1.2](https://github.com/reytech-foundry/keycloak-mcp-helper/compare/v1.1.1...v1.1.2) (2026-12-30)


### Bug Fixes

* **llm:** accept RFC 7519 scalar gateway audience for llm.infer ([3fc46c2](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/3fc46c271a5dbd98d28f05c8dffa37b37c0c5009))
* **llm:** accept RFC 7519 scalar gateway audience for llm.infer ([5fb6c38](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/5fb6c3864485cbf0ff43887a1f343c626d8163c8))

## [1.1.1](https://github.com/reytech-foundry/keycloak-mcp-helper/compare/v1.1.0...v1.1.1) (2026-12-27)


### Miscellaneous Chores

* **deps:** bump actions/checkout from 4.2.2 to 7.0.1 ([543c580](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/543c58016e4b3a766e0882e1ef1fa6a8fbbe38e8))
* **deps:** bump actions/setup-node from 4.4.0 to 7.2.0 ([1ea6108](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/1ea61086f600c6d93f0d6a0e602ce004e5538350))

## [1.1.0](https://github.com/reytech-foundry/keycloak-mcp-helper/compare/v1.0.1...v1.1.0) (2026-12-26)


### Features

* **helper:** add OpenCode bearer authentication plugin ([dfb8673](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/dfb8673cf717a3360d79e6db1beca67cac98b7e5))
* **helper:** add OpenCode bearer plugin and hardened enrollment (REYA-444, REYA-452) ([2401f7a](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/2401f7af5998164833d12dd89300b090b7a89b35))


### Bug Fixes

* **helper:** generalize role/path extension and exercise pinned OpenCode retry path ([2f78a84](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/2f78a8428a236a96c81dd9967ad5d707763fa359))


### Documentation

* **helper:** record sanitized OpenCode 1.18.34 retry evidence ([e9cc599](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/e9cc599a0b1a613bdb4d9f66801c95ab27e25d0c))

## [1.0.1](https://github.com/reytech-foundry/keycloak-mcp-helper/compare/v1.0.0...v1.0.1) (2026-12-20)


### Bug Fixes

* **helper:** enforce pin labels and emit six-asset draft digests ([3e46dee](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/3e46dee6e3b2383cbc8e86a6ab0fd10e17626505))
* **helper:** generate six-asset draft note digests ([746af73](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/746af739dbc2736595bff8c7d7f024e58d82b847))
* **helper:** unify reviewed action pin and complete release documentation ([0224e27](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/0224e27b97c2fcb25b1fa57ec8cfd3faca9f15f0))
* **helper:** unify reviewed action pin, document upgrades, complete draft note digests ([d5a2325](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/d5a2325e09631a58663decad1b32d4dc947af664))
* **helper:** verify reviewed action pins and document upgrade/rollback ([568a335](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/568a335ab323a9fddc4c8c7b206e9615b97796c6))


### Tests

* **helper:** cover six-asset draft note digests ([729298a](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/729298ab50db1606b8876b50b261f06c18fe66f4))

## 1.0.0 (2026-12-20)


### Features

* **release:** add helper release artifact and verification tooling ([c75de37](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/c75de377645f57915bfad21b2fbeb17cb2716774))
* **release:** add helper release scan and verification tests ([a92a1a7](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/a92a1a7caf62e8338d1b40f8583a9321e18961fb))
* **release:** add tag-driven helper release workflow ([269de87](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/269de87e75153656a4f58be4bba3dda4f170f25c))
* **release:** implement helper draft-and-sign pipeline ([b923a0c](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/b923a0c56ad3abe414733790d434bc053bf5dd61))
* **release:** implement helper draft-and-sign pipeline ([457acff](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/457acff412e7e96d1309165e0c47d765f41d057d))


### Bug Fixes

* **release:** correct scan regex escaping ([a536674](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/a536674665c5f084320a25201047824107862958))
* **release:** keep original blank line in release tool script ([0a75b64](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/0a75b645f95280f08841633a78e218e7808fe9f0))


### Documentation

* **release:** document helper draft-and-sign flow ([fe5ffaf](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/fe5ffaf84d31b97af4b801d0986002cb02b2d0ee))


### Miscellaneous Chores

* **release:** establish release-automation foundation ([0c8b111](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/0c8b1119c837d25f680fff911ade1190985e5988))
* **release:** establish release-automation foundation ([d36d788](https://github.com/reytech-foundry/keycloak-mcp-helper/commit/d36d788459b060e23dd0b92f6b28baeb88fba605))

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

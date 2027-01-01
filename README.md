# keycloak-mcp-helper

`keycloak-mcp-helper` is a CLI-first Node 24 package. Its deliverable is the
`keycloak-mcp-bridge` stdio MCP server: an agent launches it locally, and it
mints the agent's own short-lived Keycloak access token with a
`private_key_jwt` client assertion, validates the Profile-A claims against the
realm JWKS, and forwards MCP requests to Agentgateway.

No token, assertion, or private key is written to disk, the environment, argv,
or logs. Secrets are not accepted from the configuration file.

## Requirements

- Node.js `>=24` (ESM). TypeScript sources are retained for development and
  tests; the published package ships compiled `.js` files.
- A confidential Keycloak client configured for signed-JWT authentication
  (`private_key_jwt`) and a Profile-A access-token contract
- An Agentgateway endpoint that validates the same Profile-A tokens
- An operator-supplied identity profile and bridge configuration

## Quick start

```sh
git clone https://github.com/reytech-foundry/keycloak-mcp-helper.git
cd keycloak-mcp-helper
npm test
npm run build
```

Run the built CLI with a bridge configuration:

```sh
KEYCLOAK_MCP_CONFIG=/path/to/bridge.json node dist/bin/keycloak-mcp-bridge.js
```

Or install the package tarball and run the `keycloak-mcp-bridge`
executable:

```sh
npm install ./keycloak-mcp-helper-1.0.0.tgz
keycloak-mcp-bridge
```

Recommended layout (the paths are examples; choose your own):

- config file `0644` (non-secret names, paths, and the identity profile)
- per-agent private key `0600`, owned by the sandbox user
- realm public JWKS `0644`

## Version upgrades, rollback, and supported path

**Supported managed path:** on provisioned Paperclip hosts, the supported
upgrade and rollback path is `paperclip-provisioning`'s side-by-side upgrade
and rollback flow (`reytech-foundry/paperclip-provisioning`:
`docs/operations.md` and `docs/components.md`). Provisioning stages a new
candidate version beside the deployed version under
`/opt/paperclip-provisioning/<version>`, binds the environment to the new
locked candidate, and rolls back by restoring the prior version's environment
binding and removing the current version's enrolled clients, private keys,
and helper/configuration trees. It never restores a client secret or
client-secret fallback and never overwrites an existing versioned directory in
place. Use those documented flows and verification commands rather than
editing installed helper files or substituting a package in place.

For a standalone consumer upgrade outside a managed provisioning host:

1. Download the next published release's immutable assets and verify
   `SHA256SUMS`, the Cosign signature with `release/cosign.pub`, and build
   provenance using the commands in `RELEASING.md`.
2. Install the verified new tarball (for example
   `npm install ./keycloak-mcp-helper-X.Y.Z.tgz`) beside the prior version and
   point `KEYCLOAK_MCP_CONFIG` at the existing non-secret bridge configuration.
   The helper's version upgrade does not rotate the agent private key, change
   Keycloak client enrollment, or alter the identity profile.
3. Restart the bridge and confirm a token mint/renewal works against the
   current realm JWKS and Agentgateway. Keep the prior version available until
   the new version is verified.

To roll back a standalone installation, reinstall the previous verified
release tarball from its immutable published assets, restore its prior
configuration if changed, restart the bridge, and confirm operation. Do not
edit, replace, or republish an existing release; fix forward with a new
version. On a managed Paperclip host, use provisioning's rollback flow instead
of a manual package rollback.

## Configuration

See `examples/identity.example.json` for the operator-supplied identity
profile and `examples/bridge.example.json` for a complete bridge configuration.
Every field is required unless marked optional.

| Field | Meaning |
|---|---|
| `issuer` | Exact Keycloak realm issuer URL |
| `tokenEndpoint` | Exact HTTPS token endpoint used as assertion `aud` |
| `clientId` | `clientIdPrefix + agentId` for the enrolled agent |
| `agentId` | Opaque agent id (`[a-z0-9-]`, 3-64 chars) |
| `kid` | Stable key id for the agent's RSA key |
| `privateKeyPath` | Host-local mode `0600` private key path |
| `jwksFile` | Realm public JWKS file path |
| `gatewayUrl` | Agentgateway MCP URL (HTTPS or loopback HTTP) |
| `target` | One fixed target name from the identity profile |
| `identity` | Operator-supplied identity profile (no built-in default) |
| `requestTimeoutSeconds` | Optional request timeout, 1..60 (default 15) |
| `readOnlyTools` | Optional exact tool names treated as replay-safe reads |
| `llm` | Optional LLM plugin profile settings (origin/path allowlist, exact-alias authorization map, subject) |

Audience and scope are never taken from a caller: they are derived from the
selected fixed `target` and the supplied identity profile. A conflicting
`scope` or `serviceAudience` fails closed.

## LLM bearer plugin

The bundled `dist/plugin/opencode-agentgateway-auth.js` server plugin mints the
separate single-purpose `llm.infer` token with the same `private_key_jwt`
configuration, authorizes each requested model alias against the configured
exact-alias role map and the token's realm roles before any upstream provider
request, injects the bearer only for the exact gateway origin and allowed `/v1`
paths, refuses redirects, renews in memory after 60 seconds, and normalizes
transient failures so neither OpenCode retry layer can replay a chat request.
`test/opencodePath.test.ts` exercises the actual pinned OpenCode 1.18.34 path
with loopback fake endpoints; see `docs/opencode-integration.md` for the
OpenCode provider/plugin configuration, per-alias role and path extension notes,
and placeholder auth entry requirements.

### Proxy environment

Non-loopback endpoints require the explicit egress proxy environment because
Node's built-in fetch ignores proxy variables by default:

```sh
NODE_USE_ENV_PROXY=1 HTTPS_PROXY=http://proxy.example:8080 keycloak-mcp-bridge
```

Without both values the bridge refuses to start (`PROXY_ENV_REQUIRED`).

## Profile-A contract

- Access tokens: RS256 with matching realm-JWKS `kid`, exact issuer, client
  identity, non-empty `sub`, `exp`, `iat`, `jti` 16-128 chars, maximum
  lifetime 120 seconds. `nbf` is optional (pinned Keycloak 26.8.2 emits
  `iat`/`exp` only); when present it must be an integer and passes the same
  not-before checks as `iat`.
- `azp` is exactly `<clientIdPrefix><agent_id>`.
- The configured namespace object contains `agent_id`, non-empty `targets`, and
  optional `permissions` limited to those targets.
- `aud` is exactly the two-element set `{gatewayAudience, selectedServiceAudience}` (array order is not significant; no duplicates or extras).
- `scope` equals the selected target's configured scope.
- `realm_access.roles` contains the configured executor role.
- Extra, duplicate, or missing audiences, extra scopes, `<namespace>.service`, invalid
  `nbf` when present, and forbidden claims (at any nesting depth) are
  rejected.
- Client assertions: `grant_type=client_credentials`, fixed target scope,
  `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`,
  RS256 assertion with matching `kid`, `iss = sub = clientId`, `aud` equal to
  the exact HTTPS token endpoint, `iat = nbf`, fresh 16-128 char `jti`, and
  `0 < exp - iat <= 60` seconds. No `client_secret` is supported.

## OpenCode integration

See `docs/opencode-integration.md` for a complete working OpenCode local MCP
entry and every required configuration field.

## Security

See `SECURITY.md`. Report vulnerabilities through the repository's private
security advisory channel, never in a public issue.

## Maintainers

See `RELEASING.md` and `CHANGELOG.md`. The package `files` allowlist excludes
tests, fixtures, CI notes, and development reports from the npm tarball.

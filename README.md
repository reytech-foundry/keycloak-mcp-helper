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

Audience and scope are never taken from a caller: they are derived from the
selected fixed `target` and the supplied identity profile. A conflicting
`scope` or `serviceAudience` fails closed.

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

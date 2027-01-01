# OpenCode integration

OpenCode starts `keycloak-mcp-bridge` as a local stdio MCP server inside the
agent sandbox. Each agent has its own config file and its own mode `0600`
private key; no static bearer header is used.

## OpenCode config

Add this local MCP entry to the agent's OpenCode configuration (for example
`opencode.json`):

```json
{
  "mcp": {
    "agentgateway": {
      "type": "local",
      "command": [
        "node",
        "/opt/keycloak-mcp-helper/dist/bin/keycloak-mcp-bridge.js"
      ],
      "environment": {
        "KEYCLOAK_MCP_CONFIG": "/run/example/agents/alpha7/bridge.json",
        "NODE_USE_ENV_PROXY": "1",
        "HTTPS_PROXY": "http://proxy.example:8080"
      },
      "enabled": true
    }
  }
}
```

Omit `NODE_USE_ENV_PROXY` and `HTTPS_PROXY` only when both the token endpoint
and `gatewayUrl` are loopback addresses. Non-loopback endpoints require them.

## Bridge configuration

`KEYCLOAK_MCP_CONFIG` points at a non-secret `0644` JSON file containing every
required field, including the full identity profile:

```json
{
  "issuer": "https://keycloak.example.com/realms/example",
  "tokenEndpoint": "https://keycloak.example.com/realms/example/protocol/openid-connect/token",
  "clientId": "example-agent-alpha7",
  "agentId": "alpha7",
  "kid": "example-kid-1",
  "privateKeyPath": "/run/example/agents/alpha7/private-key.pem",
  "jwksFile": "/run/example/config/realm-jwks.json",
  "gatewayUrl": "https://gateway.example.com/mcp",
  "target": "docs",
  "requestTimeoutSeconds": 15,
  "readOnlyTools": ["docs_get_v1", "tasks_get_v1"],
  "identity": {
    "clientIdPrefix": "example-agent-",
    "claimNamespace": "example",
    "gatewayAudience": "agentgateway",
    "executorRole": "executor",
    "serviceTargets": [
      {
        "name": "docs",
        "serviceAudience": "docs-service",
        "scope": "docs-service",
        "executionServiceClient": "docs-service-client",
        "permissions": ["docs.read", "docs.write"]
      },
      {
        "name": "tasks",
        "serviceAudience": "tasks-service",
        "scope": "tasks-service",
        "executionServiceClient": "tasks-service-client",
        "permissions": ["tasks.read", "tasks.write", "tasks.update"]
      }
    ],
    "toolRules": [
      { "target": "docs", "tool": "docs_get_v1", "permission": "docs.read" },
      { "target": "docs", "tool": "docs_create_v1", "permission": "docs.write" },
      { "target": "tasks", "tool": "tasks_get_v1", "permission": "tasks.read" },
      { "target": "tasks", "tool": "tasks_update_v1", "permission": "tasks.update" }
    ]
  }
}
```

The private key file must be a regular file with mode `0600` owned by the
sandbox user. The realm public JWKS is non-secret data. The config file contains
no secret values.

## What the bridge enforces

- The configured `clientId` must equal `clientIdPrefix + agentId`; the target
  must exist in `identity.serviceTargets`.
- Token requests use `private_key_jwt` only, with a fresh `jti` and a lifetime
  of at most 60 seconds for the client assertion.
- Returned access tokens are fully verified before use: RS256, matching `kid`,
  exact issuer, `azp`, exact two-element audience set, exact target scope, namespace
  claims, executor role, `exp`, `iat`, `jti`, and maximum 120 second lifetime.
  `nbf` is optional and validated strictly when present.
- Redirects are refused and each request is bounded by
  `requestTimeoutSeconds`.
- At most one 401 retry is sent, only for replay-safe reads, and only after the
  token is provably refreshed. Mutations and 403/denial responses never retry.
- Errors contain sanitized codes only; tokens, assertions, and private keys are
  never logged or serialized.

## Verification checklist

1. Start a fresh session and call a read tool; Agentgateway should see the
   agent's `azp` (`<clientIdPrefix><agentId>`).
2. Wait past the renewal point and confirm the next call refreshes in memory.
3. Confirm a token minted for a second agent is rejected for this agent.
4. Confirm expired, tampered, wrong-key, wrong-audience, and wrong-scope tokens
   fail closed, and that no token or key appears in logs.

## OpenCode LLM bearer authentication

The package also bundles an absolute-path OpenCode server plugin at
`dist/plugin/opencode-agentgateway-auth.js`. It reuses the same non-secret
`bridge.json` and mode `0600` private key as the MCP bridge, but mints a
separate single-purpose token with `scope=llm.infer`. It never calls OpenCode's
auth-storage API, persists no token or assertion, and performs no downloads.
The returned `llm.infer` token is verified before use: it must carry only the
gateway audience, encoded either as the RFC 7519 scalar string or as a
one-element array, with no MCP service audience or namespace claims.

The provider facade is OpenAI-compatible and named `agentgateway`; only the
managed aliases are exposed:

```json
{
  "plugin": [
    [
      "/opt/keycloak-mcp-helper/dist/plugin/opencode-agentgateway-auth.js",
      { "configPath": "/run/example/agents/alpha7/bridge.json" }
    ]
  ],
  "enabled_providers": ["agentgateway"],
  "provider": {
    "agentgateway": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Agentgateway",
      "options": { "baseURL": "https://gateway.example.com/v1" },
      "models": {
        "default": { "name": "Default" },
        "architect": { "name": "Architect" }
      }
    }
  },
  "model": "agentgateway/default",
  "small_model": "agentgateway/default"
}
```

OpenCode only invokes the plugin `auth.loader` when a stored provider auth
entry exists. Stage a **non-secret placeholder** entry for `agentgateway`
through `OPENCODE_AUTH_CONTENT`, for example
`{"agentgateway":{"type":"api","key":"agentgateway-nonsecret-placeholder"}}`;
the loader replaces it with the same non-secret placeholder SDK key and a
custom fetch that injects the short-lived Keycloak bearer per request. No
real provider credential or Keycloak token is stored in OpenCode auth storage.

The plugin config accepts the existing bridge fields plus an optional `llm`
block. Authorization is a generic exact-alias map; adding an alias or role is a
configuration-only change:

```json
{
  "llm": {
    "aliases": {
      "alpha-alias": {
        "requiredRoles": ["specialist-role"],
        "forbiddenRoles": ["restricted-role"]
      },
      "beta-alias": {
        "requiredRoles": ["reviewer-role"],
        "forbiddenRoles": ["restricted-role"]
      }
    },
    "expectedSubject": "service-account-alpha7"
  }
}
```

- `gatewayOrigin` is pinned to the `gatewayUrl` origin and `allowedPaths`
  defaults to exactly `/v1/models` and `/v1/chat/completions`; requests to any
  other origin, path, query, fragment, credentials, or redirect are refused
  before a bearer is disclosed.
- `aliases` maps exact model aliases to `requiredRoles` and `forbiddenRoles`
  lists of arbitrary exact Keycloak realm role names. Alias keys must be exact
  identifiers (no wildcards, prefixes, whitespace, or case folding), and each
  alias entry accepts only `requiredRoles` and `forbiddenRoles`; unknown fields
  or invalid role lists fail configuration validation. The previous
  single-alias top-level `expectedArchitect`, `requiredRoles`, and
  `forbiddenRoles` fields are removed and are rejected as unknown fields.
- Before any upstream provider request, the provider fetch parses the JSON
  request body `model` value and requires it to be a configured exact alias.
  An unknown or unconfigured alias fails with `LLM_MODEL_ALIAS_UNKNOWN` before
  token acquisition; missing, malformed, or non-string model requests fail with
  `LLM_REQUEST_BODY_INVALID` or `LLM_MODEL_ALIAS_INVALID`. After token
  acquisition, the token's realm roles are checked against that alias's
  `requiredRoles` and `forbiddenRoles`: a missing required role fails with
  `LLM_MODEL_ALIAS_DENIED` and reason `ROLE_MISSING`, and a present forbidden
  role fails with reason `ROLE_UNEXPECTED`, both before the upstream request.
  Model discovery (`GET /v1/models`) carries no model alias and is passed
  through only after token validation; it makes no upstream provider call.
- `expectedSubject` binds the token `sub` when supplied. No alias or role name
  is hardcoded in the helper; a new alias or role is authorized by editing the
  `llm.aliases` map only.
- `allowedPaths` defaults to the exact canonical gateway path allowlist
  rendered by provisioning (`roles/podman_environment/templates/
  bridge.json.j2`). Adding an approved exact path requires changing every
  location: this helper's `DEFAULT_ALLOWED_GATEWAY_PATHS` in
  `src/llmProfile.ts`, the rendered bridge `llm.allowedPaths`, the gateway
  path policy (`agentgateway_llm_allowed_paths` in
  `roles/agentgateway/defaults/main.yml`, consumed by
  `roles/agentgateway/templates/config.yaml.j2`), the route path in the
  gateway configuration, and `docs/model-routing-registry.yml`. Prefixes,
  wildcards, and unregistered paths remain denied.
- Staging CA trust is preserved through the standard runtime environment
  (`NODE_EXTRA_CA_CERTS=/run/paperclip/config/staging-ca-roots.pem`); the
  plugin uses the native fetch implementation and does not disable TLS
  verification.
- The loader returns `timeout: false`, `headerTimeout: false`, and
  `chunkTimeout: false` to disable OpenCode's provider timeout wrapper; this
  setting by itself is not no-replay evidence. The plugin normalizes 401, 403,
  408, 429, 5xx, redirect, connection, timeout, and mid-stream failures into a
  terminal, sanitized, non-retryable response/error, and the original upstream
  status is retained in `x-agentgateway-upstream-status` for operators.
  No-replay is exercised through the actual pinned OpenCode 1.18.34 path by
  `test/opencodePath.test.ts` (using loopback fake token, selected-provider,
  and alternate-provider endpoints) for 401, 408, 429, 500, timeout,
  connection failure, and mid-stream failure; it asserts at most one attempt
  to the selected provider, zero attempts to the other provider, no alternate
  model/provider selection, and a surfaced sanitized failure. Run it with
  `OPENCODE_BIN=/path/to/opencode node --test test/opencodePath.test.ts` (set
  `OPENCODE_PATH_EVIDENCE_OUT=/tmp/opencode-retry-evidence.json` to record
  sanitized evidence). The test skips only when the pinned OpenCode 1.18.34
  binary or its plugin dependency is unavailable.
- OpenCode staged configuration should still disable automatic auxiliary
  calls (`agent.title.disable`, `agent.summary.disable`,
  `agent.compaction.disable`, and `compaction.auto: false`) so a canary with
  zero auxiliary-call allowance makes no extra requests. The OpenCode title
  path passes `retries: 2` and is not separately exercised by the main
  chat-path evidence above.
- The provider placeholder auth entry and all config values are non-secret.
  The plugin and provider configuration contain no provider key or bearer
  token; Agentgateway alone holds provider credentials.

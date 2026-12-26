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
        "/opt/keycloak-mcp-helper/node_modules/keycloak-mcp-helper/dist/bin/keycloak-mcp-bridge.js"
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

The provider facade is OpenAI-compatible and named `agentgateway`; only the
managed aliases are exposed:

```json
{
  "plugin": [
    [
      "/opt/keycloak-mcp-helper/node_modules/keycloak-mcp-helper/dist/plugin/opencode-agentgateway-auth.js",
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
block:

```json
{
  "llm": {
    "expectedArchitect": false,
    "forbiddenRoles": ["reviewer"],
    "requiredRoles": [],
    "expectedSubject": "service-account-alpha7"
  }
}
```

- `gatewayOrigin` is pinned to the `gatewayUrl` origin and `allowedPaths`
  defaults to exactly `/v1/models` and `/v1/chat/completions`; requests to any
  other origin, path, query, fragment, credentials, or redirect are refused
  before a bearer is disclosed.
- `expectedArchitect` is `true` for the CTO architect and `false` (default) for
  every other agent. `requiredRoles`/`forbiddenRoles` add exact role checks;
  `expectedSubject` binds the token `sub` when supplied.
- Staging CA trust is preserved through the standard runtime environment
  (`NODE_EXTRA_CA_CERTS=/run/paperclip/config/staging-ca-roots.pem`); the
  plugin uses the native fetch implementation and does not disable TLS
  verification.
- The loader returns `timeout: false`, `headerTimeout: false`, and
  `chunkTimeout: false` so OpenCode's timeout wrapper cannot turn a retryable
  timeout error into a replay. The plugin normalizes 401, 408, 429, 5xx,
  redirect, connection, timeout, and mid-stream failures into a terminal,
  sanitized, non-retryable response/error. Existing `maxRetries` settings
  cannot replay a non-idempotent chat request; the original upstream status is
  retained in `x-agentgateway-upstream-status` for operators.
- The provider placeholder auth entry and all config values are non-secret.
  The plugin and provider configuration contain no provider key or bearer
  token; Agentgateway alone holds provider credentials.

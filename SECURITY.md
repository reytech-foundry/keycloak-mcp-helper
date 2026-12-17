# Security policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use the repository's
private security advisory channel and include the affected version, a
minimal reproduction, and the impact you observed. Do not include live
tokens, private keys, or production secrets.

## Security model

- `keycloak-mcp-bridge` is a stdio MCP client. It reads one operator-supplied
  configuration file, mints a short-lived access token with a `private_key_jwt`
  client assertion, validates the returned Profile-A token, and forwards MCP
  requests to Agentgateway.
- The per-agent RSA private key is host-local and must be mode `0600`. The
  bridge refuses symlinks, non-regular files, and any other mode. The realm
  public JWKS and the configuration are non-secret data.
- Tokens, client assertions, and private keys are kept in memory and never
  written to disk, argv, the environment, or logs; errors are sanitized codes.
- Access tokens require RS256 with a matching realm-JWKS `kid`, exact issuer,
  client identity, `sub`, `exp`, `iat`, 16-128 character `jti`, and a lifetime
  of at most 120 seconds. `nbf` is optional because pinned Keycloak 26.8.2 does
  not emit it; when present it is validated strictly.
- Client-secret authentication is not supported.
- Endpoints must use HTTPS (loopback HTTP is permitted for a local gateway).
  Redirects are refused, requests time out, and non-loopback endpoints require
  an explicit proxy environment (`NODE_USE_ENV_PROXY=1` and `HTTPS_PROXY`).
- Retry is limited to one first-401 retry for replay-safe operations with a
  provably fresh token. Mutations, 403 responses, and second 401s are never
  retried.

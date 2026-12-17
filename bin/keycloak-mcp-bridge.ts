#!/usr/bin/env node
/**
 * Stdio <-> Agentgateway MCP bridge with Profile-A tokens.
 *
 * For each request the bridge mints the enrolled agent's own short-lived token
 * with a private_key_jwt assertion, verifies it against the configured
 * Profile-A rules, and forwards it to Agentgateway. A replay-safe read is
 * retried at most once on 401 with a provably fresh token.
 *
 * No token is written to disk, the environment, argv, or logs. The only
 * credential on disk is the mode-0600 per-agent private key, which the bridge
 * reads into memory. Configuration is operator-supplied; there is no bundled
 * identity fallback.
 *
 * Usage: KEYCLOAK_MCP_CONFIG=/path/to/bridge.json node keycloak-mcp-bridge.ts
 */
import { createInterface } from "node:readline";
import { ProfileAGatewayMcpClient, ProfileATokenClient } from "../src/gatewayMcp.ts";
import { parseBridgeConfig, type BridgeConfig } from "../src/bridgeConfig.ts";
import {
  readPrivateKeyFile,
  readJwksFile,
  readRegularFile,
  safeFetch,
  validateProxyEnvironment,
} from "../src/safety.ts";
import { HelperError, toSanitizedProblem } from "../src/secrets.ts";

function fail(code: string): never {
  process.stderr.write(JSON.stringify({ code }) + "\n");
  process.exit(1);
}

function errorCode(error: unknown, fallback: string): string {
  if (error instanceof HelperError) return error.code;
  return toSanitizedProblem(error).code ?? fallback;
}

function loadConfig(): BridgeConfig {
  const path = process.env.KEYCLOAK_MCP_CONFIG;
  if (typeof path !== "string" || path.length === 0) fail("CONFIG_MISSING");
  let raw: unknown;
  try {
    raw = JSON.parse(readRegularFile(path, "CONFIG_UNREADABLE", "CONFIG_SYMLINK"));
  } catch (error) {
    fail(errorCode(error, "CONFIG_UNREADABLE"));
  }
  try {
    return parseBridgeConfig(raw);
  } catch (error) {
    fail(errorCode(error, "CONFIG_INVALID"));
  }
}

function normalize(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return undefined;
  if (trimmed.startsWith("{")) return trimmed;
  const data = trimmed
    .split(/\r?\n/)
    .filter((line) => line.startsWith("data:"))
    .map((line) => line.slice(5).trim())
    .filter((line) => line.length > 0 && line !== "[DONE]");
  return data.length > 0 ? data[data.length - 1] : undefined;
}

async function main(): Promise<void> {
  const config = loadConfig();

  try {
    validateProxyEnvironment(process.env, [config.tokenEndpoint, config.gatewayUrl]);
  } catch (error) {
    fail(errorCode(error, "PROXY_ENV_REQUIRED"));
  }

  let privateKey: string;
  try {
    privateKey = readPrivateKeyFile(config.privateKeyPath);
  } catch (error) {
    fail(errorCode(error, "KEY_MATERIAL_UNREADABLE"));
  }
  let jwks;
  try {
    jwks = readJwksFile(config.jwksFile);
  } catch (error) {
    fail(errorCode(error, "JWKS_UNREADABLE"));
  }

  const tokens = new ProfileATokenClient({
    issuer: config.issuer,
    tokenEndpoint: config.tokenEndpoint,
    clientId: config.clientId,
    agentId: config.agentId,
    kid: config.kid,
    privateKey,
    jwks,
    identity: config.identity,
    target: config.target,
    fetch: async (request) => {
      const response = await safeFetch(
        request.url,
        { method: request.method, headers: request.headers, body: request.body },
        {
          timeoutSeconds: config.requestTimeoutSeconds,
          redirectCode: "TOKEN_REDIRECT_REFUSED",
          requestFailedCode: "TOKEN_REQUEST_FAILED",
        },
      );
      let json: unknown;
      try {
        json = await response.json();
      } catch {
        json = undefined;
      }
      return { status: response.status, json };
    },
    clock: () => Math.floor(Date.now() / 1000),
  });

  const client = new ProfileAGatewayMcpClient({
    url: config.gatewayUrl,
    tokens,
    identity: config.identity,
    fetch: (url, init) =>
      safeFetch(url, init, {
        timeoutSeconds: config.requestTimeoutSeconds,
        redirectCode: "GATEWAY_REDIRECT_REFUSED",
        requestFailedCode: "GATEWAY_REQUEST_FAILED",
      }),
    readOnlyTools: config.readOnlyTools,
  });

  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(line) as Record<string, unknown>;
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n",
      );
      continue;
    }
    try {
      const result = await client.forward(payload);
      const body = normalize(result.body);
      if (body !== undefined && payload.id !== undefined) {
        process.stdout.write(body + "\n");
      } else if (body === undefined && payload.id !== undefined && result.status >= 400) {
        process.stdout.write(
          JSON.stringify({ jsonrpc: "2.0", id: payload.id, error: { code: -32603, message: "upstream unavailable" } }) + "\n",
        );
      }
    } catch (error) {
      const problem = toSanitizedProblem(error);
      if (payload.id !== undefined) {
        process.stdout.write(
          JSON.stringify({ jsonrpc: "2.0", id: payload.id, error: { code: -32603, message: problem.message } }) + "\n",
        );
      }
    }
  }
}

main().catch((error) => {
  process.stderr.write(JSON.stringify(toSanitizedProblem(error)) + "\n");
  process.exit(1);
});

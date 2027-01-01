import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  createAgentgatewayAuthHook,
  createAgentgatewayRuntime,
  resolvePluginConfigPath,
} from "../src/llmPlugin.ts";
import { LLM_PLACEHOLDER_API_KEY, LlmGatewayError } from "../src/llmProviderFetch.ts";
import { HelperError } from "../src/secrets.ts";
import exampleIdentity from "../examples/identity.example.json" with { type: "json" };
import {
  AGENT_ID,
  CLIENT_ID,
  ISSUER,
  PRIMARY_KID,
  TEST_IDENTITY,
  TOKEN_ENDPOINT,
  defaultJwks,
  primaryKey,
} from "../support/synthetic.ts";

const PLUGIN_PATH = new URL("../plugin/opencode-agentgateway-auth.ts", import.meta.url).pathname;

function writePluginFixture() {
  const dir = mkdtempSync(join(tmpdir(), "helper-llm-plugin-"));
  const privateKeyPath = join(dir, "private-key.pem");
  writeFileSync(
    privateKeyPath,
    primaryKey().privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  );
  chmodSync(privateKeyPath, 0o600);
  const jwksFile = join(dir, "realm-jwks.json");
  writeFileSync(jwksFile, JSON.stringify(defaultJwks()));
  const configPath = join(dir, "bridge.json");
  writeFileSync(
    configPath,
    JSON.stringify({
      issuer: ISSUER,
      tokenEndpoint: TOKEN_ENDPOINT,
      clientId: CLIENT_ID,
      agentId: AGENT_ID,
      kid: PRIMARY_KID,
      privateKeyPath,
      jwksFile,
      gatewayUrl: "https://gateway.example.com/mcp",
      target: "docs",
      identity: exampleIdentity,
      llm: {
        aliases: {
          "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: ["restricted-role"] },
        },
      },
    }),
  );
  return { dir, configPath };
}

const PROXY_ENV = { NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: "http://proxy.example:8080" };

test("plugin loads offline by absolute path and exposes the auth loader hook", async () => {
  const result = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `const mod = await import(process.env.PLUGIN_URL); const plugin = mod.default; if (!plugin || typeof plugin.server !== "function") process.exit(2); const hooks = await plugin.server({}, {}); console.log(JSON.stringify({ id: plugin.id, provider: hooks.auth.provider, methods: hooks.auth.methods.length, loader: typeof hooks.auth.loader }));`,
    ],
    {
      cwd: tmpdir(),
      env: { ...process.env, PLUGIN_URL: pathToFileURL(PLUGIN_PATH).href },
      encoding: "utf8",
      timeout: 15_000,
    },
  );
  assert.equal(result.status, 0, result.stderr);
  const parsed = JSON.parse(result.stdout.trim());
  assert.equal(parsed.provider, "agentgateway");
  assert.equal(parsed.loader, "function");
  assert.equal(parsed.methods >= 1, true);
});

test("auth.loader returns only a non-secret placeholder, pinned fetch, and disabled provider timeouts", async () => {
  const fixture = writePluginFixture();
  const previousGatewayConfigPath = process.env.KEYCLOAK_LLM_CONFIG;
  const previousProxy = process.env.HTTPS_PROXY;
  const previousUseProxy = process.env.NODE_USE_ENV_PROXY;
  process.env.KEYCLOAK_LLM_CONFIG = fixture.configPath;
  process.env.HTTPS_PROXY = PROXY_ENV.HTTPS_PROXY;
  process.env.NODE_USE_ENV_PROXY = PROXY_ENV.NODE_USE_ENV_PROXY;
  try {
    const hooks = createAgentgatewayAuthHook({});
    const loaded = (await hooks.auth.loader()) as Record<string, unknown>;
    assert.equal(loaded.apiKey, LLM_PLACEHOLDER_API_KEY);
    assert.equal(typeof loaded.fetch, "function");
    assert.equal(loaded.baseURL, "https://gateway.example.com/v1");
    assert.equal(loaded.timeout, false);
    assert.equal(loaded.headerTimeout, false);
    assert.equal(loaded.chunkTimeout, false);
    assert.equal(JSON.stringify(loaded).includes("BEGIN PRIVATE KEY"), false);
    await assert.rejects(
      (loaded.fetch as typeof fetch)("https://evil.example.com/v1/chat/completions", { method: "POST" }),
      (error: unknown) => error instanceof LlmGatewayError && error.code === "LLM_GATEWAY_URL_DENIED",
    );
  } finally {
    if (previousGatewayConfigPath === undefined) delete process.env.KEYCLOAK_LLM_CONFIG;
    else process.env.KEYCLOAK_LLM_CONFIG = previousGatewayConfigPath;
    if (previousProxy === undefined) delete process.env.HTTPS_PROXY;
    else process.env.HTTPS_PROXY = previousProxy;
    if (previousUseProxy === undefined) delete process.env.NODE_USE_ENV_PROXY;
    else process.env.NODE_USE_ENV_PROXY = previousUseProxy;
  }
});

test("runtime fails closed on missing config, invalid permissions, and unreadable paths", () => {
  const fixture = writePluginFixture();
  assert.throws(
    () => resolvePluginConfigPath({}, {}),
    (error: unknown) => error instanceof HelperError && error.code === "LLM_CONFIG_MISSING",
  );
  assert.equal(resolvePluginConfigPath({ configPath: "/tmp/example.json" }, {}), "/tmp/example.json");
  assert.equal(
    resolvePluginConfigPath({}, { KEYCLOAK_LLM_CONFIG: "/tmp/llm.json" }),
    "/tmp/llm.json",
  );

  const runtime = createAgentgatewayRuntime({
    configPath: fixture.configPath,
    env: PROXY_ENV,
    fetch: async () => new Response("{}", { status: 200 }),
  });
  assert.equal(runtime.apiKey, LLM_PLACEHOLDER_API_KEY);

  const dir = mkdtempSync(join(tmpdir(), "helper-llm-plugin-bad-"));
  const badConfig = join(dir, "bridge.json");
  writeFileSync(
    badConfig,
    JSON.stringify({
      issuer: ISSUER,
      tokenEndpoint: TOKEN_ENDPOINT,
      clientId: CLIENT_ID,
      agentId: AGENT_ID,
      kid: PRIMARY_KID,
      privateKeyPath: join(dir, "missing-key.pem"),
      jwksFile: join(dir, "missing-jwks.json"),
      gatewayUrl: "https://gateway.example.com/mcp",
      target: "docs",
      identity: exampleIdentity,
    }),
  );
  assert.throws(
    () => createAgentgatewayRuntime({ configPath: badConfig, env: PROXY_ENV }),
    (error: unknown) =>
      error instanceof HelperError && (error.code === "KEY_MATERIAL_UNREADABLE" || error.code === "KEY_MATERIAL_SYMLINK"),
  );
  assert.throws(
    () => createAgentgatewayRuntime({ configPath: fixture.configPath, env: {} }),
    (error: unknown) => error instanceof HelperError && error.code === "PROXY_ENV_REQUIRED",
  );
  assert.equal(TEST_IDENTITY.clientIdPrefix.length > 0, true);
});

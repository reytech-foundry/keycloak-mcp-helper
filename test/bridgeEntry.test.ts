import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, chmodSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import exampleIdentity from "../examples/identity.example.json" with { type: "json" };

const BRIDGE = new URL("../bin/keycloak-mcp-bridge.ts", import.meta.url).pathname;

const PROXY_ENV = { NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: "http://127.0.0.1:8080" };

function run(env: NodeJS.ProcessEnv) {
  return spawnSync(process.execPath, [BRIDGE], {
    env: { ...process.env, ...PROXY_ENV, ...env },
    input: "",
    encoding: "utf8",
    timeout: 10_000,
  });
}

function configFile(dir: string, overrides: Record<string, unknown> = {}): string {
  const path = join(dir, "config.json");
  writeFileSync(
    path,
    JSON.stringify({
      issuer: "https://keycloak.example.test/realms/example",
      tokenEndpoint: "https://keycloak.example.test/realms/example/protocol/openid-connect/token",
      clientId: "example-agent-alpha7",
      agentId: "alpha7",
      kid: "synthetic-kid-1",
      privateKeyPath: join(dir, "key.pem"),
      jwksFile: join(dir, "jwks.json"),
      gatewayUrl: "http://127.0.0.1:3000/mcp",
      target: "docs",
      identity: exampleIdentity,
      ...overrides,
    }),
  );
  return path;
}

test("bridge fails closed when KEYCLOAK_MCP_CONFIG is absent", () => {
  const env = { ...process.env };
  delete env.KEYCLOAK_MCP_CONFIG;
  const result = spawnSync(process.execPath, [BRIDGE], { env, input: "", encoding: "utf8", timeout: 10_000 });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /CONFIG_MISSING/);
});

test("bridge fails closed when the config path is unreadable", () => {
  const result = run({ KEYCLOAK_MCP_CONFIG: "/nonexistent/agentgateway-mcp.json" });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /CONFIG_UNREADABLE/);
});

test("bridge fails closed on a group/world-readable private key", () => {
  const dir = mkdtempSync(join(tmpdir(), "helper-bridge-"));
  const keyPath = join(dir, "key.pem");
  writeFileSync(keyPath, "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n");
  chmodSync(keyPath, 0o644);
  const cfg = configFile(dir);
  const result = run({ KEYCLOAK_MCP_CONFIG: cfg });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /KEY_MATERIAL_PERMISSIONS/);
});

test("bridge rejects a config whose scope drifts from the fixed target", () => {
  const dir = mkdtempSync(join(tmpdir(), "helper-bridge-"));
  const keyPath = join(dir, "key.pem");
  writeFileSync(keyPath, "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n");
  chmodSync(keyPath, 0o600);
  const cfg = configFile(dir, { target: "docs", scope: "tasks-service" });
  const result = run({ KEYCLOAK_MCP_CONFIG: cfg });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /CONFIG_INVALID/);
});

test("bridge refuses non-loopback endpoints without explicit proxy environment", () => {
  const dir = mkdtempSync(join(tmpdir(), "helper-bridge-"));
  const keyPath = join(dir, "key.pem");
  writeFileSync(keyPath, "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n");
  chmodSync(keyPath, 0o600);
  const cfg = configFile(dir);
  const env = { ...process.env, KEYCLOAK_MCP_CONFIG: cfg };
  delete env.NODE_USE_ENV_PROXY;
  delete env.HTTPS_PROXY;
  delete env.https_proxy;
  const result = spawnSync(process.execPath, [BRIDGE], { env, input: "", encoding: "utf8", timeout: 10_000 });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /PROXY_ENV_REQUIRED/);
});

test("bridge refuses a symlinked configuration file", () => {
  const dir = mkdtempSync(join(tmpdir(), "helper-bridge-"));
  const keyPath = join(dir, "key.pem");
  writeFileSync(keyPath, "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n");
  chmodSync(keyPath, 0o600);
  const real = configFile(dir);
  const link = join(dir, "link.json");
  symlinkSync(real, link);
  const result = run({ KEYCLOAK_MCP_CONFIG: link });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /CONFIG_SYMLINK/);
});

test("bridge refuses a symlinked private key", () => {
  const dir = mkdtempSync(join(tmpdir(), "helper-bridge-"));
  const realKey = join(dir, "real-key.pem");
  writeFileSync(realKey, "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n");
  chmodSync(realKey, 0o600);
  const linkKey = join(dir, "key.pem");
  symlinkSync(realKey, linkKey);
  const cfg = configFile(dir);
  const result = run({ KEYCLOAK_MCP_CONFIG: cfg });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /KEY_MATERIAL_SYMLINK/);
});

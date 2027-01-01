import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createServer } from "node:https";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const FETCH_MODULE_URL = new URL("../src/llmProviderFetch.ts", import.meta.url).href;
const PROFILE_MODULE_URL = new URL("../src/llmProfile.ts", import.meta.url).href;
const SECRET_MODULE_URL = new URL("../src/secrets.ts", import.meta.url).href;

function hasOpenssl(): boolean {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function runChild(script: string, cwd: string, env: NodeJS.ProcessEnv): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
      cwd,
      env,
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 15_000,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += String(chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

test("provider fetch preserves Node CA trust through NODE_EXTRA_CA_CERTS", { skip: !hasOpenssl() }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "helper-llm-ca-"));
  const keyPath = join(dir, "key.pem");
  const certPath = join(dir, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ],
    { stdio: "ignore" },
  );
  let hits = 0;
  let lastAuthorization: string | null = null;
  const server = createServer(
    { key: readFileSync(keyPath), cert: readFileSync(certPath) },
    (req, res) => {
      hits += 1;
      lastAuthorization = req.headers.authorization ?? null;
      res.statusCode = 200;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ authorized: req.headers.authorization ?? null, path: req.url }));
    },
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const origin = `https://127.0.0.1:${address.port}`;
  const script = `
import { createLlmProviderFetch } from ${JSON.stringify(FETCH_MODULE_URL)};
import { parseLlmProfileConfig } from ${JSON.stringify(PROFILE_MODULE_URL)};
import { SecretString } from ${JSON.stringify(SECRET_MODULE_URL)};
const origin = process.env.TEST_ORIGIN;
const llm = parseLlmProfileConfig(undefined, { gatewayUrl: origin + "/mcp", executorRole: "executor" });
const fetchFn = createLlmProviderFetch({
  llm,
  tokens: { async getToken() { return { token: new SecretString("synthetic-ca-token-0001"), scope: "llm.infer", roles: ["executor"] }; } },
  timeoutMs: 3000,
});
try {
  const response = await fetchFn(origin + "/v1/models", { method: "GET" });
  console.log(JSON.stringify({ status: response.status, body: await response.text() }));
} catch (error) {
  console.log(JSON.stringify({ error: error && error.code ? error.code : "unknown" }));
}
`;
  try {
    const baseEnv = { ...process.env, TEST_ORIGIN: origin };
    delete baseEnv.KEYCLOAK_LLM_CONFIG;
    delete baseEnv.NODE_EXTRA_CA_CERTS;
    const trusted = await runChild(script, dir, { ...baseEnv, NODE_EXTRA_CA_CERTS: certPath });
    assert.equal(trusted.status, 0, trusted.stderr);
    const trustedResult = JSON.parse(trusted.stdout.trim());
    assert.equal(trustedResult.status, 200, JSON.stringify(trustedResult));
    assert.equal(JSON.parse(trustedResult.body).authorized, "Bearer synthetic-ca-token-0001");
    assert.equal(hits, 1);
    assert.equal(lastAuthorization, "Bearer synthetic-ca-token-0001");

    const untrusted = await runChild(script, dir, baseEnv);
    assert.equal(untrusted.status, 0, untrusted.stderr);
    const untrustedResult = JSON.parse(untrusted.stdout.trim());
    assert.equal(untrustedResult.error, "gateway_link_interrupted");
    assert.equal(hits, 1);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

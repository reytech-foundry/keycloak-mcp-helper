import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  readPrivateKeyFile,
  safeFetch,
  validateProxyEnvironment,
} from "../src/safety.ts";

test("proxy environment is required only for non-loopback endpoints", () => {
  assert.doesNotThrow(() => validateProxyEnvironment({}, ["http://127.0.0.1:8080/mcp"]));
  assert.throws(
    () => validateProxyEnvironment({}, ["https://keycloak.example.com/token"]),
    /proxy environment required/,
  );
  assert.doesNotThrow(() =>
    validateProxyEnvironment(
      { NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: "http://proxy.example:8080" },
      ["https://keycloak.example.com/token"],
    ),
  );
});

test("private keys must be regular files with mode 0600", () => {
  const dir = mkdtempSync(join(tmpdir(), "helper-safety-"));
  const key = join(dir, "key.pem");
  writeFileSync(key, "synthetic-key-material");
  chmodSync(key, 0o640);
  assert.throws(() => readPrivateKeyFile(key), /0600/);
  chmodSync(key, 0o600);
  assert.equal(readPrivateKeyFile(key), "synthetic-key-material");
});

test("safeFetch refuses redirects and enforces request timeout", async () => {
  const server = createServer((req, res) => {
    if (req.url === "/redirect") {
      res.statusCode = 302;
      res.setHeader("location", "https://elsewhere.example/");
      res.end();
      return;
    }
    // Never respond, so the timeout must fire.
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const base = `http://127.0.0.1:${address.port}`;
  try {
    await assert.rejects(
      () =>
        safeFetch(
          `${base}/redirect`,
          { method: "POST", headers: {}, body: "{}" },
          { timeoutSeconds: 5, redirectCode: "TEST_REDIRECT_REFUSED", requestFailedCode: "TEST_REQUEST_FAILED" },
        ),
      (error: unknown) => (error as { code?: string }).code === "TEST_REDIRECT_REFUSED",
    );
    await assert.rejects(
      () =>
        safeFetch(
          `${base}/hang`,
          { method: "POST", headers: {}, body: "{}" },
          { timeoutSeconds: 1, redirectCode: "TEST_REDIRECT_REFUSED", requestFailedCode: "TEST_REQUEST_FAILED" },
        ),
      (error: unknown) => (error as { code?: string }).code === "TEST_REQUEST_FAILED",
    );
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

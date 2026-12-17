import test from "node:test";
import assert from "node:assert/strict";
import { ProfileAGatewayMcpClient, ProfileATokenClient } from "../src/gatewayMcp.ts";
import { parseBridgeConfig } from "../src/bridgeConfig.ts";
import { verifyProfileAAccessToken } from "../src/profiles.ts";
import { base64urlDecode, base64urlEncode } from "../src/jwt.ts";
import { toSanitizedProblem } from "../src/secrets.ts";
import {
  AGENT_ID,
  CLIENT_ID,
  ISSUER,
  PRIMARY_KID,
  TEST_IDENTITY,
  TOKEN_ENDPOINT,
  defaultJwks,
  fakeClock,
  mintAgentToken,
  primaryKey,
  tokenEndpoint,
} from "../support/synthetic.ts";

const NOW = 1_800_000_000;
const GATEWAY_URL = "http://127.0.0.1:3000/mcp";

interface GatewayCall {
  readonly authorization: string;
  readonly body: string;
}

function gatewayStub(statuses: number[]): {
  fetch: (url: string, init: { method: "POST"; headers: Record<string, string>; body: string }) => Promise<{
    status: number;
    headers: { get(name: string): string | null };
    text(): Promise<string>;
  }>;
  calls: GatewayCall[];
} {
  const calls: GatewayCall[] = [];
  return {
    calls,
    async fetch(_url, init) {
      calls.push({ authorization: init.headers.authorization ?? "", body: init.body });
      const status = statuses[Math.min(calls.length - 1, statuses.length - 1)] ?? 200;
      return {
        status,
        headers: { get: () => null },
        text: async () => (status === 200 ? JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } }) : ""),
      };
    },
  };
}

function makeClient(options: {
  mint: (call: { index: number }) => { token?: string; status?: number; json?: unknown };
  statuses?: number[];
}) {
  const clock = fakeClock(NOW);
  const endpoint = tokenEndpoint(options.mint);
  const target = "docs" as const;
  const tokens = new ProfileATokenClient({
    issuer: ISSUER,
    tokenEndpoint: TOKEN_ENDPOINT,
    clientId: CLIENT_ID,
    agentId: AGENT_ID,
    kid: PRIMARY_KID,
    privateKey: primaryKey().privateKey,
    jwks: defaultJwks(),
    identity: TEST_IDENTITY,
    target,
    fetch: endpoint.fetch,
    clock: clock.now,
  });
  const gateway = gatewayStub(options.statuses ?? [200]);
  const client = new ProfileAGatewayMcpClient({ url: GATEWAY_URL, tokens, identity: TEST_IDENTITY, fetch: gateway.fetch });
  return { clock, endpoint, gateway, client, tokens };
}

function readPayload() {
  return { jsonrpc: "2.0", id: 1, method: "tools/list" };
}

test("mints, verifies, and forwards a valid Profile-A token", async () => {
  const minted = mintAgentToken({ now: NOW, target: "docs", jti: "jti-bridge-forward-0001" });
  const h = makeClient({ mint: () => ({ token: minted.token }) });
  const result = await h.client.forward(readPayload());

  assert.equal(result.status, 200);
  assert.equal(result.attempts, 1);
  assert.equal(result.retried, false);
  assert.equal(h.gateway.calls.length, 1);
  assert.equal(h.gateway.calls[0].authorization, `Bearer ${minted.token}`);

  const token = await h.tokens.getToken();
  assert.deepEqual(token.audience, ["agentgateway", "docs-service"]);
  assert.equal(token.scope, "docs-service");
  assert.equal(token.agentId, AGENT_ID);
});

test("rejects an expired token and never forwards", async () => {
  const expired = mintAgentToken({ now: NOW - 500, target: "docs", jti: "jti-bridge-expired-0001" });
  const h = makeClient({ mint: () => ({ token: expired.token }) });
  await assert.rejects(
    h.client.forward(readPayload()),
    (error: unknown) => (error as { code?: string }).code === "TOKEN_VALIDATION_FAILED",
  );
  assert.equal(h.gateway.calls.length, 0);
});

test("rejects a tampered token", async () => {
  const minted = mintAgentToken({ now: NOW, target: "docs", jti: "jti-bridge-tampered-0001" });
  const [header, payload, signature] = minted.token.split(".");
  const bytes = base64urlDecode(signature);
  bytes[0] = bytes[0] ^ 0xff;
  const tampered = `${header}.${payload}.${base64urlEncode(bytes)}`;
  const h = makeClient({ mint: () => ({ token: tampered }) });
  await assert.rejects(
    h.client.forward(readPayload()),
    (error: unknown) => {
      const reasons = (error as { reasons?: string[] }).reasons ?? [];
      return (error as { code?: string }).code === "TOKEN_VALIDATION_FAILED" && reasons.includes("SIGNATURE_INVALID");
    },
  );
  assert.equal(h.gateway.calls.length, 0);
});

test("rejects a wrong-audience token", async () => {
  const wrongAud = mintAgentToken({
    now: NOW,
    target: "docs",
    jti: "jti-bridge-wrongaud-0001",
    audience: ["agentgateway"],
  });
  const h = makeClient({ mint: () => ({ token: wrongAud.token }) });
  await assert.rejects(
    h.client.forward(readPayload()),
    (error: unknown) => {
      const reasons = (error as { reasons?: string[] }).reasons ?? [];
      return (
        (error as { code?: string }).code === "TOKEN_VALIDATION_FAILED" && reasons.includes("AUD_INVALID")
      );
    },
  );
  assert.equal(h.gateway.calls.length, 0);
});

test("rejects a wrong-azp token", async () => {
  const wrongAzp = mintAgentToken({
    now: NOW,
    target: "docs",
    jti: "jti-bridge-wrongazp-0001",
    azp: "example-docs",
  });
  const h = makeClient({ mint: () => ({ token: wrongAzp.token }) });
  await assert.rejects(
    h.client.forward(readPayload()),
    (error: unknown) => {
      const reasons = (error as { reasons?: string[] }).reasons ?? [];
      return (
        (error as { code?: string }).code === "TOKEN_VALIDATION_FAILED" &&
        reasons.includes("AZP_NOT_CANONICAL")
      );
    },
  );
  assert.equal(h.gateway.calls.length, 0);
});

test("rejects an absent access token", async () => {
  const h = makeClient({ mint: () => ({ json: {} }) });
  await assert.rejects(
    h.client.forward(readPayload()),
    (error: unknown) => (error as { code?: string }).code === "TOKEN_RESPONSE_INVALID",
  );
  assert.equal(h.gateway.calls.length, 0);
});

test("retries a read exactly once on 401 with a fresh token", async () => {
  let index = 0;
  const h = makeClient({
    statuses: [401, 200],
    mint: ({ index: call }) => {
      index = call;
      return { token: mintAgentToken({ now: NOW, target: "docs", jti: `jti-bridge-retry-${call}-0001` }).token };
    },
  });
  const result = await h.client.forward(readPayload());

  assert.equal(result.status, 200);
  assert.equal(result.attempts, 2);
  assert.equal(result.retried, true);
  assert.equal(result.reacquired, true);
  assert.equal(h.gateway.calls.length, 2);
  assert.equal(h.endpoint.calls.length, 2);
  assert.notEqual(h.gateway.calls[0].authorization, h.gateway.calls[1].authorization);
  assert.equal(index, 1);
});

test("does not retry a 403", async () => {
  const h = makeClient({
    statuses: [403],
    mint: ({ index }) => ({ token: mintAgentToken({ now: NOW, target: "docs", jti: `jti-bridge-403-${index}-0001` }).token }),
  });
  const result = await h.client.forward(readPayload());
  assert.equal(result.status, 403);
  assert.equal(result.attempts, 1);
  assert.equal(result.retried, false);
  assert.equal(h.gateway.calls.length, 1);
  assert.equal(h.endpoint.calls.length, 1);
});

test("stops after a second 401", async () => {
  const h = makeClient({
    statuses: [401, 401],
    mint: ({ index }) => ({ token: mintAgentToken({ now: NOW, target: "docs", jti: `jti-bridge-401-${index}-0001` }).token }),
  });
  const result = await h.client.forward(readPayload());
  assert.equal(result.status, 401);
  assert.equal(result.attempts, 2);
  assert.equal(result.retried, true);
  assert.equal(h.gateway.calls.length, 2);
});

test("does not retry a mutation 401", async () => {
  const h = makeClient({
    statuses: [401],
    mint: ({ index }) => ({ token: mintAgentToken({ now: NOW, target: "docs", jti: `jti-bridge-mut-${index}-0001` }).token }),
  });
  const mutation = {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "docs_create_v1", arguments: {} },
  };
  const result = await h.client.forward(mutation);
  assert.equal(result.status, 401);
  assert.equal(result.attempts, 1);
  assert.equal(result.retried, false);
  assert.equal(h.gateway.calls.length, 1);
  assert.equal(h.endpoint.calls.length, 1);
});

test("does not replay when refresh yields the same token", async () => {
  const same = mintAgentToken({ now: NOW, target: "docs", jti: "jti-bridge-same-0001" });
  const h = makeClient({ statuses: [401], mint: () => ({ token: same.token }) });
  const result = await h.client.forward(readPayload());
  assert.equal(result.status, 401);
  assert.equal(result.attempts, 1);
  assert.equal(result.retried, false);
  assert.equal(result.retryBlockedReason, "TOKEN_NOT_REFRESHED");
  assert.equal(h.gateway.calls.length, 1);
});

test("never exposes token or key material in serialized errors", async () => {
  const minted = mintAgentToken({ now: NOW, target: "docs", jti: "jti-bridge-secret-0001" });
  const privateKey = primaryKey().privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const h = makeClient({ mint: () => ({ token: minted.token }) });
  await h.tokens.getToken();

  const sanitized = JSON.stringify(toSanitizedProblem(new Error(`leak ${minted.token}`)));
  assert.equal(sanitized.includes(minted.token), false);
  assert.equal(sanitized.includes(privateKey), false);
  assert.equal(JSON.stringify(h.endpoint.calls).includes(privateKey), false);
});

test("config derives audience/scope from the fixed target and rejects drift", () => {
  const base = {
    issuer: ISSUER,
    tokenEndpoint: TOKEN_ENDPOINT,
    clientId: CLIENT_ID,
    agentId: AGENT_ID,
    kid: PRIMARY_KID,
    privateKeyPath: "/run/paperclip/secrets/key",
    jwksFile: "/run/paperclip/config/jwks.json",
    gatewayUrl: GATEWAY_URL,
    target: "docs",
    identity: TEST_IDENTITY,
  };
  const ok = parseBridgeConfig({ ...base, scope: "docs-service", serviceAudience: "docs-service" });
  assert.equal(ok.target, "docs");

  assert.throws(() => parseBridgeConfig({ ...base, scope: "tasks-service" }), /scope_must_match_target/);
  assert.throws(() => parseBridgeConfig({ ...base, serviceAudience: "tasks-service" }), /service_audience/);
  assert.throws(() => parseBridgeConfig({ ...base, target: "all" }), /target_must_be_fixed/);
  assert.throws(() => parseBridgeConfig({ ...base, target: undefined }), /target_must_be_fixed/);

  const rendered = JSON.stringify(ok);
  assert.equal(rendered.includes("BEGIN"), false);
  assert.equal(rendered.includes("PRIVATE KEY"), false);
});

test("a valid Profile-A token passes the accepted verifier directly", async () => {
  const minted = mintAgentToken({ now: NOW, target: "docs", jti: "jti-bridge-verify-0001" });
  const verified = verifyProfileAAccessToken(minted.token, defaultJwks(), {
    identity: TEST_IDENTITY,
    expectedIssuer: ISSUER,
    expectedAgentId: AGENT_ID,
    nowSeconds: NOW,
    expectedTarget: "docs",
  });
  assert.equal(verified.ok, true);
  assert.deepEqual(verified.audience, ["agentgateway", "docs-service"]);
  assert.equal(verified.scope, "docs-service");
});

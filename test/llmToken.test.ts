import test from "node:test";
import assert from "node:assert/strict";
import { parseLlmProfileConfig } from "../src/llmProfile.ts";
import { LlmIdentityError, LlmTokenClient } from "../src/llmToken.ts";
import { verifyClientAssertion } from "../src/clientAssertion.ts";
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
  jwksOf,
  mintAgentgatewayLlmToken,
  primaryKey,
  tokenEndpoint,
} from "../support/synthetic.ts";

const NOW = 1_800_000_000;
const GATEWAY_URL = "https://gateway.example.com/mcp";
const LLM = parseLlmProfileConfig(
  {
    aliases: {
      "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: ["restricted-role"] },
    },
  },
  {
    gatewayUrl: GATEWAY_URL,
    executorRole: TEST_IDENTITY.executorRole,
  },
);

function makeClient(options: {
  mint?: (call: { index: number; params: URLSearchParams }) => { token?: string; status?: number; json?: unknown };
  jtiFactory?: () => string;
  clock?: ReturnType<typeof fakeClock>;
}) {
  const clock = options.clock ?? fakeClock(NOW);
  const endpoint = tokenEndpoint(
    options.mint ??
      (({ index }) => ({
        token: mintAgentgatewayLlmToken({ now: clock.now(), jti: `jti-llm-client-${index}-0001` }).token,
      })),
  );
  const tokens = new LlmTokenClient({
    issuer: ISSUER,
    tokenEndpoint: TOKEN_ENDPOINT,
    clientId: CLIENT_ID,
    agentId: AGENT_ID,
    kid: PRIMARY_KID,
    privateKey: primaryKey().privateKey,
    jwks: defaultJwks(),
    identity: TEST_IDENTITY,
    llm: LLM,
    fetch: endpoint.fetch,
    clock: clock.now,
    ...(options.jtiFactory ? { jtiFactory: options.jtiFactory } : {}),
  });
  return { clock, endpoint, tokens };
}

test("mints a private_key_jwt LLM token with exact llm.infer scope and validates it", async () => {
  const h = makeClient({});
  const token = await h.tokens.getToken();
  assert.equal(h.endpoint.calls.length, 1);
  const params = h.endpoint.calls[0].params;
  assert.equal(params.get("grant_type"), "client_credentials");
  assert.equal(params.get("scope"), "llm.infer");
  assert.equal(params.get("client_assertion_type"), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  assert.equal(params.has("client_secret"), false);
  const assertion = params.get("client_assertion");
  assert.ok(assertion);
  const verified = verifyClientAssertion(assertion, {
    jwks: jwksOf(primaryKey()),
    nowSeconds: NOW,
    expectedClientId: CLIENT_ID,
    expectedAudience: TOKEN_ENDPOINT,
  });
  assert.equal(verified.ok, true, verified.errors.join(","));
  assert.equal(token.scope, "llm.infer");
  assert.deepEqual(token.audience, ["agentgateway"]);
  assert.equal(token.subject, "service-account-alpha7");
  assert.equal(token.token.toString(), "[redacted]");
  assert.equal(JSON.stringify(token).includes(token.token.reveal()), false);
});

test("caches in memory and renews proactively after 60 seconds", async () => {
  const h = makeClient({});
  const first = await h.tokens.getToken();
  const second = await h.tokens.getToken();
  assert.equal(first, second);
  assert.equal(h.endpoint.calls.length, 1);

  h.clock.advance(59);
  assert.equal(await h.tokens.getToken(), first);
  assert.equal(h.endpoint.calls.length, 1);

  h.clock.advance(1);
  const renewed = await h.tokens.getToken();
  assert.notEqual(renewed, first);
  assert.notEqual(renewed.token.reveal(), first.token.reveal());
  assert.equal(h.endpoint.calls.length, 2);
  assert.equal(renewed.tokenRef !== first.tokenRef, true);
});

test("coalesces concurrent initial acquisition and concurrent renewal", async () => {
  const clock = fakeClock(NOW);
  let release: (() => void) | undefined;
  let calls = 0;
  const pending: Array<() => void> = [];
  const tokens = new LlmTokenClient({
    issuer: ISSUER,
    tokenEndpoint: TOKEN_ENDPOINT,
    clientId: CLIENT_ID,
    agentId: AGENT_ID,
    kid: PRIMARY_KID,
    privateKey: primaryKey().privateKey,
    jwks: defaultJwks(),
    identity: TEST_IDENTITY,
    llm: LLM,
    clock: clock.now,
    fetch: async () => {
      const index = calls++;
      await new Promise<void>((resolve) => pending.push(resolve));
      return {
        status: 200,
        json: {
          access_token: mintAgentgatewayLlmToken({
            now: clock.now(),
            jti: `jti-llm-concurrent-${index}-0001`,
          }).token,
          token_type: "Bearer",
          expires_in: 120,
        },
      };
    },
  });
  release = () => {
    const fn = pending.shift();
    fn?.();
  };

  const firstBatch = [tokens.getToken(), tokens.getToken(), tokens.getToken()];
  await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(calls, 1);
  release();
  const firstTokens = await Promise.all(firstBatch);
  assert.equal(new Set(firstTokens).size, 1);

  clock.advance(60);
  const secondBatch = [tokens.getToken(), tokens.getToken(), tokens.getToken()];
  await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(calls, 2);
  release();
  const secondTokens = await Promise.all(secondBatch);
  assert.equal(new Set(secondTokens).size, 1);
  assert.notEqual(secondTokens[0].tokenRef, firstTokens[0].tokenRef);
});

test("fails closed on invalid token responses without caching or leaking material", async () => {
  const badToken = mintAgentgatewayLlmToken({
    now: NOW,
    scope: "llm.infer docs-service",
    jti: "jti-llm-invalid-0001",
  });
  const h = makeClient({ mint: () => ({ token: badToken.token }) });
  await assert.rejects(
    h.tokens.getToken(),
    (error: unknown) =>
      error instanceof LlmIdentityError &&
      error.code === "LLM_TOKEN_VALIDATION_FAILED" &&
      error.reasons.includes("SCOPE_INVALID"),
  );
  assert.equal(h.tokens.cached, false);
  const serialized = JSON.stringify(toSanitizedProblem(
    new LlmIdentityError("LLM_TOKEN_VALIDATION_FAILED", ["SCOPE_INVALID"]),
  ));
  assert.equal(serialized.includes(badToken.token), false);

  const refreshClient = makeClient({
    mint: () => ({
      json: {
        access_token: mintAgentgatewayLlmToken({ now: NOW, jti: "jti-llm-refresh-0001" }).token,
        refresh_token: "not-allowed",
      },
    }),
  });
  await assert.rejects(
    refreshClient.tokens.getToken(),
    (error: unknown) =>
      error instanceof LlmIdentityError &&
      error.code === "LLM_TOKEN_RESPONSE_INVALID" &&
      error.reasons.includes("REFRESH_TOKEN_PRESENT"),
  );
});

test("maps token endpoint failures to sanitized codes", async () => {
  const h = makeClient({ mint: () => ({ status: 503, json: { error: "unavailable" } }) });
  await assert.rejects(
    h.tokens.getToken(),
    (error: unknown) => error instanceof LlmIdentityError && error.code === "LLM_TOKEN_ACQUISITION_FAILED",
  );

  const redirectClient = new LlmTokenClient({
    issuer: ISSUER,
    tokenEndpoint: TOKEN_ENDPOINT,
    clientId: CLIENT_ID,
    agentId: AGENT_ID,
    kid: PRIMARY_KID,
    privateKey: primaryKey().privateKey,
    jwks: defaultJwks(),
    identity: TEST_IDENTITY,
    llm: LLM,
    fetch: async () => {
      const { HelperError } = await import("../src/secrets.ts");
      throw new HelperError("TOKEN_REDIRECT_REFUSED", "redirect refused");
    },
    clock: () => NOW,
  });
  await assert.rejects(
    redirectClient.getToken(),
    (error: unknown) => error instanceof LlmIdentityError && error.code === "TOKEN_REDIRECT_REFUSED",
  );
});

import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_ALLOWED_GATEWAY_PATHS,
  parseLlmProfileConfig,
  validateLlmClaims,
  verifyLlmAccessToken,
} from "../src/llmProfile.ts";
import { base64urlDecode, base64urlEncode } from "../src/jwt.ts";
import {
  AGENT_ID,
  CLIENT_ID,
  ISSUER,
  TEST_IDENTITY,
  defaultJwks,
  mintAgentgatewayLlmToken,
  primaryKey,
  rotatedKey,
} from "../support/synthetic.ts";

const NOW = 1_800_000_000;
const GATEWAY_URL = "https://gateway.example.com/mcp";
const DEFAULT_LLM = parseLlmProfileConfig(undefined, { gatewayUrl: GATEWAY_URL, executorRole: TEST_IDENTITY.executorRole });
const ARCHITECT_LLM = parseLlmProfileConfig(
  { expectedArchitect: true },
  { gatewayUrl: GATEWAY_URL, executorRole: TEST_IDENTITY.executorRole },
);

function context(llm = DEFAULT_LLM, overrides: Record<string, unknown> = {}) {
  return {
    identity: TEST_IDENTITY,
    llm,
    expectedIssuer: ISSUER,
    expectedClientId: CLIENT_ID,
    nowSeconds: NOW,
    ...overrides,
  };
}

test("LLM profile accepts a valid non-architect token and rejects MCP/combined tokens", () => {
  const valid = mintAgentgatewayLlmToken({ now: NOW });
  const ok = verifyLlmAccessToken(valid.token, defaultJwks(), context());
  assert.equal(ok.ok, true, ok.errors.join(","));
  assert.equal(ok.scope, "llm.infer");
  assert.deepEqual(ok.audience, ["agentgateway"]);
  assert.equal(ok.subject, "service-account-alpha7");

  const architect = mintAgentgatewayLlmToken({ now: NOW, roles: ["executor", "architect"] });
  const architectOk = verifyLlmAccessToken(architect.token, defaultJwks(), context(ARCHITECT_LLM));
  assert.equal(architectOk.ok, true, architectOk.errors.join(","));
  assert.equal(architectOk.roles?.includes("architect"), true);

  const combined = mintAgentgatewayLlmToken({ now: NOW, scope: "llm.infer target:docs" });
  assert.ok(verifyLlmAccessToken(combined.token, defaultJwks(), context()).errors.includes("SCOPE_INVALID"));
});

test("LLM profile accepts the RFC 7519 scalar gateway audience", () => {
  const scalar = mintAgentgatewayLlmToken({ now: NOW, audience: "agentgateway" });
  const ok = verifyLlmAccessToken(scalar.token, defaultJwks(), context());
  assert.equal(ok.ok, true, ok.errors.join(","));
  assert.deepEqual(ok.audience, ["agentgateway"]);
});

test("LLM profile rejects invalid claims with sanitized reasons", () => {
  const cases: Array<[string, Parameters<typeof mintAgentgatewayLlmToken>[0], string]> = [
    ["wrong issuer", { issuer: "https://keycloak.example.com/realms/other" }, "ISS_MISMATCH"],
    ["missing subject", { subject: null }, "SUB_MISSING"],
    ["wrong azp", { azp: "example-agent-beta7" }, "AZP_INVALID"],
    ["missing jti", { jti: null }, "JTI_INVALID"],
    ["missing iat", { omitClaims: ["iat"] }, "IAT_INVALID"],
    ["missing exp", { omitClaims: ["exp"] }, "EXP_INVALID"],
    ["lifetime over 120", { lifetime: 121 }, "LIFETIME_EXCEEDS_CAP"],
    ["expired", { now: NOW - 500 }, "TOKEN_EXPIRED"],
    ["mcp audience", { audience: ["agentgateway", "docs-service"] }, "AUD_INVALID"],
    ["extra audience", { audience: ["agentgateway", "other"] }, "AUD_INVALID"],
    ["duplicate audience", { audience: ["agentgateway", "agentgateway"] }, "AUD_INVALID"],
    ["empty array audience", { audience: [] }, "AUD_INVALID"],
    ["wrong scalar audience", { audience: "other" }, "AUD_INVALID"],
    ["mcp scalar audience", { audience: "docs-service" }, "AUD_INVALID"],
    ["empty scalar audience", { audience: "" }, "AUD_INVALID"],
    ["target scope only", { scope: "docs-service" }, "SCOPE_INVALID"],
    ["combined scope", { scope: "docs-service llm.infer" }, "SCOPE_INVALID"],
    ["missing executor role", { roles: ["other"] }, "EXECUTOR_ROLE_MISSING"],
    ["unexpected architect role", { roles: ["executor", "architect"] }, "ARCHITECT_ROLE_UNEXPECTED"],
    ["namespace present", { extraClaims: { example: { agent_id: AGENT_ID, targets: ["docs"] } } }, "MCP_CLAIM_PRESENT"],
    ["forbidden claim", { extraClaims: { ctx: { environment: "prod" } } }, "FORBIDDEN_CLAIM"],
    ["invalid nbf", { extraClaims: { nbf: "now" } }, "NBF_INVALID"],
  ];
  for (const [name, opts, expected] of cases) {
    const minted = mintAgentgatewayLlmToken({ now: NOW, ...opts });
    const result = verifyLlmAccessToken(minted.token, defaultJwks(), context());
    assert.equal(result.ok, false, name);
    assert.ok(result.errors.includes(expected), `${name}: expected ${expected}, got ${result.errors.join(",")}`);
  }
});

test("LLM profile enforces configured subject and role requirements", () => {
  const llm = parseLlmProfileConfig(
    {
      expectedSubject: "service-account-alpha7",
      requiredRoles: ["specialist"],
      forbiddenRoles: ["reviewer"],
    },
    { gatewayUrl: GATEWAY_URL, executorRole: TEST_IDENTITY.executorRole },
  );
  const missingRole = mintAgentgatewayLlmToken({ now: NOW });
  assert.ok(validateLlmClaims(missingRole.claims, context(llm)).errors.includes("ROLE_MISSING"));
  const forbiddenRole = mintAgentgatewayLlmToken({ now: NOW, roles: ["executor", "specialist", "reviewer"] });
  assert.ok(validateLlmClaims(forbiddenRole.claims, context(llm)).errors.includes("ROLE_UNEXPECTED"));
  const wrongSubject = mintAgentgatewayLlmToken({
    now: NOW,
    subject: "other-subject",
    roles: ["executor", "specialist"],
  });
  assert.ok(validateLlmClaims(wrongSubject.claims, context(llm)).errors.includes("SUB_MISMATCH"));
  const ok = mintAgentgatewayLlmToken({ now: NOW, roles: ["executor", "specialist"] });
  assert.equal(validateLlmClaims(ok.claims, context(llm)).ok, true);

  const architectMissing = mintAgentgatewayLlmToken({ now: NOW });
  assert.ok(
    validateLlmClaims(architectMissing.claims, context(ARCHITECT_LLM)).errors.includes("ARCHITECT_ROLE_MISSING"),
  );
});

test("LLM profile rejects signature, key, kid, and algorithm failures", () => {
  const minted = mintAgentgatewayLlmToken({ now: NOW });
  const [header, payload, signature] = minted.token.split(".");
  const tamperedBytes = base64urlDecode(signature);
  tamperedBytes[0] ^= 0xff;
  const tampered = `${header}.${payload}.${base64urlEncode(tamperedBytes)}`;
  assert.ok(verifyLlmAccessToken(tampered, defaultJwks(), context()).errors.includes("SIGNATURE_INVALID"));

  // Token signed by a key absent from the configured JWKS.
  const unknownKey = rotatedKey();
  const wrongKey = mintAgentgatewayLlmToken({ now: NOW, key: { ...unknownKey, kid: "missing-kid" } });
  assert.ok(verifyLlmAccessToken(wrongKey.token, {
    keys: defaultJwks().keys.filter((k) => k.kid !== "missing-kid"),
  }, context()).errors.includes("KID_UNKNOWN"));

  const noKidPayload = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Record<string, unknown>;
  const noKidHeader = base64urlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const noKid = `${noKidHeader}.${base64urlEncode(JSON.stringify(noKidPayload))}.${signature}`;
  assert.ok(verifyLlmAccessToken(noKid, defaultJwks(), context()).errors.includes("KID_MISSING"));
});

test("LLM profile configuration fails closed on invalid allowlists, origin, and roles", () => {
  const opts = { gatewayUrl: GATEWAY_URL, executorRole: TEST_IDENTITY.executorRole };
  assert.throws(() => parseLlmProfileConfig({ scope: "other" }, opts), /llm_scope_invalid/);
  assert.throws(() => parseLlmProfileConfig({ extra: true }, opts), /llm_unknown_field/);
  assert.throws(() => parseLlmProfileConfig({ gatewayOrigin: "https://other.example.com" }, opts), /llm_gateway_origin_mismatch/);
  assert.throws(() => parseLlmProfileConfig({ allowedPaths: ["/v1/*"] }, opts), /llm_allowed_paths_invalid/);
  assert.throws(() => parseLlmProfileConfig({ allowedPaths: [] }, opts), /llm_allowed_paths_invalid/);
  assert.throws(() => parseLlmProfileConfig({ allowedPaths: ["/v1/models", "/v1/models"] }, opts), /llm_allowed_paths_duplicate/);
  assert.throws(() => parseLlmProfileConfig({ expectedArchitect: "yes" }, opts), /llm_expected_architect_invalid/);
  assert.throws(
    () => parseLlmProfileConfig({ requiredRoles: ["architect"], expectedArchitect: false }, opts),
    /llm_role_conflict/,
  );
  assert.throws(() => parseLlmProfileConfig({ forbiddenRoles: ["executor"] }, opts), /llm_forbids_executor_role/);
  const parsed = parseLlmProfileConfig(
    { allowedPaths: ["/v1/models", "/v1/chat/completions", "/v1/embeddings"] },
    opts,
  );
  assert.deepEqual(parsed.allowedPaths, ["/v1/models", "/v1/chat/completions", "/v1/embeddings"]);
  assert.equal(parsed.gatewayOrigin, "https://gateway.example.com");
});

test("LLM profile supports a new specialized reviewer role while denying unregistered roles and paths", () => {
  const reviewerLlm = parseLlmProfileConfig(
    {
      requiredRoles: ["reviewer"],
      forbiddenRoles: ["unregistered-role"],
    },
    { gatewayUrl: GATEWAY_URL, executorRole: TEST_IDENTITY.executorRole },
  );
  const missing = mintAgentgatewayLlmToken({ now: NOW });
  const missingResult = validateLlmClaims(missing.claims, context(reviewerLlm));
  assert.equal(missingResult.ok, false);
  assert.ok(missingResult.errors.includes("ROLE_MISSING"));

  const unregistered = mintAgentgatewayLlmToken({
    now: NOW,
    roles: ["executor", "reviewer", "unregistered-role"],
  });
  const unregisteredResult = validateLlmClaims(unregistered.claims, context(reviewerLlm));
  assert.equal(unregisteredResult.ok, false);
  assert.ok(unregisteredResult.errors.includes("ROLE_UNEXPECTED"));

  const reviewer = mintAgentgatewayLlmToken({
    now: NOW,
    roles: ["executor", "reviewer"],
  });
  const reviewerResult = validateLlmClaims(reviewer.claims, context(reviewerLlm));
  assert.equal(reviewerResult.ok, true, reviewerResult.errors.join(","));
  assert.equal(reviewerResult.roles?.includes("reviewer"), true);
});

test("LLM profile default path allowlist matches the rendered exact gateway paths", () => {
  assert.deepEqual(DEFAULT_ALLOWED_GATEWAY_PATHS, ["/v1/models", "/v1/chat/completions"]);
  const parsed = parseLlmProfileConfig(undefined, {
    gatewayUrl: GATEWAY_URL,
    executorRole: TEST_IDENTITY.executorRole,
  });
  assert.deepEqual(parsed.allowedPaths, ["/v1/models", "/v1/chat/completions"]);
});

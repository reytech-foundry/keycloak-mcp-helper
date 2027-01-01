import test from "node:test";
import assert from "node:assert/strict";
import {
  authorizeLlmAlias,
  DEFAULT_ALLOWED_GATEWAY_PATHS,
  getLlmAliasAuthorization,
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
const OPTS = { gatewayUrl: GATEWAY_URL, executorRole: TEST_IDENTITY.executorRole };
const DEFAULT_LLM = parseLlmProfileConfig(undefined, OPTS);
const MULTI_LLM = parseLlmProfileConfig(
  {
    aliases: {
      "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: ["restricted-role"] },
      "beta-alias": { requiredRoles: ["reviewer-role"], forbiddenRoles: ["restricted-role"] },
      "gamma-alias": { requiredRoles: [], forbiddenRoles: [] },
    },
  },
  OPTS,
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

test("LLM profile accepts a valid token and rejects MCP/combined tokens", () => {
  const valid = mintAgentgatewayLlmToken({ now: NOW });
  const ok = verifyLlmAccessToken(valid.token, defaultJwks(), context());
  assert.equal(ok.ok, true, ok.errors.join(","));
  assert.equal(ok.scope, "llm.infer");
  assert.deepEqual(ok.audience, ["agentgateway"]);
  assert.equal(ok.subject, "service-account-alpha7");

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

test("LLM profile validates token claims and reports roles independently of per-alias authorization", () => {
  const llm = parseLlmProfileConfig(
    {
      expectedSubject: "service-account-alpha7",
      aliases: {
        "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: ["restricted-role"] },
      },
    },
    OPTS,
  );
  const missingAliasRole = mintAgentgatewayLlmToken({ now: NOW });
  const missingAliasRoleResult = validateLlmClaims(missingAliasRole.claims, context(llm));
  assert.equal(missingAliasRoleResult.ok, true, missingAliasRoleResult.errors.join(","));
  assert.deepEqual(missingAliasRoleResult.roles, ["executor"]);
  assert.equal(
    authorizeLlmAlias(llm, "alpha-alias", missingAliasRoleResult.roles ?? []).errors.includes("ROLE_MISSING"),
    true,
  );

  const wrongSubject = mintAgentgatewayLlmToken({
    now: NOW,
    subject: "other-subject",
    roles: ["executor", "specialist-role"],
  });
  assert.ok(validateLlmClaims(wrongSubject.claims, context(llm)).errors.includes("SUB_MISMATCH"));

  const ok = mintAgentgatewayLlmToken({ now: NOW, roles: ["executor", "specialist-role"] });
  const okResult = validateLlmClaims(ok.claims, context(llm));
  assert.equal(okResult.ok, true, okResult.errors.join(","));
  const authorized = authorizeLlmAlias(llm, "alpha-alias", okResult.roles ?? []);
  assert.equal(authorized.ok, true, authorized.errors.join(","));
});

test("LLM profile authorizes multiple exact aliases and enforces per-alias required and forbidden roles", () => {
  const bothRoles = ["executor", "specialist-role", "reviewer-role"];
  assert.equal(authorizeLlmAlias(MULTI_LLM, "alpha-alias", bothRoles).ok, true);
  assert.equal(authorizeLlmAlias(MULTI_LLM, "beta-alias", bothRoles).ok, true);
  assert.equal(authorizeLlmAlias(MULTI_LLM, "gamma-alias", ["executor"]).ok, true);

  const alphaOnly = authorizeLlmAlias(MULTI_LLM, "alpha-alias", ["executor", "specialist-role"]);
  assert.equal(alphaOnly.ok, true, alphaOnly.errors.join(","));
  const deniedBeta = authorizeLlmAlias(MULTI_LLM, "beta-alias", ["executor", "specialist-role"]);
  assert.equal(deniedBeta.ok, false);
  assert.ok(deniedBeta.errors.includes("ROLE_MISSING"));

  const forbidden = authorizeLlmAlias(MULTI_LLM, "alpha-alias", bothRoles.concat("restricted-role"));
  assert.equal(forbidden.ok, false);
  assert.ok(forbidden.errors.includes("ROLE_UNEXPECTED"));

  const unknown = authorizeLlmAlias(MULTI_LLM, "unconfigured-alias", bothRoles);
  assert.equal(unknown.ok, false);
  assert.ok(unknown.errors.includes("ALIAS_NOT_CONFIGURED"));
  assert.equal(getLlmAliasAuthorization(MULTI_LLM, "unconfigured-alias"), undefined);
  assert.equal(getLlmAliasAuthorization(MULTI_LLM, "ALPHA-ALIAS"), undefined);
});

test("LLM profile supports config-only addition of a new exact alias", () => {
  const before = parseLlmProfileConfig(
    {
      aliases: {
        "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: [] },
      },
    },
    OPTS,
  );
  assert.equal(authorizeLlmAlias(before, "new-alias", ["executor", "reviewer-role"]).ok, false);

  const after = parseLlmProfileConfig(
    {
      aliases: {
        "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: [] },
        "new-alias": { requiredRoles: ["reviewer-role"], forbiddenRoles: ["restricted-role"] },
      },
    },
    OPTS,
  );
  const allowed = authorizeLlmAlias(after, "new-alias", ["executor", "reviewer-role"]);
  assert.equal(allowed.ok, true, allowed.errors.join(","));
  const denied = authorizeLlmAlias(after, "new-alias", ["executor", "reviewer-role", "restricted-role"]);
  assert.equal(denied.ok, false);
  assert.ok(denied.errors.includes("ROLE_UNEXPECTED"));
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

test("LLM profile configuration fails closed on invalid allowlists, origin, aliases, and roles", () => {
  const opts = OPTS;
  assert.throws(() => parseLlmProfileConfig({ scope: "other" }, opts), /llm_scope_invalid/);
  assert.throws(() => parseLlmProfileConfig({ extra: true }, opts), /llm_unknown_field/);
  assert.throws(() => parseLlmProfileConfig({ expectedArchitect: "yes" }, opts), /llm_unknown_field/);
  assert.throws(() => parseLlmProfileConfig({ requiredRoles: ["specialist-role"] }, opts), /llm_unknown_field/);
  assert.throws(() => parseLlmProfileConfig({ forbiddenRoles: ["restricted-role"] }, opts), /llm_unknown_field/);
  assert.throws(() => parseLlmProfileConfig({ gatewayOrigin: "https://other.example.com" }, opts), /llm_gateway_origin_mismatch/);
  assert.throws(() => parseLlmProfileConfig({ allowedPaths: ["/v1/*"] }, opts), /llm_allowed_paths_invalid/);
  assert.throws(() => parseLlmProfileConfig({ allowedPaths: [] }, opts), /llm_allowed_paths_invalid/);
  assert.throws(() => parseLlmProfileConfig({ allowedPaths: ["/v1/models", "/v1/models"] }, opts), /llm_allowed_paths_duplicate/);
  assert.throws(() => parseLlmProfileConfig({ expectedSubject: "" }, opts), /llm_expected_subject_invalid/);
  assert.throws(() => parseLlmProfileConfig({ aliases: null }, opts), /llm_aliases_invalid/);
  assert.throws(() => parseLlmProfileConfig({ aliases: [] }, opts), /llm_aliases_invalid/);
  assert.throws(() => parseLlmProfileConfig({ aliases: { "*": { requiredRoles: [] } } }, opts), /llm_alias_name_invalid/);
  assert.throws(() => parseLlmProfileConfig({ aliases: { "alpha/*": { requiredRoles: [] } } }, opts), /llm_alias_name_invalid/);
  assert.throws(() => parseLlmProfileConfig({ aliases: { "": { requiredRoles: [] } } }, opts), /llm_alias_name_invalid/);
  assert.throws(() => parseLlmProfileConfig({ aliases: { "alpha alias": { requiredRoles: [] } } }, opts), /llm_alias_name_invalid/);
  assert.throws(() => parseLlmProfileConfig({ aliases: { "alpha-alias": null } }, opts), /llm_alias_authorization_invalid/);
  assert.throws(() => parseLlmProfileConfig({ aliases: { "alpha-alias": [] } }, opts), /llm_alias_authorization_invalid/);
  assert.throws(
    () => parseLlmProfileConfig({ aliases: { "alpha-alias": { unexpected: [] } } }, opts),
    /llm_alias_authorization_unknown_field/,
  );
  assert.throws(
    () => parseLlmProfileConfig({ aliases: { "alpha-alias": { requiredRoles: "specialist-role" } } }, opts),
    /llm_required_roles_invalid/,
  );
  assert.throws(
    () => parseLlmProfileConfig({ aliases: { "alpha-alias": { forbiddenRoles: ["bad role"] } } }, opts),
    /llm_forbidden_roles_invalid/,
  );
  assert.throws(
    () => parseLlmProfileConfig({ aliases: { "alpha-alias": { forbiddenRoles: ["executor"] } } }, opts),
    /llm_forbids_executor_role/,
  );
  assert.throws(
    () =>
      parseLlmProfileConfig(
        { aliases: { "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: ["specialist-role"] } } },
        opts,
      ),
    /llm_role_conflict/,
  );
  const parsed = parseLlmProfileConfig(
    {
      allowedPaths: ["/v1/models", "/v1/chat/completions", "/v1/embeddings"],
      aliases: {
        "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: ["restricted-role"] },
      },
    },
    opts,
  );
  assert.deepEqual(parsed.allowedPaths, ["/v1/models", "/v1/chat/completions", "/v1/embeddings"]);
  assert.equal(parsed.gatewayOrigin, "https://gateway.example.com");
  assert.deepEqual(parsed.aliases["alpha-alias"].requiredRoles, ["specialist-role"]);
  assert.deepEqual(parsed.aliases["alpha-alias"].forbiddenRoles, ["restricted-role"]);
});

test("LLM profile default path allowlist matches the rendered exact gateway paths", () => {
  assert.deepEqual(DEFAULT_ALLOWED_GATEWAY_PATHS, ["/v1/models", "/v1/chat/completions"]);
  const parsed = parseLlmProfileConfig(undefined, OPTS);
  assert.deepEqual(parsed.allowedPaths, ["/v1/models", "/v1/chat/completions"]);
  assert.deepEqual(Object.keys(parsed.aliases), []);
});

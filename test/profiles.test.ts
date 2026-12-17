import test from "node:test";
import assert from "node:assert/strict";
import {
  ACCESS_TOKEN_LIFETIME_MAX_SECONDS,
  findForbiddenAgentClaims,
  validateAgentClaims,
  verifyProfileAAccessToken,
} from "../src/profiles.ts";
import {
  AGENT_ID,
  ISSUER,
  OTHER_AGENT_ID,
  TEST_IDENTITY,
  defaultJwks,
  mintAgentToken,
} from "../support/synthetic.ts";

const NOW = 1_800_000_000;

function ctx(overrides: Record<string, unknown> = {}) {
  return {
    identity: TEST_IDENTITY,
    expectedIssuer: ISSUER,
    expectedAgentId: AGENT_ID,
    nowSeconds: NOW,
    ...overrides,
  };
}

test("valid profile-A claims are accepted", () => {
  const { claims } = mintAgentToken({ now: NOW, target: "docs" });
  const result = validateAgentClaims(claims, ctx({ expectedTarget: "docs" }));
  assert.equal(result.ok, true, result.errors.join(","));
  assert.equal(result.agentId, AGENT_ID);
  assert.deepEqual(result.audience, ["agentgateway", "docs-service"]);
});

test("reordered Profile-A audience set is accepted and still binds the target", () => {
  const { claims } = mintAgentToken({ now: NOW, target: "docs", audience: ["docs-service", "agentgateway"] });
  const result = validateAgentClaims(claims, ctx({ expectedTarget: "docs" }));
  assert.equal(result.ok, true, result.errors.join(","));
  assert.deepEqual(result.audience, ["docs-service", "agentgateway"]);
});

test("issuer, audience, and azp/agent mismatches are rejected", () => {
  assert.ok(
    validateAgentClaims(mintAgentToken({ now: NOW, issuer: "https://evil.invalid/realms/x" }).claims, ctx()).errors.includes(
      "ISS_MISMATCH",
    ),
  );
  assert.ok(
    validateAgentClaims(mintAgentToken({ now: NOW, audience: ["agentgateway"] }).claims, ctx()).errors.includes(
      "AUD_INVALID",
    ),
  );
  assert.ok(
    validateAgentClaims(
      mintAgentToken({ now: NOW, audience: ["agentgateway", "docs-service", "tasks-service"] }).claims,
      ctx(),
    ).errors.includes("AUD_INVALID"),
  );
  assert.ok(
    validateAgentClaims(mintAgentToken({ now: NOW, audience: ["agentgateway", "unknown-service"] }).claims, ctx()).errors.includes(
      "AUD_INVALID",
    ),
  );
  assert.ok(
    validateAgentClaims(mintAgentToken({ now: NOW, azp: `example-${AGENT_ID}` }).claims, ctx()).errors.includes(
      "AZP_NOT_CANONICAL",
    ),
  );
  assert.ok(
    validateAgentClaims(mintAgentToken({ now: NOW, azp: `example-agent-${OTHER_AGENT_ID}` }).claims, ctx()).errors.includes(
      "AZP_AGENT_MISMATCH",
    ),
  );
  assert.ok(
    validateAgentClaims(mintAgentToken({ now: NOW }).claims, ctx({ expectedAgentId: OTHER_AGENT_ID })).errors.includes(
      "AGENT_MISMATCH",
    ),
  );
});

test("expiry and lifetime cap are enforced", () => {
  const token = mintAgentToken({ now: NOW, lifetime: ACCESS_TOKEN_LIFETIME_MAX_SECONDS }).token;
  assert.equal(verifyProfileAAccessToken(token, defaultJwks(), ctx()).ok, true);

  const tooLong = mintAgentToken({ now: NOW, lifetime: 121 });
  assert.ok(validateAgentClaims(tooLong.claims, ctx()).errors.includes("LIFETIME_EXCEEDS_CAP"));

  const expired = mintAgentToken({ now: NOW, lifetime: 120 }).token;
  const result = verifyProfileAAccessToken(expired, defaultJwks(), ctx({ nowSeconds: NOW + 200 }));
  assert.equal(result.ok, false);
  assert.ok(result.errors.includes("TOKEN_EXPIRED"));
});

test("missing jti, sub, and executor role are rejected", () => {
  assert.ok(validateAgentClaims(mintAgentToken({ now: NOW, jti: "short" }).claims, ctx()).errors.includes("JTI_INVALID"));
  assert.ok(validateAgentClaims(mintAgentToken({ now: NOW, roles: null }).claims, ctx()).errors.includes("EXECUTOR_ROLE_MISSING"));
  const { claims } = mintAgentToken({ now: NOW });
  const noSub = { ...claims };
  delete noSub.sub;
  assert.ok(validateAgentClaims(noSub, ctx()).errors.includes("SUB_MISSING"));
});

test("project/task/session/environment/OpenBao/mount/secret claims are rejected", () => {
  const cases: Array<Record<string, unknown>> = [
    { project_id: "p-1" },
    { taskId: "t-1" },
    { session_id: "s-1" },
    { environment: "env-1" },
    { openbao_path: "secret/data/x" },
    { mount: "secret" },
    { secret_ref: "kv/x" },
  ];
  for (const extraClaims of cases) {
    const { claims } = mintAgentToken({ now: NOW, extraClaims });
    const result = validateAgentClaims(claims, ctx());
    assert.equal(result.ok, false, JSON.stringify(Object.keys(extraClaims)));
    assert.ok(result.errors.includes("FORBIDDEN_CLAIM"), JSON.stringify(result.errors));
    assert.ok(findForbiddenAgentClaims(claims).length > 0);
  }
  for (const namespace of [
    { session_id: "s-1" },
    { project_id: "p-1" },
    { environment_id: "e-1" },
    { openbao: "x" },
    { mount: "secret" },
    { secret: "kv/x" },
  ]) {
    const { claims } = mintAgentToken({ now: NOW, namespace });
    const result = validateAgentClaims(claims, ctx());
    assert.ok(result.errors.includes("FORBIDDEN_CLAIM"), JSON.stringify(namespace));
  }
  const service = mintAgentToken({ now: NOW, namespace: { service: "docs-service" } });
  assert.ok(validateAgentClaims(service.claims, ctx()).errors.includes("PROFILE_CONFUSION_SERVICE"));
});

test("target, audience, scope, and permission consistency is enforced", () => {
  const mismatch = mintAgentToken({ now: NOW, target: "tasks", namespace: { targets: ["docs"] } });
  assert.ok(validateAgentClaims(mismatch.claims, ctx()).errors.includes("TARGET_AUDIENCE_MISMATCH"));

  const wrongTarget = mintAgentToken({ now: NOW, target: "tasks" });
  assert.ok(validateAgentClaims(wrongTarget.claims, ctx({ expectedTarget: "docs" })).errors.includes("TARGET_AUDIENCE_MISMATCH"));

  const unmapped = mintAgentToken({ now: NOW, target: "tasks", namespace: { permissions: ["docs.read"] } });
  assert.ok(validateAgentClaims(unmapped.claims, ctx()).errors.includes("PERMISSIONS_NOT_MAPPED"));

  const noTargets = mintAgentToken({ now: NOW, namespace: { targets: [] } });
  assert.ok(validateAgentClaims(noTargets.claims, ctx()).errors.includes("TARGETS_MISSING"));
});

test("signature is verified before claim acceptance and errors leak no token", () => {
  const { token } = mintAgentToken({ now: NOW });
  const parts = token.split(".");
  const tampered = `${parts[0]}.${parts[1]}.${"A" === parts[2][0] ? "B" : "A"}${parts[2].slice(1)}`;
  const result = verifyProfileAAccessToken(tampered, defaultJwks(), ctx());
  assert.equal(result.ok, false);
  assert.ok(result.errors.includes("SIGNATURE_INVALID"));
  assert.equal(JSON.stringify(result).includes(token), false);
});

test("scope must be a string equal to the expected target scope", () => {
  const missing = mintAgentToken({ now: NOW, target: "docs", scope: null });
  assert.ok(
    validateAgentClaims(missing.claims, ctx({ expectedTarget: "docs" })).errors.includes("SCOPE_MISMATCH"),
  );

  const wrong = mintAgentToken({ now: NOW, target: "docs", scope: "tasks-service" });
  assert.ok(
    validateAgentClaims(wrong.claims, ctx({ expectedTarget: "docs" })).errors.includes("SCOPE_MISMATCH"),
  );

  const nonString = mintAgentToken({ now: NOW, target: "docs" });
  const claims = { ...nonString.claims, scope: 42 };
  assert.ok(validateAgentClaims(claims, ctx({ expectedTarget: "docs" })).errors.includes("SCOPE_MISMATCH"));
});

test("forbidden claims are found at any nesting depth", () => {
  const nested = mintAgentToken({ now: NOW, extraClaims: { metadata: { session_id: "s-1" } } });
  assert.ok(validateAgentClaims(nested.claims, ctx()).errors.includes("FORBIDDEN_CLAIM"));
  assert.ok(findForbiddenAgentClaims(nested.claims).some((path) => path.endsWith("metadata.session_id")));

  const deepNamespace = mintAgentToken({ now: NOW, namespace: { meta: { openbao_path: "secret/data/x" } } });
  assert.ok(validateAgentClaims(deepNamespace.claims, ctx()).errors.includes("FORBIDDEN_CLAIM"));

  const inArray = mintAgentToken({ now: NOW, extraClaims: { list: [{ mount: "secret" }] } });
  assert.ok(findForbiddenAgentClaims(inArray.claims).length > 0);
});

test("profile-A accepts omitted nbf and rejects invalid nbf when present", () => {
  const noNbf = mintAgentToken({ now: NOW, extraClaims: { nbf: undefined } });
  const claims = { ...noNbf.claims };
  delete claims.nbf;
  const result = validateAgentClaims(claims, ctx({ expectedTarget: "docs" }));
  assert.equal(result.ok, true, result.errors.join(","));
  const verified = verifyProfileAAccessToken(noNbf.token, defaultJwks(), ctx());
  assert.equal(verified.ok, true, verified.errors.join(","));

  const badType = { ...mintAgentToken({ now: NOW }).claims, nbf: String(NOW) };
  assert.ok(validateAgentClaims(badType, ctx()).errors.includes("NBF_INVALID"));

  const negative = { ...mintAgentToken({ now: NOW }).claims, nbf: -1 };
  assert.ok(validateAgentClaims(negative, ctx()).errors.includes("NBF_INVALID"));

  const late = { ...mintAgentToken({ now: NOW }).claims, nbf: NOW + 16 };
  assert.ok(validateAgentClaims(late, ctx()).errors.includes("NBF_AFTER_IAT"));
});

import test from "node:test";
import assert from "node:assert/strict";
import {
  IdentityConfigError,
  canonicalAzpPredicate,
  parseIdentityConfig,
} from "../src/config.ts";
import { agentClientId, verifyAgentAzp } from "../src/azp.ts";
import { deriveTargetRequest } from "../src/targetMap.ts";
import { validateAgentClaims } from "../src/profiles.ts";
import { TEST_IDENTITY, mintAgentToken } from "../support/synthetic.ts";

const ACME = {
  clientIdPrefix: "acme-agent-",
  claimNamespace: "acme",
  gatewayAudience: "acme-gateway",
  executorRole: "acme-executor",
  serviceTargets: [
    {
      name: "svc",
      serviceAudience: "acme-svc",
      scope: "acme-svc",
      executionServiceClient: "acme-svc-client",
      permissions: ["svc.read"],
    },
  ],
  toolRules: [{ target: "svc", tool: "svc_read_v1", permission: "svc.read" }],
};

test("identity configuration is explicit and has no bundled fallback", () => {
  const config = parseIdentityConfig(ACME);
  assert.equal(config.claimNamespace, "acme");
  assert.equal(canonicalAzpPredicate(config), 'azp === "acme-agent-" + acme.agent_id');
  assert.equal(agentClientId("alpha7", config), "acme-agent-alpha7");
  assert.equal(verifyAgentAzp("acme-agent-alpha7", "alpha7", config).ok, true);
  assert.equal(verifyAgentAzp("example-agent-alpha7", "alpha7", config).reason, "AZP_AGENT_MISMATCH");
  const req = deriveTargetRequest("svc", config);
  assert.deepEqual(req.audiences, ["acme-gateway", "acme-svc"]);
  assert.equal(req.scope, "acme-svc");
  assert.throws(() => deriveTargetRequest("docs", config), /target must be one of svc/);
});

test("identity behavior follows the supplied profile, not hardcoded values", () => {
  const config = parseIdentityConfig(ACME);
  const now = 1_800_000_000;
  const claims = {
    iss: "https://keycloak.example.test/realms/acme",
    sub: "service-account-alpha7",
    aud: ["acme-gateway", "acme-svc"],
    azp: "acme-agent-alpha7",
    jti: "jti-config-test-0001",
    iat: now,
    nbf: now,
    exp: now + 120,
    scope: "acme-svc",
    realm_access: { roles: ["acme-executor"] },
  };
  const missingNamespace = validateAgentClaims(claims, {
    identity: config,
    expectedIssuer: claims.iss,
    expectedAgentId: "alpha7",
    nowSeconds: now,
  });
  assert.ok(missingNamespace.errors.includes("CLAIMS_NAMESPACE_MISSING"));

  const valid = validateAgentClaims(
    {
      ...claims,
      acme: { agent_id: "alpha7", targets: ["svc"], permissions: ["svc.read"] },
    },
    { identity: config, expectedIssuer: claims.iss, expectedAgentId: "alpha7", nowSeconds: now, expectedTarget: "svc" },
  );
  assert.equal(valid.ok, true, valid.errors.join(","));
});

test("example identity produces valid example tokens", () => {
  const minted = mintAgentToken({ now: 1_800_000_000, target: "docs" });
  const valid = validateAgentClaims(minted.claims, {
    identity: TEST_IDENTITY,
    expectedIssuer: minted.claims.iss as string,
    expectedAgentId: "alpha7",
    nowSeconds: 1_800_000_000,
    expectedTarget: "docs",
  });
  assert.equal(valid.ok, true, valid.errors.join(","));
});

test("identity configuration fails closed on incomplete or inconsistent shapes", () => {
  assert.throws(
    () => parseIdentityConfig({ ...ACME, serviceTargets: [] }),
    (e: unknown) => e instanceof IdentityConfigError,
  );
  assert.throws(
    () => parseIdentityConfig({ ...ACME, claimNamespace: "not a namespace" }),
    (e: unknown) => e instanceof IdentityConfigError,
  );
  assert.throws(
    () =>
      parseIdentityConfig({
        ...ACME,
        serviceTargets: [ACME.serviceTargets[0], ACME.serviceTargets[0]],
      }),
    /duplicate service target/,
  );
  assert.throws(
    () =>
      parseIdentityConfig({
        ...ACME,
        toolRules: [{ target: "svc", tool: "svc_read_v1", permission: "svc.write" }],
      }),
    /not mapped/,
  );
});

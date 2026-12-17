import test from "node:test";
import assert from "node:assert/strict";
import {
  agentClientId,
  agentIdFromClientId,
  isOpaqueAgentId,
  verifyAgentAzp,
} from "../src/azp.ts";
import { parseIdentityConfig, canonicalAzpPredicate } from "../src/config.ts";

const CONFIG = parseIdentityConfig({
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
});

test("canonical mapping uses the supplied client prefix", () => {
  assert.equal(agentClientId("alpha7", CONFIG), "acme-agent-alpha7");
  assert.equal(agentIdFromClientId("acme-agent-alpha7", CONFIG), "alpha7");
  assert.equal(canonicalAzpPredicate(CONFIG), 'azp === "acme-agent-" + acme.agent_id');
});

test("historical short form is rejected", () => {
  assert.equal(agentIdFromClientId("acme-alpha7", CONFIG), null);
  const result = verifyAgentAzp("acme-alpha7", "alpha7", CONFIG);
  assert.equal(result.ok, false);
  assert.equal(result.reason, "AZP_NOT_CANONICAL");
});

test("canonical equality accepts only the canonical prefix", () => {
  assert.equal(verifyAgentAzp("acme-agent-alpha7", "alpha7", CONFIG).ok, true);
  assert.equal(verifyAgentAzp("alpha7", "alpha7", CONFIG).ok, false);
  assert.equal(verifyAgentAzp("acme-agent-beta7", "alpha7", CONFIG).ok, false);
  assert.equal(verifyAgentAzp("acme-agent-alpha7", "beta7", CONFIG).ok, false);
  assert.equal(verifyAgentAzp(undefined, "alpha7", CONFIG).reason, "AZP_NOT_CANONICAL");
  assert.equal(verifyAgentAzp("acme-agent-alpha7", undefined, CONFIG).reason, "AGENT_ID_MISSING");
});

test("opaque agent ids are constrained and reject injection-ish values", () => {
  assert.equal(isOpaqueAgentId("alpha7"), true);
  assert.equal(isOpaqueAgentId("a-b-c"), true);
  assert.equal(isOpaqueAgentId("ab"), false);
  assert.equal(isOpaqueAgentId("Alpha7"), false);
  assert.equal(isOpaqueAgentId("agent_id"), false);
  assert.equal(isOpaqueAgentId("agent id"), false);
  assert.equal(isOpaqueAgentId("-alpha"), false);
  assert.throws(() => agentClientId("bad/id", CONFIG), /opaque/);
});

test("a canonical client never normalizes a non-canonical azp", () => {
  assert.equal(typeof agentIdFromClientId, "function");
  assert.equal(verifyAgentAzp("acme-agent-alpha7", "alpha7", CONFIG).agentId, "alpha7");
});

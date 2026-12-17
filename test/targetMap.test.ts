import test from "node:test";
import assert from "node:assert/strict";
import {
  agentMayCallTool,
  deriveTargetRequest,
  isExactProfileAAudience,
  isTargetName,
  requiredPermissionFor,
  toolRule,
} from "../src/targetMap.ts";
import { TEST_IDENTITY as CONFIG } from "../support/synthetic.ts";

test("fixed target map derives exactly one execution audience", () => {
  for (const target of ["docs", "tasks"] as const) {
    const req = deriveTargetRequest(target, CONFIG);
    const def = CONFIG.serviceTargets.find((t) => t.name === target)!;
    assert.equal(req.target, target);
    assert.deepEqual(req.audiences, [CONFIG.gatewayAudience, def.serviceAudience]);
    assert.equal(req.scope, def.scope);
    assert.equal(req.executionServiceClient, def.executionServiceClient);
    assert.equal(req.audiences.filter((a) => a !== CONFIG.gatewayAudience).length, 1);
    assert.ok(Object.isFrozen(req));
  }
});

test("unknown targets and injected audiences/scopes are rejected", () => {
  assert.equal(isTargetName("docs", CONFIG), true);
  assert.equal(isTargetName("production", CONFIG), false);
  assert.throws(() => deriveTargetRequest("docs,unknown", CONFIG), /target must be one of/);
  assert.throws(() => deriveTargetRequest(undefined, CONFIG), /target must be one of/);
});

test("profile-A audience is the exact two-element set {gateway, service} in any order", () => {
  assert.equal(isExactProfileAAudience(["agentgateway", "docs-service"], CONFIG), true);
  assert.equal(isExactProfileAAudience(["docs-service", "agentgateway"], CONFIG), true);
  assert.equal(isExactProfileAAudience(["agentgateway"], CONFIG), false);
  assert.equal(isExactProfileAAudience(["agentgateway", "docs-service", "tasks-service"], CONFIG), false);
  assert.equal(isExactProfileAAudience(["agentgateway", "unknown-service"], CONFIG), false);
  assert.equal(isExactProfileAAudience(["agentgateway", "agentgateway"], CONFIG), false);
  assert.equal(isExactProfileAAudience("agentgateway", CONFIG), false);
});

test("tool-to-permission map is fixed and exact", () => {
  assert.equal(requiredPermissionFor("docs", "docs_get_v1", CONFIG), "docs.read");
  assert.equal(requiredPermissionFor("tasks", "tasks_update_v1", CONFIG), "tasks.update");
  assert.equal(requiredPermissionFor("docs", "docs_create_v1", CONFIG), "docs.write");
  assert.equal(requiredPermissionFor("docs", "tasks_update_v1", CONFIG), undefined);
  assert.equal(toolRule("tasks", "tasks_update_v1", CONFIG)?.target, "tasks");
  assert.ok(CONFIG.toolRules.length >= 4);
});

test("coarse permission gate denies absent/unknown permissions", () => {
  assert.equal(agentMayCallTool("docs", "docs_get_v1", ["docs.read"], CONFIG), true);
  assert.equal(agentMayCallTool("docs", "docs_get_v1", ["tasks.read"], CONFIG), false);
  assert.equal(agentMayCallTool("docs", "docs_get_v1", undefined, CONFIG), false);
  assert.equal(agentMayCallTool("docs", "not_a_real_tool", ["docs.read"], CONFIG), false);
});

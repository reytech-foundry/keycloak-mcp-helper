// GAP-11 cross-repo host-free acceptance checks for generic per-alias
// authorization. Offline, deterministic, invented aliases and roles only.
import test from "node:test";
import assert from "node:assert/strict";
import {
  authorizeLlmAlias,
  getLlmAliasAuthorization,
  parseLlmProfileConfig,
} from "../src/llmProfile.ts";

const OPTS = {
  gatewayUrl: "https://gateway.example.com/mcp",
  executorRole: "executor",
};

function profile(aliases: Record<string, unknown>) {
  return parseLlmProfileConfig({ aliases }, OPTS);
}

test("config-only invention of two aliases renders the per-alias map and allows each role", () => {
  const llm = profile({
    "omega-alias": { requiredRoles: ["omega-role"], forbiddenRoles: ["restricted-role"] },
    "theta-alias": { requiredRoles: ["theta-role"], forbiddenRoles: ["restricted-role"] },
  });
  assert.deepEqual(Object.keys(llm.aliases).sort(), ["omega-alias", "theta-alias"]);
  assert.deepEqual(getLlmAliasAuthorization(llm, "omega-alias"), {
    requiredRoles: ["omega-role"],
    forbiddenRoles: ["restricted-role"],
  });
  assert.equal(authorizeLlmAlias(llm, "omega-alias", ["omega-role"]).ok, true);
  assert.equal(authorizeLlmAlias(llm, "theta-alias", ["theta-role"]).ok, true);
  const denied = authorizeLlmAlias(llm, "omega-alias", ["theta-role"]);
  assert.equal(denied.ok, false);
  assert.deepEqual(denied.errors, ["ROLE_MISSING"]);
  const unexpected = authorizeLlmAlias(llm, "theta-alias", ["theta-role", "restricted-role"]);
  assert.equal(unexpected.ok, false);
  assert.deepEqual(unexpected.errors, ["ROLE_UNEXPECTED"]);
});

test("unknown or malformed aliases fail closed before any provider request", () => {
  const llm = profile({ "omega-alias": { requiredRoles: ["omega-role"] } });
  assert.equal(getLlmAliasAuthorization(llm, "unknown-alias"), undefined);
  assert.deepEqual(authorizeLlmAlias(llm, "unknown-alias", ["omega-role"]), {
    ok: false,
    errors: ["ALIAS_NOT_CONFIGURED"],
  });
  assert.equal(getLlmAliasAuthorization(llm, "*"), undefined);
  assert.equal(authorizeLlmAlias(llm, "*", ["omega-role"]).ok, false);
});

test("legacy single-alias top-level fields and invalid configurations are rejected", () => {
  assert.throws(
    () => parseLlmProfileConfig({ requiredRoles: ["architect-role"] }, OPTS),
    /llm_/,
  );
  assert.throws(
    () => parseLlmProfileConfig({ aliases: { "*": { requiredRoles: ["role-one"] } } }, OPTS),
    /llm_alias_name_invalid/,
  );
  assert.throws(
    () =>
      parseLlmProfileConfig(
        { aliases: { "omega-alias": { requiredRoles: ["role-one"], forbiddenRoles: ["executor"] } } },
        OPTS,
      ),
    /llm_forbids_executor_role/,
  );
});

/**
 * Single-purpose LLM access-token profile (section 3A of the approved plan).
 *
 * Separate from Profile-A: an LLM token carries only `scope=llm.infer`, the
 * gateway audience alone, and the agent's executor role. Per-model-alias
 * authorization is a generic exact-alias map whose role constraints are
 * evaluated against the token's realm roles before any provider request. MCP
 * namespace, target, and tool-permission claims are rejected.
 */
import type { IdentityConfig } from "./config.ts";
import { verifyJwt, type Jwks } from "./jwt.ts";
import { findForbiddenAgentClaims } from "./profiles.ts";

export const LLM_SCOPE = "llm.infer";
export const LLM_ACCESS_TOKEN_LIFETIME_MAX_SECONDS = 120;
export const LLM_MAX_CLOCK_SKEW_SECONDS = 15;
/**
 * Canonical exact gateway path allowlist. Keep this default in lockstep with
 * the rendered provisioning bridge config (`roles/podman_environment/templates/
 * bridge.json.j2`), the gateway path policy (`agentgateway_llm_allowed_paths`),
 * and `docs/model-routing-registry.yml`; adding an approved path requires
 * updating every location. Prefix or wildcard paths are never allowed.
 */
export const DEFAULT_ALLOWED_GATEWAY_PATHS: readonly string[] = Object.freeze([
  "/v1/models",
  "/v1/chat/completions",
]);

export interface LlmAliasAuthorization {
  readonly requiredRoles: readonly string[];
  readonly forbiddenRoles: readonly string[];
}

export interface LlmProfileConfig {
  readonly scope: typeof LLM_SCOPE;
  readonly gatewayOrigin: string;
  readonly allowedPaths: readonly string[];
  readonly expectedSubject?: string;
  readonly aliases: Readonly<Record<string, LlmAliasAuthorization>>;
}

function llmConfigError(reason: string): never {
  throw new Error(`LLM_CONFIG_INVALID:${reason}`);
}

const PATH_PATTERN = /^\/(?:[A-Za-z0-9._~-]+\/)*[A-Za-z0-9._~-]+$/;
const ROLE_PATTERN = /^[A-Za-z0-9._:-]+$/;
const ALIAS_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function nonEmptyRoleList(value: unknown, field: string): readonly string[] {
  if (value === undefined) return Object.freeze([]);
  if (!Array.isArray(value) || !value.every((r) => typeof r === "string" && ROLE_PATTERN.test(r))) {
    llmConfigError(`llm_${field}_invalid`);
  }
  return Object.freeze([...new Set(value as string[])]);
}

export interface ParseLlmProfileOptions {
  readonly gatewayUrl: string;
  readonly executorRole: string;
}

export function parseLlmProfileConfig(raw: unknown, opts: ParseLlmProfileOptions): LlmProfileConfig {
  if (raw === undefined) {
    return buildLlmConfig({}, opts);
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    llmConfigError("llm_must_be_object");
  }
  const record = raw as Record<string, unknown>;
  const known = new Set([
    "scope",
    "gatewayOrigin",
    "allowedPaths",
    "expectedSubject",
    "aliases",
  ]);
  for (const key of Object.keys(record)) {
    if (!known.has(key)) llmConfigError("llm_unknown_field");
  }
  if (record.scope !== undefined && record.scope !== LLM_SCOPE) llmConfigError("llm_scope_invalid");
  return buildLlmConfig(record, opts);
}

function buildLlmConfig(record: Record<string, unknown>, opts: ParseLlmProfileOptions): LlmProfileConfig {
  let gatewayOrigin: string;
  try {
    const derived = new URL(opts.gatewayUrl);
    gatewayOrigin = derived.origin;
    if (record.gatewayOrigin !== undefined) {
      if (typeof record.gatewayOrigin !== "string" || record.gatewayOrigin.length === 0) {
        llmConfigError("llm_gateway_origin_invalid");
      }
      const configured = new URL(record.gatewayOrigin);
      if (configured.username || configured.password) llmConfigError("llm_gateway_origin_invalid");
      if (configured.origin !== gatewayOrigin || configured.pathname !== "/" || configured.search || configured.hash) {
        llmConfigError("llm_gateway_origin_mismatch");
      }
    }
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("LLM_CONFIG_INVALID:")) throw error;
    llmConfigError("llm_gateway_origin_invalid");
  }

  let allowedPaths: readonly string[];
  if (record.allowedPaths === undefined) {
    allowedPaths = DEFAULT_ALLOWED_GATEWAY_PATHS;
  } else {
    if (
      !Array.isArray(record.allowedPaths) ||
      record.allowedPaths.length === 0 ||
      !record.allowedPaths.every((p) => typeof p === "string" && PATH_PATTERN.test(p) && !p.includes(".."))
    ) {
      llmConfigError("llm_allowed_paths_invalid");
    }
    if (new Set(record.allowedPaths).size !== record.allowedPaths.length) {
      llmConfigError("llm_allowed_paths_duplicate");
    }
    allowedPaths = Object.freeze([...(record.allowedPaths as string[])]);
  }

  let expectedSubject: string | undefined;
  if (record.expectedSubject !== undefined) {
    if (typeof record.expectedSubject !== "string" || record.expectedSubject.length === 0) {
      llmConfigError("llm_expected_subject_invalid");
    }
    expectedSubject = record.expectedSubject;
  }

  const aliases = parseAliasAuthorizations(record.aliases, opts.executorRole);

  return Object.freeze({
    scope: LLM_SCOPE,
    gatewayOrigin,
    allowedPaths,
    ...(expectedSubject === undefined ? {} : { expectedSubject }),
    aliases,
  });
}

function parseAliasAuthorizations(raw: unknown, executorRole: string): Readonly<Record<string, LlmAliasAuthorization>> {
  const aliases: Record<string, LlmAliasAuthorization> = Object.create(null);
  if (raw === undefined) return Object.freeze(aliases);
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) llmConfigError("llm_aliases_invalid");
  for (const [alias, rawAuthorization] of Object.entries(raw as Record<string, unknown>)) {
    if (!ALIAS_PATTERN.test(alias)) llmConfigError("llm_alias_name_invalid");
    if (
      rawAuthorization === null ||
      typeof rawAuthorization !== "object" ||
      Array.isArray(rawAuthorization)
    ) {
      llmConfigError("llm_alias_authorization_invalid");
    }
    const authorizationRecord = rawAuthorization as Record<string, unknown>;
    for (const key of Object.keys(authorizationRecord)) {
      if (key !== "requiredRoles" && key !== "forbiddenRoles") {
        llmConfigError("llm_alias_authorization_unknown_field");
      }
    }
    const required = new Set(nonEmptyRoleList(authorizationRecord.requiredRoles, "required_roles"));
    const forbidden = new Set(nonEmptyRoleList(authorizationRecord.forbiddenRoles, "forbidden_roles"));
    if (forbidden.has(executorRole)) llmConfigError("llm_forbids_executor_role");
    for (const role of required) {
      if (forbidden.has(role)) llmConfigError("llm_role_conflict");
    }
    aliases[alias] = Object.freeze({
      requiredRoles: Object.freeze([...required]),
      forbiddenRoles: Object.freeze([...forbidden]),
    });
  }
  return Object.freeze(aliases);
}

export function getLlmAliasAuthorization(
  llm: LlmProfileConfig,
  alias: string,
): LlmAliasAuthorization | undefined {
  if (typeof alias !== "string" || !ALIAS_PATTERN.test(alias)) return undefined;
  return Object.hasOwn(llm.aliases, alias) ? llm.aliases[alias] : undefined;
}

export interface LlmAliasAuthorizationResult {
  readonly ok: boolean;
  readonly alias?: string;
  readonly errors: string[];
}

export function authorizeLlmAlias(
  llm: LlmProfileConfig,
  alias: string,
  roles: readonly string[],
): LlmAliasAuthorizationResult {
  const authorization = getLlmAliasAuthorization(llm, alias);
  if (authorization === undefined) {
    return { ok: false, errors: ["ALIAS_NOT_CONFIGURED"] };
  }
  const roleList = Array.isArray(roles) ? roles : [];
  const errors = new Set<string>();
  for (const required of authorization.requiredRoles) {
    if (!roleList.includes(required)) errors.add("ROLE_MISSING");
  }
  for (const forbidden of authorization.forbiddenRoles) {
    if (roleList.includes(forbidden)) errors.add("ROLE_UNEXPECTED");
  }
  return { ok: errors.size === 0, alias, errors: [...errors] };
}

export interface LlmValidationContext {
  readonly identity: IdentityConfig;
  readonly llm: LlmProfileConfig;
  readonly expectedIssuer: string;
  readonly expectedClientId: string;
  readonly nowSeconds: number;
  readonly leewaySeconds?: number;
}

export interface LlmValidationResult {
  ok: boolean;
  subject?: string;
  jti?: string;
  audience?: string[];
  scope?: string;
  roles?: string[];
  expiresAt?: number;
  errors: string[];
}

export function validateLlmClaims(payload: Record<string, unknown>, ctx: LlmValidationContext): LlmValidationResult {
  const errors: string[] = [];
  const leeway = ctx.leewaySeconds ?? LLM_MAX_CLOCK_SKEW_SECONDS;

  if (payload.iss !== ctx.expectedIssuer) errors.push("ISS_MISMATCH");

  const subject = payload.sub;
  if (typeof subject !== "string" || subject.length === 0) errors.push("SUB_MISSING");
  else if (ctx.llm.expectedSubject !== undefined && subject !== ctx.llm.expectedSubject) {
    errors.push("SUB_MISMATCH");
  }

  if (payload.azp !== ctx.expectedClientId) errors.push("AZP_INVALID");

  const jti = payload.jti;
  if (typeof jti !== "string" || jti.length < 16 || jti.length > 128) errors.push("JTI_INVALID");

  const iat = payload.iat;
  const exp = payload.exp;
  const nbf = payload.nbf;
  if (typeof iat !== "number" || !Number.isInteger(iat) || iat < 0) errors.push("IAT_INVALID");
  if (typeof exp !== "number" || !Number.isInteger(exp) || exp < 0) errors.push("EXP_INVALID");
  if (nbf !== undefined && (typeof nbf !== "number" || !Number.isInteger(nbf) || nbf < 0)) {
    errors.push("NBF_INVALID");
  }
  if (typeof iat === "number" && typeof exp === "number") {
    if (exp <= iat) errors.push("EXP_NOT_AFTER_IAT");
    if (exp - iat > LLM_ACCESS_TOKEN_LIFETIME_MAX_SECONDS) errors.push("LIFETIME_EXCEEDS_CAP");
  }
  if (typeof nbf === "number" && typeof iat === "number" && nbf > iat + leeway) {
    errors.push("NBF_AFTER_IAT");
  }

  const aud = payload.aud;
  const audienceValid =
    (typeof aud === "string" && aud === ctx.identity.gatewayAudience) ||
    (Array.isArray(aud) && aud.length === 1 && aud[0] === ctx.identity.gatewayAudience);
  if (!audienceValid) errors.push("AUD_INVALID");

  if (payload.scope !== LLM_SCOPE) errors.push("SCOPE_INVALID");

  if (Object.hasOwn(payload, ctx.identity.claimNamespace) || "targets" in payload || "permissions" in payload || "service" in payload) {
    errors.push("MCP_CLAIM_PRESENT");
  }
  if (findForbiddenAgentClaims(payload).length > 0) errors.push("FORBIDDEN_CLAIM");

  const realmAccess = payload.realm_access;
  const roles =
    realmAccess !== null && typeof realmAccess === "object" && !Array.isArray(realmAccess)
      ? (realmAccess as Record<string, unknown>).roles
      : undefined;
  const rolesValid = Array.isArray(roles) && roles.every((r) => typeof r === "string");
  const roleList = rolesValid ? (roles as string[]) : [];
  if (!rolesValid || !roleList.includes(ctx.identity.executorRole)) errors.push("EXECUTOR_ROLE_MISSING");

  return {
    ok: errors.length === 0,
    subject: typeof subject === "string" ? subject : undefined,
    jti: typeof jti === "string" ? jti : undefined,
    audience: typeof aud === "string" ? [aud] : Array.isArray(aud) ? (aud as string[]) : undefined,
    scope: typeof payload.scope === "string" ? payload.scope : undefined,
    roles: roleList,
    expiresAt: typeof exp === "number" ? exp : undefined,
    errors,
  };
}

export function verifyLlmAccessToken(token: string, jwks: Jwks, ctx: LlmValidationContext): LlmValidationResult {
  const jwt = verifyJwt(token, {
    jwks,
    nowSeconds: ctx.nowSeconds,
    leewaySeconds: ctx.leewaySeconds ?? LLM_MAX_CLOCK_SKEW_SECONDS,
  });
  if (!jwt.ok || !jwt.payload) {
    return { ok: false, errors: jwt.errors.length ? jwt.errors : ["SIGNATURE_INVALID"] };
  }
  return validateLlmClaims(jwt.payload, ctx);
}

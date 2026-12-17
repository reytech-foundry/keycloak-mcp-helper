/**
 * Profile-A (agent-facing) claim validation.
 *
 * A valid profile-A token is the only token the helper acquires. It carries no
 * project, task, session, environment, OpenBao, mount, or secret-reference
 * claims: canonical context is resolved from the verified agentId+jti, never
 * from the JWT. All identity values come from the supplied IdentityConfig.
 */
import { verifyAgentAzp, isOpaqueAgentId } from "./azp.ts";
import type { IdentityConfig } from "./config.ts";
import { isExactProfileAAudience, profileAServiceAudience, type TargetName } from "./targetMap.ts";
import { verifyJwt, DEFAULT_LEEWAY_SECONDS, type Jwks } from "./jwt.ts";

export const ACCESS_TOKEN_LIFETIME_MAX_SECONDS = 120;
export const MAX_CLOCK_SKEW_SECONDS = 15;

/**
 * Any of these claim names (at any depth) makes an agent token invalid. Names
 * are compared after stripping `_` and `-` and lowercasing.
 */
export const FORBIDDEN_AGENT_CLAIM_NAMES: readonly string[] = Object.freeze([
  "project",
  "projectid",
  "task",
  "taskid",
  "session",
  "sessionid",
  "environment",
  "environmentid",
  "openbao",
  "openbaopath",
  "openbaopolicy",
  "vault",
  "mount",
  "mountpath",
  "secret",
  "secrets",
  "secretid",
  "secretref",
  "secretreference",
  "policy",
  "accessor",
  "namespace",
]);

const FORBIDDEN = new Set(FORBIDDEN_AGENT_CLAIM_NAMES);

function normalizeClaimName(name: string): string {
  return name.toLowerCase().replace(/[_-]/g, "");
}

/**
 * Return the offending claim paths (never values) if forbidden claims exist at
 * any depth. A depth-1 scan missed nested namespace-object claims.
 */
export function findForbiddenAgentClaims(payload: Record<string, unknown>): string[] {
  const hits: string[] = [];
  const seen = new WeakSet<object>();
  const inspect = (value: unknown, prefix: string): void => {
    if (value === null || typeof value !== "object") return;
    if (seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      value.forEach((item, index) => inspect(item, `${prefix}[${index}].`));
      return;
    }
    for (const key of Object.keys(value as Record<string, unknown>)) {
      if (FORBIDDEN.has(normalizeClaimName(key))) hits.push(`${prefix}${key}`);
      inspect((value as Record<string, unknown>)[key], `${prefix}${key}.`);
    }
  };
  inspect(payload, "");
  return hits;
}

export interface ProfileAContext {
  readonly identity: IdentityConfig;
  readonly expectedIssuer: string;
  readonly expectedAgentId: string;
  readonly nowSeconds: number;
  readonly leewaySeconds?: number;
  readonly expectedTarget?: TargetName;
  readonly requireExecutorRole?: boolean;
}

export interface ProfileAResult {
  ok: boolean;
  agentId?: string;
  jti?: string;
  audience?: string[];
  scope?: string;
  targets?: string[];
  permissions?: string[];
  /** Verified token expiry (epoch seconds); the only authoritative value. */
  expiresAt?: number;
  errors: string[];
}

/**
 * Full verification for a newly acquired profile-A access token. Signature and
 * temporal checks happen first; a token that fails either never reaches claim
 * checks. The raw token is accepted as an argument and never returned or
 * embedded in an error.
 */
export function verifyProfileAAccessToken(
  token: string,
  jwks: Jwks,
  ctx: ProfileAContext,
): ProfileAResult {
  const jwt = verifyJwt(token, {
    jwks,
    nowSeconds: ctx.nowSeconds,
    leewaySeconds: ctx.leewaySeconds ?? DEFAULT_LEEWAY_SECONDS,
  });
  if (!jwt.ok || !jwt.payload) {
    return { ok: false, errors: jwt.errors.length ? jwt.errors : ["SIGNATURE_INVALID"] };
  }
  return validateAgentClaims(jwt.payload, ctx);
}

/** Claim/audience/azp validation over an already signature-verified payload. */
export function validateAgentClaims(
  payload: Record<string, unknown>,
  ctx: ProfileAContext,
): ProfileAResult {
  const errors: string[] = [];
  const leeway = ctx.leewaySeconds ?? MAX_CLOCK_SKEW_SECONDS;
  const identity = ctx.identity;

  if (payload.iss !== ctx.expectedIssuer) errors.push("ISS_MISMATCH");
  if (typeof payload.sub !== "string" || payload.sub.length === 0) errors.push("SUB_MISSING");

  const jti = payload.jti;
  if (typeof jti !== "string" || jti.length < 16 || jti.length > 128) {
    errors.push("JTI_INVALID");
  }

  const iat = payload.iat;
  const nbf = payload.nbf;
  const exp = payload.exp;
  if (typeof iat !== "number" || !Number.isInteger(iat) || iat < 0) errors.push("IAT_INVALID");
  // `nbf` is optional in the revised Profile-A contract; validate it when present.
  if (nbf !== undefined && (typeof nbf !== "number" || !Number.isInteger(nbf) || nbf < 0)) {
    errors.push("NBF_INVALID");
  }
  if (typeof exp !== "number" || !Number.isInteger(exp) || exp < 0) errors.push("EXP_INVALID");

  const aud = payload.aud;
  if (!isExactProfileAAudience(aud, identity)) {
    errors.push("AUD_INVALID");
  }

  const namespaced = payload[identity.claimNamespace];
  const claimObj =
    namespaced !== null && typeof namespaced === "object" && !Array.isArray(namespaced)
      ? (namespaced as Record<string, unknown>)
      : undefined;
  if (!claimObj) errors.push("CLAIMS_NAMESPACE_MISSING");

  const forbidden = findForbiddenAgentClaims(payload);
  if (forbidden.length > 0) errors.push("FORBIDDEN_CLAIM");
  if (claimObj && claimObj.service !== undefined) errors.push("PROFILE_CONFUSION_SERVICE");

  const agentIdClaim = claimObj?.agent_id;
  const azp = verifyAgentAzp(payload.azp, agentIdClaim, identity);
  if (!azp.ok) errors.push(azp.reason ?? "AZP_INVALID");
  if (!isOpaqueAgentId(agentIdClaim)) errors.push("AGENT_ID_INVALID");
  if (agentIdClaim !== ctx.expectedAgentId) errors.push("AGENT_MISMATCH");

  const targetNames = identity.serviceTargets.map((t) => t.name);
  const targetByName = new Map(identity.serviceTargets.map((t) => [t.name, t]));

  const targets = claimObj?.targets;
  if (!Array.isArray(targets) || targets.length === 0) {
    errors.push("TARGETS_MISSING");
  } else if (!targets.every((t) => targetNames.includes(t as TargetName))) {
    errors.push("TARGETS_INVALID");
  }

  const permissions = claimObj?.permissions;
  if (permissions !== undefined && !Array.isArray(permissions)) {
    errors.push("PERMISSIONS_INVALID");
  } else if (Array.isArray(permissions)) {
    if (!permissions.every((p) => typeof p === "string" && p.length > 0)) {
      errors.push("PERMISSIONS_INVALID");
    } else if (Array.isArray(targets)) {
      const allowed = new Set<string>();
      for (const t of targets) {
        const def = targetByName.get(t as TargetName);
        if (def) for (const p of def.permissions) allowed.add(p);
      }
      if (!(permissions as string[]).every((p) => allowed.has(p))) {
        errors.push("PERMISSIONS_NOT_MAPPED");
      }
    }
  }

  const serviceAud = profileAServiceAudience(aud, identity);
  if (serviceAud !== undefined) {
    const matchingTarget = targetNames.find((t) => targetByName.get(t)?.serviceAudience === serviceAud);
    if (!matchingTarget || !Array.isArray(targets) || !targets.includes(matchingTarget)) {
      errors.push("TARGET_AUDIENCE_MISMATCH");
    }
    if (matchingTarget) {
      if (ctx.expectedTarget !== undefined && matchingTarget !== ctx.expectedTarget) {
        errors.push("TARGET_AUDIENCE_MISMATCH");
      }
      // Scope consistency is required, not conditional: a missing or
      // non-string scope must not silently skip the check.
      const expectedScope = targetByName.get(matchingTarget)?.scope;
      if (typeof payload.scope !== "string" || payload.scope !== expectedScope) {
        errors.push("SCOPE_MISMATCH");
      }
    }
  }

  const roles = (payload.realm_access as { roles?: unknown } | undefined)?.roles;
  const requireExecutor = ctx.requireExecutorRole ?? true;
  const executorRole = identity.executorRole;
  if (requireExecutor && (!Array.isArray(roles) || !roles.includes(executorRole))) {
    errors.push("EXECUTOR_ROLE_MISSING");
  }

  // Lifetime cap (common temporal errors were already checked by verifyJwt).
  if (typeof iat === "number" && typeof exp === "number" && exp - iat > ACCESS_TOKEN_LIFETIME_MAX_SECONDS) {
    errors.push("LIFETIME_EXCEEDS_CAP");
  }
  if (typeof nbf === "number" && typeof iat === "number" && nbf > iat + leeway) {
    errors.push("NBF_AFTER_IAT");
  }

  return {
    ok: errors.length === 0,
    agentId: typeof agentIdClaim === "string" ? agentIdClaim : undefined,
    jti: typeof jti === "string" ? jti : undefined,
    audience: Array.isArray(aud) ? (aud as string[]) : undefined,
    scope: typeof payload.scope === "string" ? payload.scope : undefined,
    targets: Array.isArray(targets) ? (targets as string[]) : undefined,
    permissions: Array.isArray(permissions) ? (permissions as string[]) : undefined,
    expiresAt: typeof exp === "number" ? exp : undefined,
    errors: errors.length ? errors : [],
  };
}

/** True when the only audience other than the gateway is a known service. */
export function singleExecutionAudience(aud: unknown, config: IdentityConfig): string | undefined {
  return profileAServiceAudience(aud, config);
}

/**
 * Confidential-client `private_key_jwt` client assertion.
 *
 * Contract (profile-A baseline §4.2):
 *   iss = sub = clientId
 *   aud = Keycloak token endpoint
 *   fresh jti per acquisition
 *   exp <= iat + 60 s
 *   RS256 only
 */
import { randomUUID } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { signJwt, verifyJwt, type Jwks } from "./jwt.ts";
import { SecretString, HelperError } from "./secrets.ts";

export const CLIENT_ASSERTION_MAX_TTL_SECONDS = 60;
export const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

export interface ClientAssertionBuildOptions {
  readonly clientId: string;
  readonly tokenEndpoint: string;
  readonly privateKey: KeyObject | string;
  readonly kid: string;
  readonly nowSeconds: number;
  readonly ttlSeconds?: number;
  readonly jtiFactory?: () => string;
}

export interface BuiltClientAssertion {
  readonly assertion: SecretString;
  readonly jti: string;
  readonly clientId: string;
  readonly audience: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

/** Rejects any assertion TTL outside (0, 60]. */
export function resolveAssertionTtl(ttlSeconds: number | undefined): number {
  const ttl = ttlSeconds ?? CLIENT_ASSERTION_MAX_TTL_SECONDS;
  if (!Number.isInteger(ttl) || ttl <= 0 || ttl > CLIENT_ASSERTION_MAX_TTL_SECONDS) {
    throw new HelperError(
      "ASSERTION_TTL_INVALID",
      `client assertion ttl must be an integer in 1..${CLIENT_ASSERTION_MAX_TTL_SECONDS}`,
    );
  }
  return ttl;
}

function requireTokenEndpoint(tokenEndpoint: string): string {
  let url: URL;
  try {
    url = new URL(tokenEndpoint);
  } catch {
    throw new HelperError("TOKEN_ENDPOINT_INVALID", "token endpoint must be an absolute URL");
  }
  if (url.protocol !== "https:") {
    throw new HelperError("TOKEN_ENDPOINT_INVALID", "token endpoint must use https");
  }
  return tokenEndpoint;
}

/**
 * Builds one-use assertions and enforces jti freshness within the process.
 * A new factory is expected per helper/session; the set is in-memory only.
 */
export class ClientAssertionFactory {
  readonly #clientId: string;
  readonly #tokenEndpoint: string;
  readonly #privateKey: KeyObject | string;
  readonly #kid: string;
  readonly #usedJtis = new Set<string>();

  constructor(config: {
    clientId: string;
    tokenEndpoint: string;
    privateKey: KeyObject | string;
    kid: string;
  }) {
    if (typeof config.clientId !== "string" || config.clientId.length === 0) {
      throw new HelperError("CLIENT_ID_INVALID", "client id is required");
    }
    if (typeof config.kid !== "string" || config.kid.length === 0) {
      throw new HelperError("KID_INVALID", "kid is required");
    }
    this.#clientId = config.clientId;
    this.#tokenEndpoint = requireTokenEndpoint(config.tokenEndpoint);
    this.#privateKey = config.privateKey;
    this.#kid = config.kid;
  }

  build(opts: { nowSeconds: number; ttlSeconds?: number; jtiFactory?: () => string }): BuiltClientAssertion {
    if (!Number.isInteger(opts.nowSeconds) || opts.nowSeconds < 0) {
      throw new HelperError("CLOCK_INVALID", "nowSeconds must be a non-negative integer");
    }
    const ttl = resolveAssertionTtl(opts.ttlSeconds);
    const jti = (opts.jtiFactory ?? (() => randomUUID()))();
    if (typeof jti !== "string" || jti.length < 16 || jti.length > 128) {
      throw new HelperError("ASSERTION_JTI_INVALID", "assertion jti must be 16-128 chars");
    }
    if (this.#usedJtis.has(jti)) {
      throw new HelperError("ASSERTION_JTI_REUSED", "client assertion jti must be fresh");
    }
    this.#usedJtis.add(jti);

    const claims: Record<string, unknown> = {
      iss: this.#clientId,
      sub: this.#clientId,
      aud: this.#tokenEndpoint,
      jti,
      iat: opts.nowSeconds,
      nbf: opts.nowSeconds,
      exp: opts.nowSeconds + ttl,
    };
    const encoded = signJwt(claims, { kid: this.#kid, privateKey: this.#privateKey });

    return {
      assertion: new SecretString(encoded),
      jti,
      clientId: this.#clientId,
      audience: this.#tokenEndpoint,
      issuedAt: opts.nowSeconds,
      expiresAt: opts.nowSeconds + ttl,
    };
  }
}

export interface ClientAssertionVerifyContext {
  readonly jwks: Jwks;
  readonly nowSeconds: number;
  readonly expectedClientId: string;
  readonly expectedAudience: string;
  readonly leewaySeconds?: number;
}

export interface ClientAssertionVerifyResult {
  ok: boolean;
  claims?: Record<string, unknown>;
  errors: string[];
}

/** Test-side verification of a built assertion (synthetic keys only). */
export function verifyClientAssertion(
  assertion: string,
  ctx: ClientAssertionVerifyContext,
): ClientAssertionVerifyResult {
  const verified = verifyJwt(assertion, {
    jwks: ctx.jwks,
    nowSeconds: ctx.nowSeconds,
    leewaySeconds: ctx.leewaySeconds ?? 15,
  });
  if (!verified.ok || !verified.payload) {
    return { ok: false, errors: verified.errors.length ? verified.errors : ["ASSERTION_INVALID"] };
  }
  const claims = verified.payload;
  const errors: string[] = [];
  if (claims.iss !== ctx.expectedClientId) errors.push("ASSERTION_ISS_MISMATCH");
  if (claims.sub !== ctx.expectedClientId) errors.push("ASSERTION_SUB_MISMATCH");
  if (claims.aud !== ctx.expectedAudience) errors.push("ASSERTION_AUD_MISMATCH");
  if (typeof claims.jti !== "string" || claims.jti.length < 16 || claims.jti.length > 128) {
    errors.push("ASSERTION_JTI_INVALID");
  }
  if (
    typeof claims.iat !== "number" ||
    typeof claims.nbf !== "number" ||
    typeof claims.exp !== "number" ||
    claims.exp <= claims.iat
  ) {
    errors.push("ASSERTION_TIME_INVALID");
  } else {
    if (claims.nbf !== claims.iat) errors.push("ASSERTION_NBF_INVALID");
    if (claims.exp - claims.iat > CLIENT_ASSERTION_MAX_TTL_SECONDS) {
      errors.push("ASSERTION_TTL_TOO_LONG");
    }
  }
  return { ok: errors.length === 0, claims, errors: errors.length ? errors : [] };
}

/**
 * Synthetic RS256 JWT signing and verification for offline tests.
 *
 * This is deliberately small and strict. It never contacts a JWKS endpoint and
 * never logs token material. Tests generate ephemeral RSA keys with node:crypto
 * and build an in-memory JWKS themselves.
 */
import { createPublicKey, createVerify, sign as signBytes, type KeyObject } from "node:crypto";

export interface Jwk extends Record<string, unknown> {
  kty: "RSA";
  kid: string;
  n: string;
  e: string;
  alg?: "RS256";
  use?: "sig";
}

export interface Jwks {
  keys: Jwk[];
}

const BASE64URL = /^[A-Za-z0-9_-]+$/;

export function base64urlEncode(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64urlDecode(segment: string): Buffer {
  if (typeof segment !== "string" || segment.length === 0 || !BASE64URL.test(segment)) {
    throw new JwtError("MALFORMED_JWT", "invalid base64url segment");
  }
  return Buffer.from(segment, "base64url");
}

export class JwtError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "JwtError";
    this.code = code;
  }
}

export interface SignOptions {
  readonly kid: string;
  readonly privateKey: KeyObject | string;
  readonly typ?: string;
}

/** Sign a compact RS256 JWS. Header algorithm is fixed to RS256. */
export function signJwt(payload: Record<string, unknown>, opts: SignOptions): string {
  const header = { alg: "RS256", typ: opts.typ ?? "JWT", kid: opts.kid };
  const encodedHeader = base64urlEncode(JSON.stringify(header));
  const encodedPayload = base64urlEncode(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = signBytes("RSA-SHA256", Buffer.from(signingInput, "ascii"), opts.privateKey);
  return `${signingInput}.${base64urlEncode(signature)}`;
}

/** Build a public-only JWKS from one or more private keys. */
export function jwksFromPrivateKeys(entries: ReadonlyArray<{ kid: string; privateKey: KeyObject | string }>): Jwks {
  return {
    keys: entries.map(({ kid, privateKey }) => {
      const jwk = createPublicKey(privateKey).export({ format: "jwk" }) as Record<string, unknown>;
      return {
        ...jwk,
        kty: "RSA",
        kid,
        alg: "RS256",
        use: "sig",
        n: String(jwk.n),
        e: String(jwk.e),
      } as Jwk;
    }),
  };
}

export interface DecodedJwt {
  readonly header: Record<string, unknown>;
  readonly payload: Record<string, unknown>;
  readonly signature: Buffer;
  readonly signingInput: string;
}

/** Decode without verifying. Used only to inspect untrusted input in tests. */
export function decodeJwtUnsafe(token: string): DecodedJwt {
  const parts = splitCompact(token);
  let header: unknown;
  let payload: unknown;
  try {
    header = JSON.parse(base64urlDecode(parts[0]).toString("utf8"));
    payload = JSON.parse(base64urlDecode(parts[1]).toString("utf8"));
  } catch {
    throw new JwtError("MALFORMED_JWT", "invalid JSON in JWT");
  }
  if (header === null || typeof header !== "object" || Array.isArray(header)) {
    throw new JwtError("MALFORMED_JWT", "JWT header must be an object");
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    throw new JwtError("MALFORMED_JWT", "JWT payload must be an object");
  }
  return {
    header: header as Record<string, unknown>,
    payload: payload as Record<string, unknown>,
    signature: base64urlDecode(parts[2]),
    signingInput: `${parts[0]}.${parts[1]}`,
  };
}

function splitCompact(token: unknown): [string, string, string] {
  if (typeof token !== "string") throw new JwtError("MALFORMED_JWT", "token must be a string");
  const parts = token.split(".");
  if (parts.length !== 3) throw new JwtError("MALFORMED_JWT", "token must have three segments");
  if (parts.some((p) => p.length === 0)) throw new JwtError("MALFORMED_JWT", "token has an empty segment");
  return [parts[0], parts[1], parts[2]];
}

export interface VerifyJwtOptions {
  readonly jwks: Jwks;
  readonly nowSeconds: number;
  readonly leewaySeconds?: number;
}

export interface VerifyJwtResult {
  ok: boolean;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
  errors: string[];
}

export const DEFAULT_LEEWAY_SECONDS = 15;

/**
 * Verify RS256 signature and temporal claims. Audience/azp/profile checks are
 * the profile validator's job. Errors are codes only; token material is never
 * included in an error object.
 */
export function verifyJwt(token: string, opts: VerifyJwtOptions): VerifyJwtResult {
  const errors: string[] = [];
  const leeway = opts.leewaySeconds ?? DEFAULT_LEEWAY_SECONDS;

  let decoded: DecodedJwt;
  try {
    decoded = decodeJwtUnsafe(token);
  } catch {
    return { ok: false, errors: ["MALFORMED_JWT"] };
  }

  const { header, payload, signature, signingInput } = decoded;

  if (header.alg !== "RS256") {
    // Explicitly covers "none", "HS256", and any algorithm confusion attempt.
    errors.push("ALG_NOT_ALLOWED");
  }
  if (typeof header.kid !== "string" || header.kid.length === 0) {
    errors.push("KID_MISSING");
  }

  const key = typeof header.kid === "string" ? opts.jwks.keys.find((k) => k.kid === header.kid) : undefined;
  if (!key) {
    errors.push("KID_UNKNOWN");
  } else if (key.alg !== undefined && key.alg !== "RS256") {
    errors.push("KEY_ALG_NOT_ALLOWED");
  } else if (errors.includes("ALG_NOT_ALLOWED")) {
    // Do not even attempt a signature check for a non-RS256 header.
  } else {
    try {
      const publicKey = createPublicKey({ key, format: "jwk" });
      const verifier = createVerify("RSA-SHA256");
      verifier.update(Buffer.from(signingInput, "ascii"));
      verifier.end();
      if (!verifier.verify(publicKey, signature)) errors.push("SIGNATURE_INVALID");
    } catch {
      errors.push("SIGNATURE_INVALID");
    }
  }

  const iat = payload.iat;
  const nbf = payload.nbf;
  const exp = payload.exp;
  const iatValid = typeof iat === "number" && Number.isInteger(iat) && iat >= 0;
  const nbfPresent = nbf !== undefined;
  const nbfValid = typeof nbf === "number" && Number.isInteger(nbf) && nbf >= 0;
  const expValid = typeof exp === "number" && Number.isInteger(exp) && exp >= 0;
  if (!iatValid) errors.push("IAT_INVALID");
  // `nbf` is optional in the revised Profile-A contract: stock Keycloak
  // 26.8.2 mints access tokens with iat/exp but no nbf. When present it is
  // validated with the same strict temporal rules.
  if (nbfPresent && !nbfValid) errors.push("NBF_INVALID");
  if (!expValid) errors.push("EXP_INVALID");
  if (iatValid && (iat as number) > opts.nowSeconds + leeway) {
    // A future issuance time would anchor renewal (and any other clock-derived
    // cache lifetime) ahead of the acquisition clock.
    errors.push("IAT_IN_FUTURE");
  }
  if (nbfValid) {
    const nbfValue = nbf as number;
    if (iatValid) {
      // Sanity: issuance must not post-date the token's own validity start.
      if ((iat as number) > nbfValue) errors.push("IAT_AFTER_NBF");
      if (nbfValue > (iat as number) + leeway) errors.push("NBF_AFTER_IAT");
    }
    if (nbfValue > opts.nowSeconds + leeway) errors.push("TOKEN_NOT_YET_VALID");
  }
  if (expValid) {
    const expValue = exp as number;
    if (expValue <= opts.nowSeconds - leeway) errors.push("TOKEN_EXPIRED");
    if (iatValid && expValue <= (iat as number)) errors.push("EXP_NOT_AFTER_IAT");
  }

  return {
    ok: errors.length === 0,
    header,
    payload,
    errors: errors.length ? errors : [],
  };
}

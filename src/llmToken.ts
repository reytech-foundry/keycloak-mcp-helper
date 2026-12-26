/**
 * Separate single-purpose LLM access-token client.
 *
 * Reuses the existing private_key_jwt assertion, JWKS validation, in-memory
 * secret wrapper, and sanitized errors. Tokens are minted with scope
 * `llm.infer`, validated against the LLM token profile, cached only in memory,
 * coalesced across concurrent requests, and renewed proactively after 60s.
 * No refresh token, disk write, or OpenCode auth-storage call is performed.
 */
import type { KeyObject } from "node:crypto";
import { ClientAssertionFactory, CLIENT_ASSERTION_TYPE } from "./clientAssertion.ts";
import type { IdentityConfig } from "./config.ts";
import type { Jwks } from "./jwt.ts";
import {
  LLM_ACCESS_TOKEN_LIFETIME_MAX_SECONDS,
  LLM_MAX_CLOCK_SKEW_SECONDS,
  LLM_SCOPE,
  verifyLlmAccessToken,
  type LlmProfileConfig,
  type LlmValidationResult,
} from "./llmProfile.ts";
import { HelperError, SecretString } from "./secrets.ts";

export const LLM_RENEW_AFTER_SECONDS = 60;
export const LLM_TOKEN_MAX_SECONDS = LLM_ACCESS_TOKEN_LIFETIME_MAX_SECONDS;

export interface LlmTokenFetchRequest {
  readonly url: string;
  readonly method: "POST";
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface LlmTokenFetchResponse {
  readonly status: number;
  readonly json?: unknown;
}

export type LlmTokenFetch = (request: LlmTokenFetchRequest) => Promise<LlmTokenFetchResponse>;

export interface LlmTokenClientConfig {
  readonly issuer: string;
  readonly tokenEndpoint: string;
  readonly clientId: string;
  readonly agentId: string;
  readonly kid: string;
  readonly privateKey: KeyObject | string;
  readonly jwks: Jwks;
  readonly identity: IdentityConfig;
  readonly llm: LlmProfileConfig;
  readonly fetch: LlmTokenFetch;
  readonly clock: () => number;
  readonly renewAfterSeconds?: number;
  readonly leewaySeconds?: number;
  readonly assertionTtlSeconds?: number;
  readonly jtiFactory?: () => string;
}

export interface LlmToken {
  readonly agentId: string;
  readonly clientId: string;
  readonly subject: string;
  readonly audience: readonly string[];
  readonly scope: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly jti: string;
  readonly roles: readonly string[];
  readonly token: SecretString;
  readonly tokenRef: string;
}

export class LlmIdentityError extends HelperError {
  readonly reasons: readonly string[];
  constructor(code: string, reasons: readonly string[] = []) {
    super(code, "identity-unavailable");
    this.name = "LlmIdentityError";
    this.reasons = [...reasons];
  }
}

interface CacheEntry {
  readonly token: LlmToken;
  readonly renewAt: number;
}

export class LlmTokenClient {
  readonly #c: LlmTokenClientConfig;
  readonly #assertions: ClientAssertionFactory;
  readonly #renewAfter: number;
  #cached?: CacheEntry;
  #inflight?: Promise<LlmToken>;

  constructor(config: LlmTokenClientConfig) {
    for (const [name, value] of [
      ["issuer", config.issuer],
      ["tokenEndpoint", config.tokenEndpoint],
      ["clientId", config.clientId],
      ["agentId", config.agentId],
      ["kid", config.kid],
    ] as const) {
      if (typeof value !== "string" || value.length === 0) {
        throw new LlmIdentityError("CONFIG_INVALID", [`${name}_missing`]);
      }
    }
    if (config.llm.scope !== LLM_SCOPE) {
      throw new LlmIdentityError("CONFIG_INVALID", ["llm_scope_invalid"]);
    }
    this.#c = config;
    this.#renewAfter = config.renewAfterSeconds ?? LLM_RENEW_AFTER_SECONDS;
    if (
      !Number.isInteger(this.#renewAfter) ||
      this.#renewAfter <= 0 ||
      this.#renewAfter >= LLM_TOKEN_MAX_SECONDS
    ) {
      throw new LlmIdentityError("CONFIG_INVALID", ["renewAfterSeconds_out_of_range"]);
    }
    this.#assertions = new ClientAssertionFactory({
      clientId: config.clientId,
      tokenEndpoint: config.tokenEndpoint,
      privateKey: config.privateKey,
      kid: config.kid,
    });
  }

  get cached(): boolean {
    return this.#cached !== undefined;
  }

  async getToken(): Promise<LlmToken> {
    const now = this.#now();
    const leeway = this.#c.leewaySeconds ?? LLM_MAX_CLOCK_SKEW_SECONDS;
    if (this.#cached) {
      if (now < this.#cached.renewAt && now < this.#cached.token.expiresAt - leeway) {
        return this.#cached.token;
      }
    }
    this.#inflight ??= this.#acquire(now).finally(() => {
      this.#inflight = undefined;
    });
    return this.#inflight;
  }

  clear(): void {
    this.#cached = undefined;
  }

  #now(): number {
    const n = this.#c.clock();
    if (!Number.isInteger(n) || n < 0) throw new LlmIdentityError("CLOCK_INVALID");
    return n;
  }

  async #acquire(now: number): Promise<LlmToken> {
    const assertion = this.#assertions.build({
      nowSeconds: now,
      ttlSeconds: this.#c.assertionTtlSeconds,
      jtiFactory: this.#c.jtiFactory,
    });
    const form = new URLSearchParams({
      grant_type: "client_credentials",
      scope: LLM_SCOPE,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: assertion.assertion.reveal(),
    });

    let response: LlmTokenFetchResponse;
    try {
      response = await this.#c.fetch({
        url: this.#c.tokenEndpoint,
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
    } catch (error) {
      if (
        error instanceof HelperError &&
        (error.code === "TOKEN_REDIRECT_REFUSED" || error.code === "TOKEN_REQUEST_FAILED")
      ) {
        throw new LlmIdentityError(error.code);
      }
      throw new LlmIdentityError("LLM_TOKEN_ACQUISITION_FAILED");
    }
    if (
      response.status !== 200 ||
      response.json === null ||
      typeof response.json !== "object" ||
      Array.isArray(response.json)
    ) {
      throw new LlmIdentityError("LLM_TOKEN_ACQUISITION_FAILED");
    }
    const body = response.json as Record<string, unknown>;
    if ("refresh_token" in body) {
      throw new LlmIdentityError("LLM_TOKEN_RESPONSE_INVALID", ["REFRESH_TOKEN_PRESENT"]);
    }
    const accessToken = body.access_token;
    if (typeof accessToken !== "string" || accessToken.length === 0) {
      throw new LlmIdentityError("LLM_TOKEN_RESPONSE_INVALID", ["ACCESS_TOKEN_MISSING"]);
    }
    if (body.token_type !== undefined) {
      if (typeof body.token_type !== "string" || body.token_type.toLowerCase() !== "bearer") {
        throw new LlmIdentityError("LLM_TOKEN_RESPONSE_INVALID", ["TOKEN_TYPE_INVALID"]);
      }
    }

    const verified: LlmValidationResult = verifyLlmAccessToken(accessToken, this.#c.jwks, {
      identity: this.#c.identity,
      llm: this.#c.llm,
      expectedIssuer: this.#c.issuer,
      expectedClientId: this.#c.clientId,
      nowSeconds: now,
      leewaySeconds: this.#c.leewaySeconds,
    });
    if (
      !verified.ok ||
      verified.jti === undefined ||
      verified.expiresAt === undefined ||
      verified.subject === undefined ||
      verified.scope !== LLM_SCOPE
    ) {
      throw new LlmIdentityError("LLM_TOKEN_VALIDATION_FAILED", verified.errors);
    }

    const expiresAt = verified.expiresAt;
    if (typeof body.expires_in === "number") {
      const skew = this.#c.leewaySeconds ?? LLM_MAX_CLOCK_SKEW_SECONDS;
      if (Math.abs(body.expires_in - (expiresAt - now)) > skew) {
        throw new LlmIdentityError("LLM_TOKEN_RESPONSE_INVALID", ["EXPIRES_IN_MISMATCH"]);
      }
    }

    const issuedAt = decodeIssuedAt(accessToken);
    const secret = new SecretString(accessToken);
    const token: LlmToken = Object.freeze({
      agentId: this.#c.agentId,
      clientId: this.#c.clientId,
      subject: verified.subject,
      audience: verified.audience ?? [this.#c.identity.gatewayAudience],
      scope: verified.scope,
      issuedAt,
      expiresAt,
      jti: verified.jti,
      roles: Object.freeze([...(verified.roles ?? [])]),
      token: secret,
      tokenRef: secret.keyedRef(this.#digestKey()),
    });
    // Renewal is anchored to the acquisition clock, never to the token iat.
    this.#cached = { token, renewAt: now + this.#renewAfter };
    return token;
  }

  #digestKey(): string {
    return `${this.#c.issuer}:${this.#c.clientId}:${this.#c.agentId}:${LLM_SCOPE}`;
  }
}

function decodeIssuedAt(token: string): number {
  const parts = token.split(".");
  if (parts.length !== 3) return 0;
  try {
    const parsed = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
    return typeof parsed.iat === "number" ? parsed.iat : 0;
  } catch {
    return 0;
  }
}

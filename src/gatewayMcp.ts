/**
 * Profile-A MCP transport for the sandboxed agent -> Agentgateway path.
 *
 * This is the stdio bridge substrate for the profile-A bridge. It is built only
 * from accepted-helper primitives:
 *   - ClientAssertionFactory (private_key_jwt, RS256, <=60 s)      clientAssertion.ts
 *   - verifyProfileAAccessToken (RS256, iss/aud/exp/azp, configured claims/role) profiles.ts
 *   - deriveTargetRequest (fixed target -> audience/scope/permissions) targetMap.ts
 *   - operator-supplied IdentityConfig passed explicitly, never a global default
 *   - executeWithBounded401Retry (exactly one first-401 retry)      retry.ts
 *   - SecretString / HelperError / toSanitizedProblem               secrets.ts
 *
 * The raw access token is held only in memory, inside a SecretString, and is
 * revealed at the one transport boundary that writes the Authorization header.
 * It is never written to disk, the environment, argv, or logs.
 */
import type { KeyObject } from "node:crypto";
import { createHash } from "node:crypto";
import { ClientAssertionFactory, CLIENT_ASSERTION_TYPE } from "./clientAssertion.ts";
import type { IdentityConfig } from "./config.ts";
import { verifyProfileAAccessToken, type ProfileAResult } from "./profiles.ts";
import { deriveTargetRequest, requiredPermissionFor, type TargetName } from "./targetMap.ts";
import {
  executeWithBounded401Retry,
  type RequestKind,
  type RetryRequest,
  type RetryResponse,
} from "./retry.ts";
import { HelperError, SecretString } from "./secrets.ts";
import type { Jwks } from "./jwt.ts";

export const RENEW_AFTER_SECONDS = 60;
export const BRIDGE_ACCESS_TOKEN_MAX_SECONDS = 120;

export interface TokenFetchRequest {
  readonly url: string;
  readonly method: "POST";
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface TokenFetchResponse {
  readonly status: number;
  readonly json?: unknown;
}

export type TokenFetch = (request: TokenFetchRequest) => Promise<TokenFetchResponse>;

export interface ProfileATokenClientConfig {
  readonly issuer: string;
  readonly tokenEndpoint: string;
  readonly clientId: string;
  readonly agentId: string;
  readonly kid: string;
  readonly privateKey: KeyObject | string;
  readonly jwks: Jwks;
  /** Operator-supplied identity profile used for every claim/audience check. */
  readonly identity: IdentityConfig;
  /** One fixed target name; audience and scope are derived from the map. */
  readonly target: TargetName;
  readonly fetch: TokenFetch;
  readonly clock: () => number;
  readonly renewAfterSeconds?: number;
  readonly leewaySeconds?: number;
  readonly assertionTtlSeconds?: number;
  readonly jtiFactory?: () => string;
}

export interface ProfileAToken {
  readonly agentId: string;
  readonly clientId: string;
  readonly target: TargetName;
  readonly audience: readonly string[];
  readonly scope: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly jti: string;
  readonly token: SecretString;
  readonly tokenRef: string;
}

export class BridgeIdentityError extends HelperError {
  readonly reasons: readonly string[];
  constructor(code: string, reasons: readonly string[] = []) {
    super(code, "identity-unavailable");
    this.name = "BridgeIdentityError";
    this.reasons = [...reasons];
  }
}

interface CacheEntry {
  readonly token: ProfileAToken;
  readonly renewAt: number;
}

export class ProfileATokenClient {
  readonly #c: ProfileATokenClientConfig;
  readonly #assertions: ClientAssertionFactory;
  readonly #renewAfter: number;
  #cached?: CacheEntry;
  #inflight?: Promise<ProfileAToken>;
  #forceInflight?: Promise<ProfileAToken>;

  constructor(config: ProfileATokenClientConfig) {
    for (const [name, value] of [
      ["issuer", config.issuer],
      ["tokenEndpoint", config.tokenEndpoint],
      ["clientId", config.clientId],
      ["agentId", config.agentId],
      ["kid", config.kid],
    ] as const) {
      if (typeof value !== "string" || value.length === 0) {
        throw new BridgeIdentityError("CONFIG_INVALID", [`${name}_missing`]);
      }
    }
    if (typeof config.target !== "string") {
      throw new BridgeIdentityError("CONFIG_INVALID", ["target_missing"]);
    }
    // Throws UNKNOWN_TARGET for anything outside the fixed map.
    deriveTargetRequest(config.target, config.identity);

    this.#c = config;
    this.#renewAfter = config.renewAfterSeconds ?? RENEW_AFTER_SECONDS;
    if (
      !Number.isInteger(this.#renewAfter) ||
      this.#renewAfter <= 0 ||
      this.#renewAfter >= BRIDGE_ACCESS_TOKEN_MAX_SECONDS
    ) {
      throw new BridgeIdentityError("CONFIG_INVALID", ["renewAfterSeconds_out_of_range"]);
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

  async getToken(options: { forceRefresh?: boolean } = {}): Promise<ProfileAToken> {
    const now = this.#now();
    const leeway = this.#c.leewaySeconds ?? 15;
    if (!options.forceRefresh && this.#cached) {
      if (now < this.#cached.renewAt && now < this.#cached.token.expiresAt - leeway) {
        return this.#cached.token;
      }
    }
    // A forced refresh coalesces only with another forced refresh; joining a
    // normal acquisition could hand back the very token the caller must
    // replace, so a bounded 401 retry would not be provably fresh.
    if (options.forceRefresh) {
      this.#forceInflight ??= this.#acquire(now).finally(() => {
        this.#forceInflight = undefined;
      });
      return this.#forceInflight;
    }
    this.#inflight ??= this.#acquire(now).finally(() => {
      this.#inflight = undefined;
    });
    return this.#inflight;
  }

  /** Resolve a token reference to the cached token, or fail closed. */
  resolve(tokenRef: string): ProfileAToken {
    if (this.#cached && this.#cached.token.tokenRef === tokenRef) return this.#cached.token;
    throw new BridgeIdentityError("TOKEN_REF_UNKNOWN");
  }

  clear(): void {
    this.#cached = undefined;
  }

  #now(): number {
    const n = this.#c.clock();
    if (!Number.isInteger(n) || n < 0) throw new BridgeIdentityError("CLOCK_INVALID");
    return n;
  }

  async #acquire(now: number): Promise<ProfileAToken> {
    const targetRequest = deriveTargetRequest(this.#c.target, this.#c.identity);
    const assertion = this.#assertions.build({
      nowSeconds: now,
      ttlSeconds: this.#c.assertionTtlSeconds,
      jtiFactory: this.#c.jtiFactory,
    });
    const form = new URLSearchParams({
      grant_type: "client_credentials",
      scope: targetRequest.scope,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: assertion.assertion.reveal(),
    });

    let response: TokenFetchResponse;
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
        throw new BridgeIdentityError(error.code);
      }
      throw new BridgeIdentityError("TOKEN_ACQUISITION_FAILED");
    }
    if (response.status !== 200 || response.json === null || typeof response.json !== "object" || Array.isArray(response.json)) {
      throw new BridgeIdentityError("TOKEN_ACQUISITION_FAILED");
    }
    const body = response.json as Record<string, unknown>;
    if ("refresh_token" in body) {
      throw new BridgeIdentityError("TOKEN_RESPONSE_INVALID", ["REFRESH_TOKEN_PRESENT"]);
    }
    const accessToken = body.access_token;
    if (typeof accessToken !== "string" || accessToken.length === 0) {
      throw new BridgeIdentityError("TOKEN_RESPONSE_INVALID", ["ACCESS_TOKEN_MISSING"]);
    }
    if (body.token_type !== undefined) {
      if (typeof body.token_type !== "string" || body.token_type.toLowerCase() !== "bearer") {
        throw new BridgeIdentityError("TOKEN_RESPONSE_INVALID", ["TOKEN_TYPE_INVALID"]);
      }
    }

    const verified: ProfileAResult = verifyProfileAAccessToken(accessToken, this.#c.jwks, {
      identity: this.#c.identity,
      expectedIssuer: this.#c.issuer,
      expectedAgentId: this.#c.agentId,
      nowSeconds: now,
      leewaySeconds: this.#c.leewaySeconds,
      expectedTarget: this.#c.target,
    });
    if (!verified.ok || verified.jti === undefined || verified.expiresAt === undefined || typeof verified.scope !== "string") {
      throw new BridgeIdentityError("TOKEN_VALIDATION_FAILED", verified.errors);
    }

    const expiresAt = verified.expiresAt;
    if (typeof body.expires_in === "number") {
      const skew = this.#c.leewaySeconds ?? 15;
      if (Math.abs(body.expires_in - (expiresAt - now)) > skew) {
        throw new BridgeIdentityError("TOKEN_RESPONSE_INVALID", ["EXPIRES_IN_MISMATCH"]);
      }
    }

    const issuedAt = decodeIssuedAt(accessToken);
    const secret = new SecretString(accessToken);
    const token: ProfileAToken = Object.freeze({
      agentId: this.#c.agentId,
      clientId: this.#c.clientId,
      target: this.#c.target,
      audience: verified.audience ?? [targetRequest.audiences[0], targetRequest.audiences[1]],
      scope: verified.scope,
      issuedAt,
      expiresAt,
      jti: verified.jti,
      token: secret,
      tokenRef: secret.keyedRef(this.#digestKey()),
    });
    // Renewal is anchored to the acquisition clock, never to the token iat.
    this.#cached = { token, renewAt: now + this.#renewAfter };
    return token;
  }

  #digestKey(): string {
    return `${this.#c.issuer}:${this.#c.clientId}:${this.#c.agentId}:${this.#c.target}`;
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

export interface GatewayFetchResponse {
  readonly status: number;
  readonly headers: { get(name: string): string | null };
  text(): Promise<string>;
}

export type GatewayFetch = (
  url: string,
  init: { method: "POST"; headers: Record<string, string>; body: string },
) => Promise<GatewayFetchResponse>;

export interface ProfileAGatewayMcpConfig {
  readonly url: string;
  readonly tokens: ProfileATokenClient;
  readonly identity: IdentityConfig;
  readonly fetch: GatewayFetch;
  readonly readOnlyTools?: readonly string[];
}

export interface McpForwardResult {
  readonly status: number;
  readonly body: string;
  readonly attempts: number;
  readonly retried: boolean;
  readonly reacquired: boolean;
  readonly retryBlockedReason?: string;
}

const READ_METHODS = new Set([
  "initialize",
  "ping",
  "tools/list",
  "resources/list",
  "resources/templates/list",
  "prompts/list",
]);

function requestKind(
  payload: Record<string, unknown>,
  target: TargetName,
  readOnlyTools: ReadonlySet<string>,
  identity: IdentityConfig,
): RequestKind {
  const method = typeof payload.method === "string" ? payload.method : "";
  if (method.startsWith("notifications/")) return "stream";
  if (READ_METHODS.has(method)) return "read";
  if (method !== "tools/call") return "mutation";
  const params = payload.params;
  const name =
    params !== null && typeof params === "object" && !Array.isArray(params)
      ? (params as Record<string, unknown>).name
      : undefined;
  if (typeof name !== "string") return "mutation";
  if (readOnlyTools.has(name)) return "read";
  // Replay safety is derived from the fixed tool->permission map, not from a
  // caller-supplied flag. A `.read` permission is the only replayed class;
  // create/destroy/cancel/write/start/stop/publish are mutations.
  const permission = requiredPermissionFor(target, name, identity);
  return permission !== undefined && permission.endsWith(".read") ? "read" : "mutation";
}

/**
 * Transport that attaches a freshly minted Profile-A token to every gateway
 * request and performs at most one bounded 401 retry for a replay-safe read.
 */
export class ProfileAGatewayMcpClient {
  readonly #c: ProfileAGatewayMcpConfig;
  #transportSession?: string;
  #protocolVersion?: string;

  constructor(config: ProfileAGatewayMcpConfig) {
    this.#c = config;
  }

  get sessionId(): string | undefined {
    return this.#transportSession;
  }

  async forward(payload: Record<string, unknown>): Promise<McpForwardResult> {
    const body = JSON.stringify(payload);
    const token0 = await this.#c.tokens.getToken();
    const kind = requestKind(payload, token0.target, new Set(this.#c.readOnlyTools ?? []), this.#c.identity);
    const request: RetryRequest = {
      kind,
      canonicalBodyHash: createHash("sha256").update(body).digest("hex"),
      requestId: String(payload.id ?? ""),
      replayableBufferedBody: true,
    };
    const outcome = await executeWithBounded401Retry(
      request,
      token0.tokenRef,
      (ctx): Promise<RetryResponse<string>> => {
        const token = ctx.attempt === 0 ? token0 : this.#c.tokens.resolve(ctx.tokenRef);
        return this.#send(body, token.token);
      },
      async () => {
        const refreshed = await this.#c.tokens.getToken({ forceRefresh: true });
        return { tokenRef: refreshed.tokenRef };
      },
    );
    return {
      status: outcome.final.status,
      body: outcome.final.body ?? "",
      attempts: outcome.attempts,
      retried: outcome.retried,
      reacquired: outcome.reacquired,
      retryBlockedReason: outcome.retryBlockedReason,
    };
  }

  async #send(body: string, token: SecretString): Promise<RetryResponse<string>> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${token.reveal()}`,
    };
    if (this.#transportSession !== undefined) headers["mcp-session-id"] = this.#transportSession;
    if (this.#protocolVersion !== undefined) headers["mcp-protocol-version"] = this.#protocolVersion;
    const response = await this.#c.fetch(this.#c.url, { method: "POST", headers, body });
    const session = response.headers.get("mcp-session-id");
    if (session) this.#transportSession = session;
    try {
      const parsed = JSON.parse(body) as Record<string, unknown>;
      if (parsed.method === "initialize") {
        const params = parsed.params;
        if (params !== null && typeof params === "object" && !Array.isArray(params)) {
          const version = (params as Record<string, unknown>).protocolVersion;
          if (typeof version === "string") this.#protocolVersion = version;
        }
      }
    } catch {
      // body was already validated as JSON by the caller; ignore here.
    }
    return { status: response.status, body: await response.text() };
  }
}

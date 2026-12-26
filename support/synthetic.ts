/**
 * Synthetic fixtures for the offline helper tests.
 *
 * Ephemeral RSA keys are generated in memory at test time. Nothing here
 * contacts a network, reads a host file, or uses a real credential.
 */
import { generateKeyPairSync, randomUUID, type KeyObject } from "node:crypto";
import { jwksFromPrivateKeys, signJwt, type Jwks } from "../src/jwt.ts";
import { parseIdentityConfig } from "../src/config.ts";
import exampleIdentity from "../examples/identity.example.json" with { type: "json" };

export const TEST_IDENTITY = parseIdentityConfig(exampleIdentity);
export const ISSUER = "https://keycloak.example.com/realms/example";
export const TOKEN_ENDPOINT = `${ISSUER}/protocol/openid-connect/token`;
export const AGENT_ID = "alpha7";
export const OTHER_AGENT_ID = "beta7";
export const CLIENT_ID = `${TEST_IDENTITY.clientIdPrefix}${AGENT_ID}`;
export const OTHER_CLIENT_ID = `${TEST_IDENTITY.clientIdPrefix}${OTHER_AGENT_ID}`;
export const DIGEST_KEY = "synthetic-digest-key-not-a-secret";

export interface SyntheticKey {
  readonly kid: string;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
}

function makeKey(kid: string): SyntheticKey {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return { kid, privateKey, publicKey };
}

export const PRIMARY_KID = "synthetic-kid-1";
export const ROTATED_KID = "synthetic-kid-2";

let primary: SyntheticKey | undefined;
let rotated: SyntheticKey | undefined;

export function primaryKey(): SyntheticKey {
  primary ??= makeKey(PRIMARY_KID);
  return primary;
}

export function rotatedKey(): SyntheticKey {
  rotated ??= makeKey(ROTATED_KID);
  return rotated;
}

export function jwksOf(...keys: SyntheticKey[]): Jwks {
  return jwksFromPrivateKeys(keys.map((k) => ({ kid: k.kid, privateKey: k.privateKey })));
}

export function defaultJwks(): Jwks {
  return jwksOf(primaryKey(), rotatedKey());
}

export interface FakeClock {
  now(): number;
  advance(seconds: number): number;
  set(seconds: number): void;
}

export function fakeClock(start = 1_800_000_000): FakeClock {
  let current = start;
  return {
    now: () => current,
    advance(seconds: number) {
      current += seconds;
      return current;
    },
    set(seconds: number) {
      current = seconds;
    },
  };
}

export interface MintOptions {
  readonly agentId?: string;
  readonly target?: string;
  readonly now?: number;
  readonly lifetime?: number;
  readonly issuer?: string;
  readonly audience?: readonly string[];
  readonly azp?: string;
  readonly jti?: string;
  readonly scope?: string | null;
  readonly roles?: readonly string[] | null;
  readonly namespace?: Record<string, unknown> | null;
  readonly extraClaims?: Record<string, unknown>;
  readonly key?: SyntheticKey;
}

export interface MintedToken {
  readonly token: string;
  readonly claims: Record<string, unknown>;
  readonly jti: string;
}

export function mintAgentToken(opts: MintOptions = {}): MintedToken {
  const identity = TEST_IDENTITY;
  const agentId = opts.agentId ?? AGENT_ID;
  const target = opts.target ?? "docs";
  const now = opts.now ?? 1_800_000_000;
  const lifetime = opts.lifetime ?? 120;
  const jti = opts.jti ?? `jti-synthetic-${randomUUID()}`;
  const key = opts.key ?? primaryKey();
  const targetDef = identity.serviceTargets.find((t) => t.name === target);
  if (!targetDef) throw new Error(`unknown test target ${target}`);

  const defaultNamespace = {
    agent_id: agentId,
    targets: [target],
    permissions: [...targetDef.permissions],
  };

  const claims: Record<string, unknown> = {
    iss: opts.issuer ?? ISSUER,
    sub: `service-account-${agentId}`,
    aud: opts.audience ? [...opts.audience] : [identity.gatewayAudience, targetDef.serviceAudience],
    azp: opts.azp ?? `${identity.clientIdPrefix}${agentId}`,
    jti,
    iat: now,
    nbf: now,
    exp: now + lifetime,
    ...(opts.scope === null ? {} : { scope: opts.scope ?? targetDef.scope }),
    ...(opts.roles === null ? {} : { realm_access: { roles: opts.roles ?? [identity.executorRole] } }),
    ...(opts.namespace === null
      ? {}
      : { [identity.claimNamespace]: { ...defaultNamespace, ...opts.namespace } }),
    ...(opts.extraClaims ?? {}),
  };

  return {
    token: signJwt(claims, { kid: key.kid, privateKey: key.privateKey }),
    claims,
    jti,
  };
}

export interface FakeTokenEndpoint {
  readonly fetch: (request: {
    url: string;
    method: "POST";
    headers: Readonly<Record<string, string>>;
    body: string;
  }) => Promise<{ status: number; json?: unknown }>;
  readonly calls: Array<{ body: string; params: URLSearchParams }>;
}

export function tokenEndpoint(
  mint: (call: { index: number; params: URLSearchParams }) => {
    status?: number;
    token?: string;
    json?: unknown;
  },
): FakeTokenEndpoint {
  const calls: Array<{ body: string; params: URLSearchParams }> = [];
  return {
    calls,
    async fetch(request) {
      const params = new URLSearchParams(request.body);
      calls.push({ body: request.body, params });
      const index = calls.length - 1;
      const result = mint({ index, params });
      if (result.json !== undefined) {
        return { status: result.status ?? 200, json: result.json };
      }
      if (result.token !== undefined) {
        return {
          status: result.status ?? 200,
          json: { access_token: result.token, token_type: "Bearer", expires_in: 120 },
        };
      }
      return { status: result.status ?? 200, json: {} };
    },
  };
}

export interface MintLlmOptions {
  readonly agentId?: string;
  readonly now?: number;
  readonly lifetime?: number;
  readonly issuer?: string;
  readonly audience?: readonly string[] | string;
  readonly azp?: string;
  readonly subject?: string | null;
  readonly jti?: string | null;
  readonly scope?: string | null;
  readonly roles?: readonly string[] | null;
  readonly extraClaims?: Record<string, unknown>;
  readonly omitClaims?: readonly string[];
  readonly key?: SyntheticKey;
}

export function mintAgentgatewayLlmToken(opts: MintLlmOptions = {}): MintedToken {
  const identity = TEST_IDENTITY;
  const agentId = opts.agentId ?? AGENT_ID;
  const now = opts.now ?? 1_800_000_000;
  const lifetime = opts.lifetime ?? 120;
  const jti = opts.jti === undefined ? `jti-llm-synthetic-${randomUUID()}` : opts.jti;
  const subject = opts.subject === undefined ? `service-account-${agentId}` : opts.subject;
  const key = opts.key ?? primaryKey();
  const audience = opts.audience === undefined
    ? [identity.gatewayAudience]
    : typeof opts.audience === "string"
      ? opts.audience
      : [...opts.audience];
  const claims: Record<string, unknown> = {
    iss: opts.issuer ?? ISSUER,
    aud: audience,
    azp: opts.azp ?? `${identity.clientIdPrefix}${agentId}`,
    iat: now,
    exp: now + lifetime,
    ...(jti === null ? {} : { jti }),
    ...(subject === null ? {} : { sub: subject }),
    ...(opts.scope === null ? {} : { scope: opts.scope ?? "llm.infer" }),
    ...(opts.roles === null
      ? {}
      : { realm_access: { roles: opts.roles ?? [identity.executorRole] } }),
    ...(opts.extraClaims ?? {}),
  };
  for (const claim of opts.omitClaims ?? []) delete claims[claim];
  return {
    token: signJwt(claims, { kid: key.kid, privateKey: key.privateKey }),
    claims,
    jti: jti ?? "",
  };
}

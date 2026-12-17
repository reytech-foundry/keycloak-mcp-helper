/**
 * Exactly one bounded first-401 retry (profile-A contract §4.3).
 *
 * Retry is allowed only for a read/idempotent operation with a replayable
 * buffered body. A mutation additionally needs the same idempotency key, the
 * same canonical body hash, the same request/JSON-RPC id, and a contract that
 * guarantees replay returns the original result. Streams, non-replayable
 * bodies, a second 401, a 403, and Paperclip/OpenBao denials never retry.
 */

export type RequestKind = "read" | "idempotent-mutation" | "mutation" | "stream";

export interface RetryRequest {
  readonly kind: RequestKind;
  readonly idempotencyKey?: string;
  readonly canonicalBodyHash: string;
  readonly requestId: string;
  readonly contractGuaranteesReplay?: boolean;
  readonly replayableBufferedBody: boolean;
}

export interface RetryFingerprint {
  readonly idempotencyKey?: string;
  readonly canonicalBodyHash: string;
  readonly requestId: string;
}

export interface RetryResponse<T> {
  readonly status: number;
  /** Set when a denial came from Paperclip/OpenBao rather than transport auth. */
  readonly deniedBy?: "paperclip" | "openbao";
  readonly body?: T;
}

export interface RetryDecision {
  readonly retry: boolean;
  readonly reason: string;
}

export function requestFingerprint(request: RetryRequest): RetryFingerprint {
  return Object.freeze({
    idempotencyKey: request.idempotencyKey,
    canonicalBodyHash: request.canonicalBodyHash,
    requestId: request.requestId,
  });
}

/**
 * Decide whether a response may trigger the single retry. `attemptIndex` is
 * zero-based; only attempt 0 can initiate a retry.
 */
export function classify401Retry(
  request: RetryRequest,
  attemptIndex: number,
  response: { status: number; deniedBy?: "paperclip" | "openbao" },
): RetryDecision {
  if (response.deniedBy === "paperclip") return { retry: false, reason: "PAPERCLIP_DENY" };
  if (response.deniedBy === "openbao") return { retry: false, reason: "OPENBAO_DENY" };
  if (response.status === 403) return { retry: false, reason: "FORBIDDEN_STATUS" };
  if (response.status !== 401) return { retry: false, reason: "NOT_A_401" };
  if (attemptIndex >= 1) return { retry: false, reason: "SECOND_401" };
  if (request.kind === "stream") return { retry: false, reason: "STREAM_NOT_REPLAYABLE" };
  if (!request.replayableBufferedBody) return { retry: false, reason: "BODY_NOT_REPLAYABLE" };

  if (request.kind === "read") return { retry: true, reason: "READ_RETRY" };

  if (request.kind === "idempotent-mutation") {
    if (typeof request.idempotencyKey !== "string" || request.idempotencyKey.length === 0) {
      return { retry: false, reason: "IDEMPOTENCY_KEY_MISSING" };
    }
    if (request.contractGuaranteesReplay !== true) {
      return { retry: false, reason: "REPLAY_NOT_CONTRACTUAL" };
    }
    return { retry: true, reason: "IDEMPOTENT_MUTATION_RETRY" };
  }

  return { retry: false, reason: "MUTATION_NOT_REPLAYABLE" };
}

export interface RetryContext {
  readonly attempt: 0 | 1;
  readonly fingerprint: RetryFingerprint;
  /** The token reference the resend must actually use. */
  readonly tokenRef: string;
}

export interface RetryOutcome<T> {
  readonly attempts: number;
  readonly retried: boolean;
  readonly reacquired: boolean;
  readonly retryBlockedReason?: string;
  readonly final: RetryResponse<T>;
}

export class RetryInvariantError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.name = "RetryInvariantError";
    this.code = code;
  }
}

/**
 * Execute a request with at most one 401-triggered retry. The caller supplies
 * the attempt-0 token reference. `reacquireAndRebind` must perform a fresh
 * acquisition and a new token reference, never replay the old token: the retry is
 * only sent when the returned reference is different. A no-op reacquire returns
 * the first 401 unchanged. The fingerprint is re-asserted before the retry so a
 * mutation can never silently change its idempotency key, body, or request id.
 */
export async function executeWithBounded401Retry<T>(
  request: RetryRequest,
  attempt0TokenRef: string,
  send: (ctx: RetryContext) => Promise<RetryResponse<T>>,
  reacquireAndRebind: () => Promise<{ readonly tokenRef: string }>,
): Promise<RetryOutcome<T>> {
  if (typeof attempt0TokenRef !== "string" || attempt0TokenRef.length === 0) {
    throw new RetryInvariantError("TOKEN_REF_MISSING");
  }
  const original = requestFingerprint(request);
  const first = await send({ attempt: 0, fingerprint: original, tokenRef: attempt0TokenRef });
  const decision = classify401Retry(request, 0, first);
  if (!decision.retry) {
    return {
      attempts: 1,
      retried: false,
      reacquired: false,
      retryBlockedReason: decision.retry ? undefined : decision.reason,
      final: first,
    };
  }

  let nextTokenRef: string;
  try {
    const reacquiredToken = await reacquireAndRebind();
    nextTokenRef = reacquiredToken.tokenRef;
  } catch {
    return {
      attempts: 1,
      retried: false,
      reacquired: false,
      retryBlockedReason: "REACQUISITION_FAILED",
      final: first,
    };
  }

  // A "refresh" that returns the same token did not rebind anything; resending
  // would just replay the rejected credential.
  if (typeof nextTokenRef !== "string" || nextTokenRef.length === 0 || nextTokenRef === attempt0TokenRef) {
    return {
      attempts: 1,
      retried: false,
      reacquired: false,
      retryBlockedReason: "TOKEN_NOT_REFRESHED",
      final: first,
    };
  }

  const retryFingerprint = requestFingerprint(request);
  assertSameFingerprint(original, retryFingerprint);

  const second = await send({ attempt: 1, fingerprint: retryFingerprint, tokenRef: nextTokenRef });
  return {
    attempts: 2,
    retried: true,
    reacquired: true,
    final: second,
  };
}

export function assertSameFingerprint(a: RetryFingerprint, b: RetryFingerprint): void {
  if (
    a.idempotencyKey !== b.idempotencyKey ||
    a.canonicalBodyHash !== b.canonicalBodyHash ||
    a.requestId !== b.requestId
  ) {
    throw new RetryInvariantError("RETRY_REQUEST_CHANGED");
  }
}

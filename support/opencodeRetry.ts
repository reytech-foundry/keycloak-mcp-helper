/**
 * Test-side classification mirroring the two pinned retry layers:
 * - OpenCode 1.18.34 SessionRetry.retryable (aec0b9a6d889.../packages/opencode/src/session/retry.ts)
 * - AI SDK 6.0.168 retryWithExponentialBackoffRespectingRetryHeaders (only APICallError.isRetryable === true)
 *
 * Used only to prove the plugin's normalized failures cannot trigger a replay.
 */

export const OPENCODE_RETRY_MAX_RETRIES = 5;

const RETRYABLE_MESSAGE_PATTERNS = [
  /429|500|502|503|504|524/i,
  /rate increased too quickly|rate limit|rate-limit|rate_limit|too many requests/i,
  /overloaded|service unavailable|service_unavailable|service-unavailable|internal error|internal_error|internal server error|server error|server_error|server-error|provider returned error|provider_returned_error|provider-returned-error/i,
  /terminated|fetch failed|failed to fetch|network[-_\s]error|upstream connect|connection error|connection refused|connection lost|socket connection was closed|socket hang up|reset before headers|getaddrinfo|enotfound|eai_again|econnrefused|econnreset|etimedout/i,
  /^timeout$|\b(?:request|response|connection|network|stream|read) (?:timeout|timed out|time out)\b/i,
  /try your request again|retry your request|resource exhausted|resource_exhausted/i,
  /\btry again (?:later|in\b)|\b(?:currently|temporarily) at capacity\b/i,
];

function matchesRetryableMessage(value: unknown): boolean {
  return typeof value === "string" && RETRYABLE_MESSAGE_PATTERNS.some((pattern) => pattern.test(value));
}

export interface OpenCodeApiError {
  readonly name: "APIError";
  readonly data: {
    readonly message: string;
    readonly statusCode?: number;
    readonly isRetryable: boolean;
    readonly responseBody?: string;
    readonly responseHeaders?: Record<string, string>;
  };
}

export interface OpenCodeUnknownError {
  readonly name: "UnknownError";
  readonly data: { readonly message: string };
}

export type OpenCodeError = OpenCodeApiError | OpenCodeUnknownError;

export function opencodeRetryable(error: OpenCodeError, provider: string): { message: string } | undefined {
  void provider;
  if (error.name === "APIError") {
    const status = error.data.statusCode;
    if (
      !error.data.isRetryable &&
      !(status !== undefined && status >= 500) &&
      !matchesRetryableMessage(error.data.message) &&
      !matchesRetryableMessage(error.data.responseBody)
    ) {
      return undefined;
    }
    return { message: error.data.message };
  }
  if ("message" in error.data && typeof error.data.message !== "string") return undefined;
  const message = error.data.message;
  if (matchesRetryableMessage(message)) return { message };
  return undefined;
}

export interface AiSdkLikeApiCallError {
  readonly marker: "AI_APICallError";
  readonly isRetryable: boolean;
  readonly statusCode?: number;
  readonly message: string;
  readonly responseBody?: string;
  readonly responseHeaders: Record<string, string>;
}

export function aiSdkRetryable(error: unknown): boolean {
  const candidate = error as Partial<AiSdkLikeApiCallError> | null;
  return (
    candidate !== null &&
    typeof candidate === "object" &&
    candidate.marker === "AI_APICallError" &&
    candidate.isRetryable === true
  );
}

export function normalizeHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of headers.entries()) out[key.toLowerCase()] = value;
  return out;
}

export function apiCallErrorFromResponse(
  statusCode: number,
  statusText: string,
  headers: Headers,
  bodyText: string,
): AiSdkLikeApiCallError {
  let message = statusText;
  try {
    const parsed = JSON.parse(bodyText) as { error?: { message?: unknown } };
    if (typeof parsed?.error?.message === "string") message = parsed.error.message;
  } catch {
    // retain status text
  }
  return {
    marker: "AI_APICallError",
    isRetryable: statusCode === 408 || statusCode === 409 || statusCode === 429 || statusCode >= 500,
    statusCode,
    message,
    responseBody: bodyText,
    responseHeaders: normalizeHeaders(headers),
  };
}

export function opencodeErrorFromApiCall(error: AiSdkLikeApiCallError): OpenCodeApiError {
  return {
    name: "APIError",
    data: {
      message: error.message,
      statusCode: error.statusCode,
      isRetryable: error.isRetryable,
      responseBody: error.responseBody,
      responseHeaders: error.responseHeaders,
    },
  };
}

export function opencodeErrorFromThrown(error: unknown): OpenCodeError {
  return {
    name: "UnknownError",
    data: { message: error instanceof Error ? error.message : String(error) },
  };
}

export async function runAiSdkRetryLoop<T>(attempt: () => Promise<T>, maxRetries: number): Promise<{ attempts: number; result?: T; error?: unknown }> {
  let attempts = 0;
  let lastError: unknown;
  for (let tryNumber = 1; tryNumber <= maxRetries + 1; tryNumber += 1) {
    attempts = tryNumber;
    try {
      const result = await attempt();
      return { attempts, result };
    } catch (error) {
      lastError = error;
      if (tryNumber > maxRetries || !aiSdkRetryable(error)) return { attempts, error: lastError };
    }
  }
  return { attempts, error: lastError };
}

export async function runOpencodeRetryLoop<T>(
  attempt: () => Promise<T>,
  toOpencodeError: (error: unknown) => OpenCodeError,
  provider = "agentgateway",
): Promise<{ attempts: number; result?: T; error?: unknown }> {
  let attempts = 0;
  let lastError: unknown;
  for (let attemptIndex = 1; attemptIndex <= OPENCODE_RETRY_MAX_RETRIES + 1; attemptIndex += 1) {
    attempts = attemptIndex;
    try {
      const result = await attempt();
      return { attempts, result };
    } catch (error) {
      lastError = error;
      if (!opencodeRetryable(toOpencodeError(error), provider)) return { attempts, error: lastError };
    }
  }
  return { attempts, error: lastError };
}

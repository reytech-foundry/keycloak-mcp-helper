/**
 * Secret-handling primitives for the offline helper.
 *
 * The helper must never serialize, log, or stringify a token, client
 * assertion, or private key. `SecretString` makes accidental interpolation and
 * JSON serialization produce a redaction marker; callers must explicitly call
 * `reveal()` at the one transport boundary that needs the bytes.
 */
import { createHmac, timingSafeEqual } from "node:crypto";

export const REDACTED = "[redacted]";

export class SecretString {
  #value: string;

  constructor(value: string) {
    this.#value = value;
  }

  /** The only way to obtain the raw bytes. Use at the transport boundary only. */
  reveal(): string {
    return this.#value;
  }

  /** Keyed, non-reversible reference suitable for audit correlation. */
  keyedRef(key: string | Buffer): string {
    return createHmac("sha256", key).update(this.#value).digest("hex").slice(0, 32);
  }

  toString(): string {
    return REDACTED;
  }

  toJSON(): string {
    return REDACTED;
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `SecretString(${REDACTED})`;
  }

  get redacted(): boolean {
    return true;
  }
}

export class HelperError extends Error {
  readonly code: string;
  readonly safe: boolean;
  constructor(code: string, message: string, safe = true) {
    super(safe ? message : "identity-unavailable");
    this.name = "HelperError";
    this.code = code;
    this.safe = safe;
  }

  toJSON(): { code: string; message: string } {
    return { code: this.code, message: this.message };
  }
}

export interface SanitizedProblem {
  readonly code: string;
  readonly message: string;
}

const SAFE_MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  IDENTITY_UNAVAILABLE: "identity-unavailable",
  TOKEN_ACQUISITION_FAILED: "identity-unavailable",
  TOKEN_VALIDATION_FAILED: "identity-unavailable",
  TOKEN_EXPIRED: "identity-expired",
  UNAUTHORIZED: "unauthorized",
  FORBIDDEN: "forbidden",
});

/**
 * Convert any thrown value to a sanitized problem. Unknown errors never leak
 * their message because it could contain a token or response body.
 */
export function toSanitizedProblem(error: unknown): SanitizedProblem {
  if (error instanceof HelperError) {
    const message = SAFE_MESSAGES[error.code] ?? (error.safe ? error.message : "identity-unavailable");
    return { code: error.code, message };
  }
  return { code: "IDENTITY_UNAVAILABLE", message: "identity-unavailable" };
}

/** True when the exact secret value appears in a serialized string. */
export function containsSecretMaterial(serialized: string, secrets: ReadonlyArray<string | SecretString>): boolean {
  return secrets.some((s) => {
    const raw = typeof s === "string" ? s : s.reveal();
    return raw.length > 0 && serialized.includes(raw);
  });
}

/** Throw if serialized output contains any supplied secret. */
export function assertNoSecretMaterial(
  serialized: string,
  secrets: ReadonlyArray<string | SecretString>,
  context = "serialized output",
): void {
  if (containsSecretMaterial(serialized, secrets)) {
    throw new HelperError("SECRET_LEAK", `${context} contained secret material`, true);
  }
}

/** Constant-time string comparison for synthetic test assertions. */
export function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

/**
 * Fail-closed file, endpoint, proxy, and transport safety helpers.
 *
 * Runtime protections for the canonical helper: no symlink or non-regular
 * credential files, mode 0600 private keys, HTTPS endpoints, redirect refusal,
 * request timeouts, and explicit proxy environment for non-loopback endpoints.
 */
import { lstatSync, readFileSync, statSync } from "node:fs";
import { HelperError } from "./secrets.ts";
import type { Jwks } from "./jwt.ts";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

export function isLoopbackUrl(value: string): boolean {
  try {
    return LOOPBACK_HOSTS.has(new URL(value).hostname);
  } catch {
    return false;
  }
}

export function validateHttpsOrLoopbackUrl(value: unknown, code: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new HelperError(code, "url is required");
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new HelperError(code, "url is invalid");
  }
  if (parsed.username || parsed.password) throw new HelperError(code, "url credentials are not allowed");
  if (parsed.protocol === "https:") return value;
  if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname)) return value;
  throw new HelperError(code, "url must use https or loopback http");
}

export function validateHttpsUrl(value: unknown, code: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new HelperError(code, "url is required");
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new HelperError(code, "url is invalid");
  }
  if (parsed.username || parsed.password) throw new HelperError(code, "url credentials are not allowed");
  if (parsed.protocol !== "https:") throw new HelperError(code, "url must use https");
  return value;
}

export function readRegularFile(path: string, unreadableCode: string, symlinkCode: string): string {
  try {
    const info = lstatSync(path);
    if (info.isSymbolicLink()) throw new HelperError(symlinkCode, "symlink refused");
    if (!statSync(path).isFile()) throw new HelperError(unreadableCode, "not a regular file");
  } catch (error) {
    if (error instanceof HelperError) throw error;
    throw new HelperError(unreadableCode, "unreadable");
  }
  try {
    return readFileSync(path, "utf8");
  } catch {
    throw new HelperError(unreadableCode, "unreadable");
  }
}

export function readPrivateKeyFile(path: string): string {
  const text = readRegularFile(path, "KEY_MATERIAL_UNREADABLE", "KEY_MATERIAL_SYMLINK");
  let mode: number;
  try {
    mode = statSync(path).mode;
  } catch {
    throw new HelperError("KEY_MATERIAL_UNREADABLE", "unreadable");
  }
  if ((mode & 0o777) !== 0o600) {
    throw new HelperError("KEY_MATERIAL_PERMISSIONS", "private key must be mode 0600");
  }
  return text;
}

export function readJwksFile(path: string): Jwks {
  const text = readRegularFile(path, "JWKS_UNREADABLE", "JWKS_SYMLINK");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new HelperError("JWKS_UNREADABLE", "invalid json");
  }
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    !Array.isArray((parsed as { keys?: unknown }).keys)
  ) {
    throw new HelperError("JWKS_UNREADABLE", "invalid jwks");
  }
  return parsed as Jwks;
}

/**
 * Node 24's fetch ignores HTTPS_PROXY unless NODE_USE_ENV_PROXY=1. Refuse to
 * start non-loopback traffic unless the proxy environment is explicitly set,
 * rather than silently attempting a direct connection.
 */
export function validateProxyEnvironment(env: NodeJS.ProcessEnv, urls: readonly string[]): void {
  const needsProxy = urls.some((url) => !isLoopbackUrl(url));
  if (!needsProxy) return;
  const useEnvProxy = env.NODE_USE_ENV_PROXY === "1";
  const httpsProxy = env.HTTPS_PROXY || env.https_proxy || "";
  if (!useEnvProxy || httpsProxy.trim().length === 0) {
    throw new HelperError("PROXY_ENV_REQUIRED", "proxy environment required for non-loopback endpoints");
  }
}

export interface SafeFetchInit {
  readonly method: "POST";
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export async function safeFetch(
  url: string,
  init: SafeFetchInit,
  opts: { timeoutSeconds: number; redirectCode: string; requestFailedCode: string },
): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: init.method,
      headers: init.headers,
      body: init.body,
      redirect: "manual",
      signal: AbortSignal.timeout(opts.timeoutSeconds * 1000),
    });
  } catch {
    throw new HelperError(opts.requestFailedCode, "request failed");
  }
  if (response.status >= 300 && response.status < 400) {
    throw new HelperError(opts.redirectCode, "redirect refused");
  }
  return response;
}

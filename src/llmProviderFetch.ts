/**
 * OpenCode provider fetch seam for Agentgateway LLM requests.
 *
 * The provider receives only this wrapper: it pins every request to the exact
 * configured Agentgateway origin and allowed paths, authorizes the requested
 * model alias against the configured exact-alias map and the token's realm
 * roles before any provider request, injects the current in-memory bearer,
 * refuses redirects, uses the runtime's standard CA trust
 * (NODE_EXTRA_CA_CERTS), and converts transient upstream failures into
 * terminal, sanitized, non-retryable provider errors while retaining the
 * original status category in response headers for operators.
 */
import {
  authorizeLlmAlias,
  getLlmAliasAuthorization,
  LLM_SCOPE,
  type LlmAliasAuthorization,
  type LlmProfileConfig,
} from "./llmProfile.ts";
import { HelperError, SecretString } from "./secrets.ts";

export const LLM_PLACEHOLDER_API_KEY = "agentgateway-nonsecret-placeholder";

export class LlmGatewayError extends HelperError {
  readonly reasons: readonly string[];
  constructor(code: string, reasons: readonly string[] = []) {
    super(code, "gateway-endpoint-denied");
    this.name = "LlmGatewayError";
    this.reasons = [...reasons];
  }
}

export class LlmProviderTerminalError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.name = "LlmProviderTerminalError";
    this.code = code;
  }
}

export interface LlmProviderTokenSource {
  getToken(): Promise<{
    readonly token: SecretString;
    readonly scope: string;
    readonly roles: readonly string[];
  }>;
}

export interface LlmProviderFetchConfig {
  readonly llm: LlmProfileConfig;
  readonly tokens: LlmProviderTokenSource;
  readonly timeoutMs?: number;
  readonly fetch?: typeof fetch;
}

function classifyStatus(status: number): string {
  if (status >= 300 && status < 400) return "gateway_redirect_refused";
  if (status === 401 || status === 403) return "gateway_auth_rejected";
  if (status === 408) return "gateway_deadline_expired";
  if (status === 429) return "gateway_capacity_limited";
  if (status >= 500) return "gateway_upstream_fault";
  return "gateway_request_rejected";
}

function terminalFailureResponse(status: number, code: string): Response {
  const body = JSON.stringify({
    error: {
      message: code,
      type: "gateway_provider_error",
      code,
    },
  });
  return new Response(body, {
    status: 400,
    statusText: "Gateway Provider Failure",
    headers: {
      "content-type": "application/json",
      "x-agentgateway-failure-category": code,
      "x-agentgateway-upstream-status": String(status),
    },
  });
}

function requestUrl(input: RequestInfo | URL): URL {
  try {
    if (typeof input === "string") return new URL(input);
    if (input instanceof URL) return new URL(input.href);
    if (typeof Request !== "undefined" && input instanceof Request) return new URL(input.url);
  } catch {
    throw new LlmGatewayError("LLM_GATEWAY_URL_INVALID");
  }
  throw new LlmGatewayError("LLM_GATEWAY_URL_INVALID");
}

function assertAllowedUrl(input: RequestInfo | URL, llm: LlmProfileConfig): string {
  let url: URL;
  try {
    url = requestUrl(input);
  } catch {
    throw new LlmGatewayError("LLM_GATEWAY_URL_INVALID");
  }
  if (url.username || url.password) throw new LlmGatewayError("LLM_GATEWAY_URL_DENIED", ["credentials"]);
  if (url.origin !== llm.gatewayOrigin) throw new LlmGatewayError("LLM_GATEWAY_URL_DENIED", ["origin"]);
  if (url.search || url.hash) throw new LlmGatewayError("LLM_GATEWAY_URL_DENIED", ["query_or_fragment"]);
  if (!llm.allowedPaths.includes(url.pathname)) {
    throw new LlmGatewayError("LLM_GATEWAY_URL_DENIED", ["path"]);
  }
  return url.href;
}

interface InspectedRequest {
  readonly method: string;
  readonly alias?: string;
  readonly body: BodyInit | undefined;
}

async function bodyText(body: BodyInit): Promise<string> {
  if (typeof body === "string") return body;
  if (body instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(body));
  if (ArrayBuffer.isView(body)) {
    return new TextDecoder().decode(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
  }
  if (typeof Blob !== "undefined" && body instanceof Blob) return body.text();
  throw new LlmGatewayError("LLM_REQUEST_BODY_INVALID");
}

async function inspectRequest(input: RequestInfo | URL, init?: RequestInit): Promise<InspectedRequest> {
  const isRequest = typeof Request !== "undefined" && input instanceof Request;
  const method = init?.method ?? (isRequest ? input.method : "POST");
  const upperMethod = method.toUpperCase();
  if (upperMethod === "GET" || upperMethod === "HEAD") {
    return { method, body: init?.body };
  }
  let text: string;
  let body: BodyInit | undefined;
  if (init?.body !== undefined) {
    body = init.body;
    text = await bodyText(init.body);
  } else if (isRequest) {
    if (input.body === null) throw new LlmGatewayError("LLM_REQUEST_BODY_INVALID");
    text = await input.clone().text();
    body = text;
  } else {
    throw new LlmGatewayError("LLM_REQUEST_BODY_INVALID");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new LlmGatewayError("LLM_REQUEST_BODY_INVALID");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new LlmGatewayError("LLM_REQUEST_BODY_INVALID");
  }
  const model = (parsed as Record<string, unknown>).model;
  if (typeof model !== "string" || model.length === 0) {
    throw new LlmGatewayError("LLM_MODEL_ALIAS_INVALID");
  }
  return { method, alias: model, body };
}

function abortError(): DOMException {
  return new DOMException("Aborted", "AbortError");
}

function wrapResponseBody(response: Response, timeoutMs: number, callerSignal?: AbortSignal | null): Response {
  const body = response.body;
  if (body === null) return response;
  const reader = body.getReader();
  let closed = false;
  let callerAborted = false;

  const onAbort = () => {
    callerAborted = true;
    void reader.cancel().catch(() => {});
  };
  if (callerSignal) {
    if (callerSignal.aborted) callerAborted = true;
    else callerSignal.addEventListener("abort", onAbort, { once: true });
  }

  const wrapped = new ReadableStream<Uint8Array>({
    async pull(ctrl) {
      if (callerAborted) {
        ctrl.error(abortError());
        return;
      }
      let timer: ReturnType<typeof setTimeout> | undefined;
      let onReadAbort: (() => void) | undefined;
      let timedOut = false;
      try {
        const part = await new Promise<ReadableStreamReadResult<Uint8Array>>((resolve, reject) => {
          timer = setTimeout(() => {
            timedOut = true;
            void reader.cancel().catch(() => {});
            reject(new LlmProviderTerminalError("gateway_deadline_expired"));
          }, timeoutMs);
          onReadAbort = () => {
            void reader.cancel().catch(() => {});
            reject(abortError());
          };
          if (callerSignal) {
            if (callerSignal.aborted) {
              onReadAbort();
              return;
            }
            callerSignal.addEventListener("abort", onReadAbort, { once: true });
          }
          reader.read().then(
            (value) => resolve(value),
            (error) => reject(error),
          );
        });
        if (part.done) {
          closed = true;
          if (callerSignal) callerSignal.removeEventListener("abort", onAbort);
          ctrl.close();
          return;
        }
        ctrl.enqueue(part.value);
      } catch (error) {
        closed = true;
        if (callerSignal) callerSignal.removeEventListener("abort", onAbort);
        if (error instanceof LlmProviderTerminalError) {
          ctrl.error(error);
          return;
        }
        if (error instanceof DOMException && error.name === "AbortError") {
          ctrl.error(error);
          return;
        }
        if (callerAborted || timedOut) {
          ctrl.error(abortError());
          return;
        }
        ctrl.error(new LlmProviderTerminalError("gateway_stream_interrupted"));
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        if (callerSignal && onReadAbort) callerSignal.removeEventListener("abort", onReadAbort);
      }
    },
    async cancel(reason) {
      if (!closed) {
        closed = true;
        if (callerSignal) callerSignal.removeEventListener("abort", onAbort);
        await reader.cancel(reason).catch(() => {});
      }
    },
  });

  return new Response(wrapped, {
    status: response.status,
    statusText: response.statusText,
    headers: new Headers(response.headers),
  });
}

export function createLlmProviderFetch(config: LlmProviderFetchConfig): typeof fetch {
  const timeoutMs = config.timeoutMs ?? 15_000;
  const baseFetch = config.fetch ?? globalThis.fetch.bind(globalThis);

  const providerFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = assertAllowedUrl(input, config.llm);
    const request = await inspectRequest(input, init);

    let aliasAuthorization: LlmAliasAuthorization | undefined;
    if (request.alias !== undefined) {
      aliasAuthorization = getLlmAliasAuthorization(config.llm, request.alias);
      if (aliasAuthorization === undefined) {
        throw new LlmGatewayError("LLM_MODEL_ALIAS_UNKNOWN", ["ALIAS_NOT_CONFIGURED"]);
      }
    }

    let token: Awaited<ReturnType<LlmProviderTokenSource["getToken"]>>;
    try {
      token = await config.tokens.getToken();
    } catch (error) {
      if (error instanceof LlmGatewayError) throw error;
      throw new LlmGatewayError("LLM_IDENTITY_UNAVAILABLE");
    }
    if (token.scope !== LLM_SCOPE) throw new LlmGatewayError("LLM_TOKEN_SCOPE_INVALID");
    if (!Array.isArray(token.roles) || !token.roles.every((role) => typeof role === "string")) {
      throw new LlmGatewayError("LLM_TOKEN_ROLES_INVALID");
    }
    if (request.alias !== undefined && aliasAuthorization !== undefined) {
      const authorization = authorizeLlmAlias(config.llm, request.alias, token.roles);
      if (!authorization.ok) {
        throw new LlmGatewayError("LLM_MODEL_ALIAS_DENIED", authorization.errors);
      }
    }

    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.delete("authorization");
    headers.delete("x-api-key");
    headers.set("authorization", `Bearer ${token.token.reveal()}`);

    const callerSignal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
    if (callerSignal?.aborted) throw abortError();
    const controller = new AbortController();
    let timedOut = false;
    const onCallerAbort = () => controller.abort();
    if (callerSignal) callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    const headerTimer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    let response: Response;
    try {
      const requestInit: RequestInit = {
        method: request.method,
        headers,
        redirect: "manual",
        signal: controller.signal,
      };
      if (request.body !== undefined) requestInit.body = request.body;
      response = await baseFetch(url, requestInit);
    } catch (error) {
      clearTimeout(headerTimer);
      if (callerSignal) callerSignal.removeEventListener("abort", onCallerAbort);
      if (timedOut) throw new LlmProviderTerminalError("gateway_deadline_expired");
      if (callerSignal?.aborted || (error instanceof DOMException && error.name === "AbortError")) {
        throw abortError();
      }
      throw new LlmProviderTerminalError("gateway_link_interrupted");
    }
    clearTimeout(headerTimer);

    if (response.status < 200 || response.status >= 300) {
      await response.body?.cancel().catch(() => {});
      if (callerSignal) callerSignal.removeEventListener("abort", onCallerAbort);
      return terminalFailureResponse(response.status, classifyStatus(response.status));
    }

    return wrapResponseBody(response, timeoutMs, callerSignal);
  };

  return providerFetch as typeof fetch;
}

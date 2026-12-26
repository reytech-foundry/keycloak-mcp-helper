/**
 * OpenCode auth-hook runtime for the Agentgateway LLM provider facade.
 *
 * Loads the same non-secret per-agent helper config and mode-0600 private key
 * used by the MCP bridge, mints the separate `llm.infer` token in memory, and
 * returns the non-secret placeholder SDK key plus the pinned provider fetch.
 * It never reads or writes OpenCode's auth storage and performs no downloads.
 */
import { parseBridgeConfig } from "./bridgeConfig.ts";
import { LlmTokenClient } from "./llmToken.ts";
import { createLlmProviderFetch, LLM_PLACEHOLDER_API_KEY } from "./llmProviderFetch.ts";
import { HelperError, toSanitizedProblem } from "./secrets.ts";
import {
  readJwksFile,
  readPrivateKeyFile,
  readRegularFile,
  safeFetch,
  validateProxyEnvironment,
} from "./safety.ts";

export const AGENTGATEWAY_PROVIDER_ID = "agentgateway";

export interface PluginOptions {
  readonly configPath?: string;
  readonly [key: string]: unknown;
}

export function resolvePluginConfigPath(options: unknown, env: NodeJS.ProcessEnv = process.env): string {
  if (options !== null && typeof options === "object" && !Array.isArray(options)) {
    const value = (options as Record<string, unknown>).configPath;
    if (typeof value === "string" && value.length > 0) return value;
  }
  const fromEnv = env.KEYCLOAK_LLM_CONFIG || env.KEYCLOAK_MCP_CONFIG;
  if (typeof fromEnv === "string" && fromEnv.length > 0) return fromEnv;
  throw new HelperError("LLM_CONFIG_MISSING", "llm-config-missing");
}

export interface AgentgatewayAuthLoaderResult {
  readonly apiKey: string;
  readonly baseURL: string;
  readonly fetch: typeof fetch;
  readonly timeout: false;
  readonly headerTimeout: false;
  readonly chunkTimeout: false;
}

export interface AgentgatewayRuntimeOptions {
  readonly configPath: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly fetch?: typeof fetch;
  readonly clock?: () => number;
}

export function createAgentgatewayRuntime(opts: AgentgatewayRuntimeOptions): AgentgatewayAuthLoaderResult {
  const env = opts.env ?? process.env;
  let config;
  try {
    const raw = JSON.parse(readRegularFile(opts.configPath, "CONFIG_UNREADABLE", "CONFIG_SYMLINK"));
    config = parseBridgeConfig(raw);
  } catch (error) {
    if (error instanceof HelperError) throw error;
    throw new HelperError("CONFIG_INVALID", "config-invalid");
  }
  validateProxyEnvironment(env, [config.tokenEndpoint, config.gatewayUrl]);
  const privateKey = readPrivateKeyFile(config.privateKeyPath);
  const jwks = readJwksFile(config.jwksFile);

  const tokens = new LlmTokenClient({
    issuer: config.issuer,
    tokenEndpoint: config.tokenEndpoint,
    clientId: config.clientId,
    agentId: config.agentId,
    kid: config.kid,
    privateKey,
    jwks,
    identity: config.identity,
    llm: config.llm,
    fetch: async (request) => {
      const response = await safeFetch(
        request.url,
        { method: request.method, headers: request.headers, body: request.body },
        {
          timeoutSeconds: config.requestTimeoutSeconds,
          redirectCode: "TOKEN_REDIRECT_REFUSED",
          requestFailedCode: "TOKEN_REQUEST_FAILED",
        },
      );
      let json: unknown;
      try {
        json = await response.json();
      } catch {
        json = undefined;
      }
      return { status: response.status, json };
    },
    clock: opts.clock ?? (() => Math.floor(Date.now() / 1000)),
  });

  const providerFetch = createLlmProviderFetch({
    llm: config.llm,
    tokens,
    timeoutMs: config.requestTimeoutSeconds * 1000,
    fetch: opts.fetch ?? globalThis.fetch.bind(globalThis),
  });

  return {
    apiKey: LLM_PLACEHOLDER_API_KEY,
    baseURL: `${config.llm.gatewayOrigin}/v1`,
    fetch: providerFetch,
    timeout: false,
    headerTimeout: false,
    chunkTimeout: false,
  };
}

export function createAgentgatewayAuthHook(options?: unknown) {
  return {
    auth: {
      provider: AGENTGATEWAY_PROVIDER_ID,
      methods: [{ type: "api" as const, label: "Agentgateway Keycloak bearer" }],
      loader: async (): Promise<Record<string, unknown>> => {
        try {
          const configPath = resolvePluginConfigPath(options);
          return { ...createAgentgatewayRuntime({ configPath }) };
        } catch (error) {
          throw new HelperError(toSanitizedProblem(error).code, "identity-unavailable");
        }
      },
    },
  };
}

/**
 * Non-secret per-agent bridge configuration for the Profile-A stdio bridge and
 * the bundled OpenCode bearer plugin.
 *
 * The config file is safe at 0644: it carries names, paths, and the
 * operator-supplied identity profile. The private key lives at privateKeyPath
 * (0600) and the realm JWKS at jwksFile (public). Audience and scope are never
 * taken from the caller; MCP target values and the LLM allowlist are derived
 * from this operator-supplied configuration.
 */
import { parseIdentityConfig, type IdentityConfig } from "./config.ts";
import { isOpaqueAgentId } from "./azp.ts";
import { deriveTargetRequest, isTargetName, type TargetName } from "./targetMap.ts";
import { HelperError } from "./secrets.ts";
import { validateHttpsOrLoopbackUrl, validateHttpsUrl } from "./safety.ts";
import { parseLlmProfileConfig, type LlmProfileConfig } from "./llmProfile.ts";

export const DEFAULT_REQUEST_TIMEOUT_SECONDS = 15;
export const MAX_REQUEST_TIMEOUT_SECONDS = 60;

export interface BridgeConfig {
  readonly issuer: string;
  readonly tokenEndpoint: string;
  readonly clientId: string;
  readonly agentId: string;
  readonly kid: string;
  readonly privateKeyPath: string;
  readonly jwksFile: string;
  readonly gatewayUrl: string;
  readonly target: TargetName;
  readonly readOnlyTools: readonly string[];
  readonly identity: IdentityConfig;
  readonly requestTimeoutSeconds: number;
  readonly llm: LlmProfileConfig;
}

const REQUIRED_STRINGS = [
  "issuer",
  "tokenEndpoint",
  "clientId",
  "agentId",
  "kid",
  "privateKeyPath",
  "jwksFile",
  "gatewayUrl",
] as const;

function configError(reason: string): never {
  throw new HelperError("CONFIG_INVALID", reason);
}

export function parseBridgeConfig(raw: unknown): BridgeConfig {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    configError("config_must_be_object");
  }
  const record = raw as Record<string, unknown>;
  for (const key of REQUIRED_STRINGS) {
    const value = record[key];
    if (typeof value !== "string" || value.length === 0) configError(`missing_${key}`);
  }

  let identity: IdentityConfig;
  try {
    identity = parseIdentityConfig(record.identity);
  } catch {
    configError("identity_invalid");
  }

  const agentId = record.agentId as string;
  if (!isOpaqueAgentId(agentId)) configError("agent_id_invalid");
  const clientId = record.clientId as string;
  if (clientId !== `${identity.clientIdPrefix}${agentId}`) configError("client_id_must_match_identity");

  if (!isTargetName(record.target, identity)) configError("target_must_be_fixed");
  const target = record.target;
  const derived = deriveTargetRequest(target, identity);

  // Optional template fields may remain, but a value that disagrees with the
  // fixed target map fails closed instead of widening the token request.
  if (record.scope !== undefined) {
    if (typeof record.scope !== "string" || record.scope !== derived.scope) {
      configError("scope_must_match_target");
    }
  }
  if (record.serviceAudience !== undefined) {
    if (
      typeof record.serviceAudience !== "string" ||
      record.serviceAudience !== derived.executionServiceAudience
    ) {
      configError("service_audience_must_match_target");
    }
  }

  let readOnlyTools: readonly string[] = [];
  if (record.readOnlyTools !== undefined) {
    if (
      !Array.isArray(record.readOnlyTools) ||
      !record.readOnlyTools.every((tool) => typeof tool === "string" && tool.length > 0)
    ) {
      configError("read_only_tools_invalid");
    }
    readOnlyTools = [...(record.readOnlyTools as string[])];
  }

  let requestTimeoutSeconds = DEFAULT_REQUEST_TIMEOUT_SECONDS;
  if (record.requestTimeoutSeconds !== undefined) {
    const value = record.requestTimeoutSeconds;
    if (!Number.isInteger(value) || (value as number) < 1 || (value as number) > MAX_REQUEST_TIMEOUT_SECONDS) {
      configError("request_timeout_invalid");
    }
    requestTimeoutSeconds = value as number;
  }

  validateHttpsUrl(record.issuer, "issuer_must_be_https");
  validateHttpsUrl(record.tokenEndpoint, "token_endpoint_must_be_https");
  validateHttpsOrLoopbackUrl(record.gatewayUrl, "gateway_url_invalid");

  let llm: LlmProfileConfig;
  try {
    llm = parseLlmProfileConfig(record.llm, {
      gatewayUrl: record.gatewayUrl as string,
      executorRole: identity.executorRole,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "llm_config_invalid";
    configError(message.replace(/^LLM_CONFIG_INVALID:/, ""));
  }

  return {
    issuer: record.issuer as string,
    tokenEndpoint: record.tokenEndpoint as string,
    clientId,
    agentId,
    kid: record.kid as string,
    privateKeyPath: record.privateKeyPath as string,
    jwksFile: record.jwksFile as string,
    gatewayUrl: record.gatewayUrl as string,
    target,
    readOnlyTools,
    identity,
    requestTimeoutSeconds,
    llm,
  };
}

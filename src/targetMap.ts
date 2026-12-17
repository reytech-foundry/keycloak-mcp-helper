/**
 * Target-to-scope/audience mapping and tool-to-permission map.
 *
 * Targets, audiences, execution-service clients, permissions, and tool rules
 * come from the operator-supplied IdentityConfig. The helper derives the
 * requested scope and exact audience set from the selected target. The agent
 * never supplies an arbitrary audience or scope string; only the target name
 * is an input, and it must exist in the configured map.
 */
import type { IdentityConfig } from "./config.ts";

export type ServiceAudience = string;
export type TargetName = string;

export interface TargetDefinition {
  readonly name: TargetName;
  readonly serviceAudience: ServiceAudience;
  readonly scope: string;
  readonly executionServiceClient: string;
  readonly permissions: readonly string[];
}

function buildTargets(config: IdentityConfig): Readonly<Record<TargetName, TargetDefinition>> {
  return Object.freeze(
    Object.fromEntries(
      config.serviceTargets.map((t) => [
        t.name,
        Object.freeze({
          name: t.name,
          serviceAudience: t.serviceAudience,
          scope: t.scope,
          executionServiceClient: t.executionServiceClient,
          permissions: Object.freeze([...t.permissions]),
        }),
      ]),
    ),
  );
}

function targetNamesOf(config: IdentityConfig): readonly TargetName[] {
  return Object.freeze(config.serviceTargets.map((t) => t.name));
}

function serviceAudiencesOf(config: IdentityConfig): readonly ServiceAudience[] {
  return Object.freeze(config.serviceTargets.map((t) => t.serviceAudience));
}

export class TargetError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "TargetError";
    this.code = code;
  }
}

export function isTargetName(value: unknown, config: IdentityConfig): value is TargetName {
  return typeof value === "string" && Object.hasOwn(buildTargets(config), value);
}

export interface TargetRequest {
  readonly target: TargetName;
  readonly scope: string;
  readonly executionServiceAudience: ServiceAudience;
  readonly executionServiceClient: string;
  /** Exactly `[<gatewayAudience>, <one service audience>]`. */
  readonly audiences: readonly [string, string];
}

/**
 * Derive the fixed scope and exact audience set for one target. Anything not
 * in the configured map is rejected; callers cannot inject a scope or audience.
 */
export function deriveTargetRequest(target: unknown, config: IdentityConfig): TargetRequest {
  const targets = buildTargets(config);
  if (typeof target !== "string" || !Object.hasOwn(targets, target)) {
    throw new TargetError(
      "UNKNOWN_TARGET",
      `target must be one of ${targetNamesOf(config).join(", ")}`,
    );
  }
  const def = targets[target];
  return Object.freeze({
    target: def.name,
    scope: def.scope,
    executionServiceAudience: def.serviceAudience,
    executionServiceClient: def.executionServiceClient,
    audiences: Object.freeze([config.gatewayAudience, def.serviceAudience]) as readonly [
      string,
      string,
    ],
  });
}

/** True when the audience array is exactly the two-element set {gateway, one service audience}. */
export function isExactProfileAAudience(aud: unknown, config: IdentityConfig): aud is [string, string] {
  if (!Array.isArray(aud) || aud.length !== 2) return false;
  if (!aud.every((a) => typeof a === "string")) return false;
  const [first, second] = aud as [string, string];
  if (first === second) return false;
  if (first === config.gatewayAudience) {
    return serviceAudiencesOf(config).includes(second);
  }
  if (second === config.gatewayAudience) {
    return serviceAudiencesOf(config).includes(first);
  }
  return false;
}

/** The single service audience from an exact Profile-A audience set, independent of array order. */
export function profileAServiceAudience(aud: unknown, config: IdentityConfig): string | undefined {
  if (!isExactProfileAAudience(aud, config)) return undefined;
  return aud[0] === config.gatewayAudience ? aud[1] : aud[0];
}

export interface ToolRule {
  readonly target: TargetName;
  readonly tool: string;
  readonly permission: string;
}

export function toolRule(target: TargetName, tool: string, config: IdentityConfig): ToolRule | undefined {
  return config.toolRules.find((r) => r.target === target && r.tool === tool);
}

/** The coarse permission a tool requires, or undefined for unknown tools. */
export function requiredPermissionFor(target: TargetName, tool: string, config: IdentityConfig): string | undefined {
  return toolRule(target, tool, config)?.permission;
}

/**
 * Cross-check the agent token's permission claim against the exact tool rule.
 * Missing permission denies; this is a coarse gateway filter only.
 */
export function agentMayCallTool(
  target: TargetName,
  tool: string,
  tokenPermissions: readonly string[] | undefined,
  config: IdentityConfig,
): boolean {
  const required = requiredPermissionFor(target, tool, config);
  if (required === undefined) return false;
  if (!Array.isArray(tokenPermissions)) return false;
  return tokenPermissions.includes(required);
}

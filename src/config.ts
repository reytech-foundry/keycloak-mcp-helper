/**
 * Operator-supplied deployment identity configuration.
 *
 * Identities are data, not code. There is no bundled default or process-wide
 * fallback: the CLI parses one operator-supplied profile and passes it
 * explicitly to every module that needs it.
 */
export interface ServiceTargetConfig {
  readonly name: string;
  readonly serviceAudience: string;
  readonly scope: string;
  readonly executionServiceClient: string;
  readonly permissions: readonly string[];
}

export interface ToolRuleConfig {
  readonly target: string;
  readonly tool: string;
  readonly permission: string;
}

export interface IdentityConfig {
  readonly clientIdPrefix: string;
  readonly claimNamespace: string;
  readonly gatewayAudience: string;
  readonly executorRole: string;
  readonly serviceTargets: readonly ServiceTargetConfig[];
  readonly toolRules: readonly ToolRuleConfig[];
}

export class IdentityConfigError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "IdentityConfigError";
    this.code = code;
  }
}

function configError(code: string, message: string): never {
  throw new IdentityConfigError(code, message);
}

function nonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    configError("CONFIG_INVALID", `${field} must be a non-empty string`);
  }
  return value;
}

const CLAIM_NAMESPACE_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Validate and freeze an identity configuration. Every field is required and
 * unknown or inconsistent shapes fail closed; nothing is defaulted silently.
 */
export function parseIdentityConfig(raw: unknown): IdentityConfig {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    configError("CONFIG_INVALID", "identity config must be an object");
  }
  const record = raw as Record<string, unknown>;

  const clientIdPrefix = nonEmptyString(record.clientIdPrefix, "clientIdPrefix");
  const claimNamespace = nonEmptyString(record.claimNamespace, "claimNamespace");
  if (!CLAIM_NAMESPACE_PATTERN.test(claimNamespace)) {
    configError("CONFIG_INVALID", "claimNamespace must be a safe identifier");
  }
  const gatewayAudience = nonEmptyString(record.gatewayAudience, "gatewayAudience");
  const executorRole = nonEmptyString(record.executorRole, "executorRole");

  const rawTargets = record.serviceTargets;
  if (!Array.isArray(rawTargets) || rawTargets.length === 0) {
    configError("CONFIG_INVALID", "serviceTargets must be a non-empty array");
  }
  const targetNames = new Set<string>();
  const targets: ServiceTargetConfig[] = rawTargets.map((entry, index) => {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      configError("CONFIG_INVALID", `serviceTargets[${index}] must be an object`);
    }
    const t = entry as Record<string, unknown>;
    const name = nonEmptyString(t.name, `serviceTargets[${index}].name`);
    if (targetNames.has(name)) configError("CONFIG_INVALID", `duplicate service target ${name}`);
    targetNames.add(name);
    const serviceAudience = nonEmptyString(t.serviceAudience, `serviceTargets[${index}].serviceAudience`);
    const scope = nonEmptyString(t.scope, `serviceTargets[${index}].scope`);
    const executionServiceClient = nonEmptyString(
      t.executionServiceClient,
      `serviceTargets[${index}].executionServiceClient`,
    );
    const rawPermissions = t.permissions;
    if (!Array.isArray(rawPermissions) || rawPermissions.length === 0) {
      configError("CONFIG_INVALID", `serviceTargets[${index}].permissions must be a non-empty array`);
    }
    const permissions = rawPermissions.map((p, pIndex) =>
      nonEmptyString(p, `serviceTargets[${index}].permissions[${pIndex}]`),
    );
    return Object.freeze({
      name,
      serviceAudience,
      scope,
      executionServiceClient,
      permissions: Object.freeze(permissions),
    });
  });

  const permissionByTarget = new Map<string, Set<string>>();
  for (const t of targets) permissionByTarget.set(t.name, new Set(t.permissions));

  const rawRules = record.toolRules;
  if (!Array.isArray(rawRules) || rawRules.length === 0) {
    configError("CONFIG_INVALID", "toolRules must be a non-empty array");
  }
  const seenRules = new Set<string>();
  const toolRules: ToolRuleConfig[] = rawRules.map((entry, index) => {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      configError("CONFIG_INVALID", `toolRules[${index}] must be an object`);
    }
    const r = entry as Record<string, unknown>;
    const target = nonEmptyString(r.target, `toolRules[${index}].target`);
    const tool = nonEmptyString(r.tool, `toolRules[${index}].tool`);
    const permission = nonEmptyString(r.permission, `toolRules[${index}].permission`);
    const allowed = permissionByTarget.get(target);
    if (!allowed) configError("CONFIG_INVALID", `toolRules[${index}] target ${target} is not a service target`);
    if (!allowed.has(permission)) {
      configError("CONFIG_INVALID", `toolRules[${index}] permission ${permission} is not mapped to ${target}`);
    }
    const key = `${target}\u0000${tool}`;
    if (seenRules.has(key)) configError("CONFIG_INVALID", `duplicate tool rule ${target}/${tool}`);
    seenRules.add(key);
    return Object.freeze({ target, tool, permission });
  });

  return Object.freeze({
    clientIdPrefix,
    claimNamespace,
    gatewayAudience,
    executorRole,
    serviceTargets: Object.freeze(targets),
    toolRules: Object.freeze(toolRules),
  });
}

/** Canonical azp predicate for the supplied identity profile. */
export function canonicalAzpPredicate(config: IdentityConfig): string {
  return `azp === "${config.clientIdPrefix}" + ${config.claimNamespace}.agent_id`;
}

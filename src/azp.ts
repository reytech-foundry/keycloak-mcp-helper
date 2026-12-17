/**
 * Canonical azp-to-agent mapping for the profile-A contract.
 *
 * The client-id prefix and claim namespace come from the operator-supplied
 * IdentityConfig. The canonical predicate is
 *
 *     azp === "<clientIdPrefix>" + <claimNamespace>.agent_id
 *
 * Historical short forms ("<claimNamespace>-" + agent_id) are rejected
 * everywhere. This module is the helper's single implementation of that rule.
 */
import type { IdentityConfig } from "./config.ts";

const OPAQUE_AGENT_ID = /^[a-z0-9][a-z0-9-]{2,63}$/;

export class AzpError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "AzpError";
    this.code = code;
  }
}

export function isOpaqueAgentId(value: unknown): value is string {
  return typeof value === "string" && OPAQUE_AGENT_ID.test(value);
}

/** Build the one canonical agent client id. */
export function agentClientId(agentId: string, config: IdentityConfig): string {
  if (!isOpaqueAgentId(agentId)) {
    throw new AzpError(
      "INVALID_AGENT_ID",
      "agent id must be opaque lowercase [a-z0-9-], 3-64 chars",
    );
  }
  return config.clientIdPrefix + agentId;
}

/** Extract the opaque agent id from a canonical client id, or null. */
export function agentIdFromClientId(clientId: string, config: IdentityConfig): string | null {
  const prefix = config.clientIdPrefix;
  if (typeof clientId !== "string" || !clientId.startsWith(prefix)) {
    return null;
  }
  const candidate = clientId.slice(prefix.length);
  return isOpaqueAgentId(candidate) ? candidate : null;
}

export interface AzpVerification {
  ok: boolean;
  agentId?: string;
  reason?: "AZP_NOT_CANONICAL" | "AGENT_ID_MISSING" | "AZP_AGENT_MISMATCH";
}

/**
 * Verify profile-A agent/client equality. This intentionally rejects the
 * historical short form, a bare "<id>" azp, and any mismatch.
 */
export function verifyAgentAzp(azp: unknown, agentIdClaim: unknown, config: IdentityConfig): AzpVerification {
  if (typeof agentIdClaim !== "string" || agentIdClaim.length === 0) {
    return { ok: false, reason: "AGENT_ID_MISSING" };
  }
  if (typeof azp !== "string") {
    return { ok: false, reason: "AZP_NOT_CANONICAL" };
  }
  const expected = `${config.clientIdPrefix}${agentIdClaim}`;
  if (azp !== expected) {
    const historicalPrefix = `${config.claimNamespace}-`;
    if (azp.startsWith(historicalPrefix) && !azp.startsWith(config.clientIdPrefix)) {
      return { ok: false, reason: "AZP_NOT_CANONICAL" };
    }
    return { ok: false, reason: "AZP_AGENT_MISMATCH" };
  }
  if (!isOpaqueAgentId(agentIdClaim)) {
    return { ok: false, reason: "AGENT_ID_MISSING" };
  }
  return { ok: true, agentId: agentIdClaim };
}

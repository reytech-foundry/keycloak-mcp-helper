import { createAgentgatewayAuthHook } from "../src/llmPlugin.ts";

export const PLUGIN_ID = "keycloak-mcp-helper.agentgateway-auth";

export default {
  id: PLUGIN_ID,
  server: async (_input: unknown, options?: unknown) => createAgentgatewayAuthHook(options),
};

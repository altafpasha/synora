import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { registerSynoraMcpTools } from "./tools.js";

/**
 * Create a scoped McpServer instance for an authenticated OAuth client session.
 * @param {{
 *   serverVersion: string,
 *   oauthAuth: { client: any, authorization: any, scopes: string[], vaultIds: string[] },
 *   store: any,
 *   deviceRegistry: any,
 *   commandRouter: any,
 *   now: () => number,
 *   commandTimeoutMs?: number,
 * }} ctx
 */
export function createScopedMcpServer(ctx) {
  const mcpServer = new McpServer(
    {
      name: "synora-ai-connect",
      version: ctx.serverVersion,
    },
    {
      capabilities: {
        tools: {},
      },
    },
  );

  registerSynoraMcpTools(mcpServer, ctx);
  return mcpServer;
}

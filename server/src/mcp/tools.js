import { z } from "zod";
import { recordAiAudit } from "../ai/audit.js";
import { AiCommandError } from "../ai/command-router.js";
import { authorizeVaultOperation, validateAiVaultPath } from "../ai/permissions.js";
import { hasRequiredScopes } from "../auth/scopes.js";

function toToolResult(payload) {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

function toToolError(code, message, extra = {}) {
  const payload = { ok: false, error: code, message, ...extra };
  return {
    isError: true,
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

/**
 * Register all 9 Synora AI Connect MCP tools on an McpServer instance bound
 * to the authenticated OAuth client & authorization context.
 * @param {import("@modelcontextprotocol/sdk/server/mcp.js").McpServer} mcpServer
 * @param {{
 *   oauthAuth: { client: any, authorization: any, scopes: string[], vaultIds: string[] },
 *   store: any,
 *   deviceRegistry: any,
 *   commandRouter: any,
 *   now: () => number,
 *   commandTimeoutMs?: number,
 * }} ctx
 */
export function registerSynoraMcpTools(mcpServer, ctx) {
  const { oauthAuth, store, deviceRegistry, commandRouter, now, commandTimeoutMs } = ctx;
  const clientId = oauthAuth.client.id;
  const authorizationId = oauthAuth.authorization.id;

  async function runExecutorTool({
    vaultId,
    requiredScope,
    operation,
    payload,
    idempotencyKey,
    requireWrite = false,
  }) {
    const authz = authorizeVaultOperation(oauthAuth, vaultId, requiredScope);
    if (!authz.ok) {
      await recordAiAudit(store, now, {
        vaultId,
        clientId,
        eventType: "ai_mcp_tool_denied",
        detail: `op=${operation} code=${authz.code}`,
      });
      return toToolError(authz.code, authz.message);
    }

    try {
      const outcome = await commandRouter.executeCommand({
        clientId,
        authorizationId,
        vaultId,
        operation,
        payload,
        idempotencyKey,
        requireWrite,
        timeoutMs: commandTimeoutMs,
      });
      return toToolResult({
        ok: true,
        vaultId,
        commandId: outcome.commandId,
        deduplicated: outcome.deduplicated,
        ...outcome.result,
      });
    } catch (error) {
      if (error instanceof AiCommandError) {
        return toToolError(error.code, error.message, {
          ...(error.commandId ? { commandId: error.commandId } : {}),
        });
      }
      return toToolError(
        "execution_failed",
        error instanceof Error ? error.message : "Failed to execute AI command.",
      );
    }
  }

  mcpServer.registerTool(
    "synora_list_vaults",
    {
      title: "List Authorized Vaults",
      description:
        "List Obsidian vaults this AI connection is authorized to access along with executor availability.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    },
    async () => {
      if (!hasRequiredScopes(oauthAuth.scopes, ["ai:vault:read"])) {
        return toToolError("insufficient_scope", "Missing required OAuth scope: ai:vault:read.");
      }
      const vaults = [];
      for (const vid of oauthAuth.vaultIds) {
        const vault = await store.getVaultById(vid);
        if (!vault) continue;
        const summary = await deviceRegistry.getVaultExecutorSummary(vid);
        vaults.push({
          id: vault.id,
          name: vault.name,
          e2eeEnabled: Boolean(vault.e2ee),
          executorReadyCount: summary.readyCount,
          executorWriteReadyCount: summary.writeReadyCount,
          executorOnlineCount: summary.onlineCount,
        });
      }
      await recordAiAudit(store, now, {
        clientId,
        eventType: "ai_mcp_list_vaults",
        detail: `count=${vaults.length}`,
      });
      return toToolResult({ ok: true, vaults });
    },
  );

  mcpServer.registerTool(
    "synora_list_folders",
    {
      title: "List Vault Folders",
      description: "List folders inside an authorized Obsidian vault via the local plugin executor.",
      inputSchema: {
        vaultId: z.string().min(1),
        path: z.string().max(512).optional(),
        idempotencyKey: z.string().min(1).max(128).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    },
    async ({ vaultId, path, idempotencyKey }) => {
      const pathCheck = validateAiVaultPath(path ?? "", { allowRoot: true });
      if (!pathCheck.ok) {
        return toToolError("invalid_path", pathCheck.message);
      }
      return runExecutorTool({
        vaultId,
        requiredScope: "ai:vault:read",
        operation: "list_folders",
        payload: { path: pathCheck.value },
        idempotencyKey,
      });
    },
  );

  mcpServer.registerTool(
    "synora_search_notes",
    {
      title: "Search Notes",
      description:
        "Search note titles, paths, and contents locally inside an authorized Obsidian vault.",
      inputSchema: {
        vaultId: z.string().min(1),
        query: z.string().min(1).max(256),
        folder: z.string().max(512).optional(),
        limit: z.number().int().min(1).max(50).optional(),
        idempotencyKey: z.string().min(1).max(128).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    },
    async ({ vaultId, query, folder, limit, idempotencyKey }) => {
      let cleanFolder = "";
      if (folder !== undefined) {
        const folderCheck = validateAiVaultPath(folder, { allowRoot: true });
        if (!folderCheck.ok) {
          return toToolError("invalid_path", folderCheck.message);
        }
        cleanFolder = folderCheck.value;
      }
      return runExecutorTool({
        vaultId,
        requiredScope: "ai:notes:search",
        operation: "search_notes",
        payload: { query: query.trim(), folder: cleanFolder, limit: limit ?? 20 },
        idempotencyKey,
      });
    },
  );

  mcpServer.registerTool(
    "synora_read_note",
    {
      title: "Read Note",
      description: "Read the Markdown contents of a note in an authorized Obsidian vault.",
      inputSchema: {
        vaultId: z.string().min(1),
        path: z.string().min(1).max(512),
        idempotencyKey: z.string().min(1).max(128).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    },
    async ({ vaultId, path, idempotencyKey }) => {
      const pathCheck = validateAiVaultPath(path);
      if (!pathCheck.ok) {
        return toToolError("invalid_path", pathCheck.message);
      }
      return runExecutorTool({
        vaultId,
        requiredScope: "ai:notes:read",
        operation: "read_note",
        payload: { path: pathCheck.value },
        idempotencyKey,
      });
    },
  );

  mcpServer.registerTool(
    "synora_create_note",
    {
      title: "Create Note",
      description: "Create a new note in an authorized Obsidian vault (requires write consent).",
      inputSchema: {
        vaultId: z.string().min(1),
        path: z.string().min(1).max(512),
        content: z.string().max(1_000_000),
        overwrite: z.boolean().optional(),
        idempotencyKey: z.string().min(1).max(128).optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    async ({ vaultId, path, content, overwrite, idempotencyKey }) => {
      const pathCheck = validateAiVaultPath(path);
      if (!pathCheck.ok) {
        return toToolError("invalid_path", pathCheck.message);
      }
      return runExecutorTool({
        vaultId,
        requiredScope: "ai:notes:create",
        operation: "create_note",
        payload: { path: pathCheck.value, content, overwrite: Boolean(overwrite) },
        idempotencyKey,
        requireWrite: true,
      });
    },
  );

  mcpServer.registerTool(
    "synora_append_note",
    {
      title: "Append to Note",
      description:
        "Append content to an existing note in an authorized Obsidian vault (requires write consent).",
      inputSchema: {
        vaultId: z.string().min(1),
        path: z.string().min(1).max(512),
        content: z.string().min(1).max(1_000_000),
        expectedMtimeMs: z.number().int().nonnegative().optional(),
        idempotencyKey: z.string().min(1).max(128).optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    async ({ vaultId, path, content, expectedMtimeMs, idempotencyKey }) => {
      const pathCheck = validateAiVaultPath(path);
      if (!pathCheck.ok) {
        return toToolError("invalid_path", pathCheck.message);
      }
      return runExecutorTool({
        vaultId,
        requiredScope: "ai:notes:append",
        operation: "append_note",
        payload: {
          path: pathCheck.value,
          content,
          ...(expectedMtimeMs !== undefined ? { expectedMtimeMs } : {}),
        },
        idempotencyKey,
        requireWrite: true,
      });
    },
  );

  mcpServer.registerTool(
    "synora_update_note",
    {
      title: "Update Note",
      description:
        "Update an existing note's content in an authorized Obsidian vault with optional concurrency checks (requires write consent).",
      inputSchema: {
        vaultId: z.string().min(1),
        path: z.string().min(1).max(512),
        content: z.string().max(1_000_000),
        expectedMtimeMs: z.number().int().nonnegative().optional(),
        expectedSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
        idempotencyKey: z.string().min(1).max(128).optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
    },
    async ({ vaultId, path, content, expectedMtimeMs, expectedSha256, idempotencyKey }) => {
      const pathCheck = validateAiVaultPath(path);
      if (!pathCheck.ok) {
        return toToolError("invalid_path", pathCheck.message);
      }
      return runExecutorTool({
        vaultId,
        requiredScope: "ai:notes:update",
        operation: "update_note",
        payload: {
          path: pathCheck.value,
          content,
          ...(expectedMtimeMs !== undefined ? { expectedMtimeMs } : {}),
          ...(expectedSha256 !== undefined ? { expectedSha256 } : {}),
        },
        idempotencyKey,
        requireWrite: true,
      });
    },
  );

  mcpServer.registerTool(
    "synora_get_device_status",
    {
      title: "Get Device Executor Status",
      description:
        "Check online, unlocked, and write-enabled Obsidian plugin executor status for an authorized vault.",
      inputSchema: {
        vaultId: z.string().min(1),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    },
    async ({ vaultId }) => {
      const authz = authorizeVaultOperation(oauthAuth, vaultId, "ai:vault:read");
      if (!authz.ok) {
        return toToolError(authz.code, authz.message);
      }
      const summary = await deviceRegistry.getVaultExecutorSummary(vaultId);
      await recordAiAudit(store, now, {
        vaultId,
        clientId,
        eventType: "ai_mcp_get_device_status",
      });
      return toToolResult({ ok: true, ...summary });
    },
  );

  mcpServer.registerTool(
    "synora_get_sync_status",
    {
      title: "Get Sync Status",
      description:
        "Inspect synchronization status for an authorized Obsidian vault (live executor state when online, otherwise server metadata).",
      inputSchema: {
        vaultId: z.string().min(1),
        idempotencyKey: z.string().min(1).max(128).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    },
    async ({ vaultId, idempotencyKey }) => {
      const authz = authorizeVaultOperation(oauthAuth, vaultId, "ai:vault:read");
      if (!authz.ok) {
        return toToolError(authz.code, authz.message);
      }
      const ready = deviceRegistry.selectExecutorDevice(vaultId);
      if (ready) {
        return runExecutorTool({
          vaultId,
          requiredScope: "ai:vault:read",
          operation: "get_sync_status",
          payload: {},
          idempotencyKey,
        });
      }
      const vault = await store.getVaultById(vaultId);
      const devices = await store.listDevicesForVault(vaultId);
      const activeDevices = devices.filter((d) => d.revokedAt === null).length;
      return toToolResult({
        ok: true,
        vaultId,
        source: "server_fallback",
        executorOnline: false,
        e2eeEnabled: Boolean(vault?.e2ee),
        pairedDeviceCount: activeDevices,
      });
    },
  );
}

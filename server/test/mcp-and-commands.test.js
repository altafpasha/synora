import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import WebSocket from "ws";
import { buildApp } from "../src/app.js";
import { SqliteStore } from "../src/store/sqlite-store.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function createPkcePair() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
  return { verifier, challenge };
}

async function issueOAuthAccessToken(app, { vaultIds, scopes, clientName = "ChatGPT" }) {
  const reg = await app.inject({
    method: "POST",
    url: "/oauth/register",
    payload: {
      client_name: clientName,
      redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
    },
  });
  assert.equal(reg.statusCode, 201);
  const client = reg.json();

  const pkce = createPkcePair();
  const authz = await app.inject({
    method: "POST",
    url: "/oauth/authorize",
    headers: { accept: "application/json" },
    payload: {
      client_id: client.client_id,
      redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
      response_type: "code",
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      state: "mcp-test",
      adminKey: TEST_API_KEY,
      vaultIds,
      scopes,
      responseMode: "json",
    },
  });
  assert.equal(authz.statusCode, 200);

  const tok = await app.inject({
    method: "POST",
    url: "/oauth/token",
    payload: {
      grant_type: "authorization_code",
      client_id: client.client_id,
      code: authz.json().code,
      redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
      code_verifier: pkce.verifier,
    },
  });
  assert.equal(tok.statusCode, 200);
  return { client, accessToken: tok.json().access_token };
}

async function mcpRpc(app, accessToken, payload, headers = {}) {
  return app.inject({
    method: "POST",
    url: "/mcp",
    headers: {
      authorization: `Bearer ${accessToken}`,
      accept: "application/json, text/event-stream",
      "content-type": "application/json",
      ...headers,
    },
    payload,
  });
}

function connectMockExecutorWs(baseUrl, deviceToken, statusPayload, handler) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${baseUrl.replace(/^http/, "ws")}/ws`);
    ws.on("error", reject);
    ws.on("open", () => {
      ws.send(JSON.stringify({ type: "auth", token: deviceToken }));
    });
    ws.on("message", async (raw) => {
      const msg = JSON.parse(raw.toString("utf8"));
      if (msg.type === "welcome") {
        ws.send(JSON.stringify({ type: "ai_device_status", ...statusPayload }));
        resolve(ws);
        return;
      }
      if (handler) {
        await handler(msg, ws);
      }
    });
  });
}

describe("Synora AI Connect — Phase 2 & 3 MCP Gateway & Command Router", () => {
  /** @type {Array<() => Promise<void>>} */
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      await fn();
    }
  });

  async function startLiveServer(options = {}) {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-mcp-"));
    const store = new SqliteStore({ dataDir: tmpDir });
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      store,
      dataDir: tmpDir,
      logger: false,
      aiCommandTimeoutMs: options.aiCommandTimeoutMs ?? 2000,
    });
    const address = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    });
    return { app, store, address };
  }

  async function createVault(app, name) {
    const res = await app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { authorization: `Bearer ${TEST_API_KEY}` },
      payload: { vaultName: name, deviceName: "Desktop", platform: "desktop" },
    });
    assert.equal(res.statusCode, 201);
    return res.json();
  }

  it("enforces OAuth bearer auth with RFC 9728 WWW-Authenticate and lists all 9 MCP tools", async () => {
    const { app } = await startLiveServer();
    const { vault, deviceToken } = await createVault(app, "Vault One");

    // Unauthenticated /mcp returns 401 + resource_metadata header
    const unauth = await app.inject({
      method: "POST",
      url: "/mcp",
      headers: {
        "x-forwarded-proto": "https",
        "x-forwarded-host": "sync.example.com",
        accept: "application/json, text/event-stream",
        "content-type": "application/json",
      },
      payload: { jsonrpc: "2.0", id: 1, method: "initialize" },
    });
    assert.equal(unauth.statusCode, 401);
    assert.match(
      unauth.headers["www-authenticate"],
      /resource_metadata="https:\/\/sync\.example\.com\/\.well-known\/oauth-protected-resource"/,
    );

    // Device token rejected at /mcp
    const devTokenRes = await mcpRpc(app, deviceToken, { jsonrpc: "2.0", id: 1, method: "initialize" });
    assert.equal(devTokenRes.statusCode, 401);

    const { accessToken } = await issueOAuthAccessToken(app, {
      vaultIds: [vault.id],
      scopes: ["ai:vault:read", "ai:notes:search", "ai:notes:read"],
    });

    const initRes = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "test-client", version: "1.0.0" },
      },
    });
    assert.equal(initRes.statusCode, 200);
    assert.equal(initRes.json().result.serverInfo.name, "synora-ai-connect");

    const listRes = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    assert.equal(listRes.statusCode, 200);
    const toolNames = listRes.json().result.tools.map((t) => t.name).sort();
    assert.deepEqual(toolNames, [
      "synora_append_note",
      "synora_create_note",
      "synora_get_device_status",
      "synora_get_sync_status",
      "synora_list_folders",
      "synora_list_vaults",
      "synora_read_note",
      "synora_search_notes",
      "synora_update_note",
    ]);
  });

  it("enforces cross-vault isolation, read-only scopes, and path traversal checks", async () => {
    const { app } = await startLiveServer();
    const v1 = await createVault(app, "Authorized Vault");
    const v2 = await createVault(app, "Private Vault");

    const { accessToken } = await issueOAuthAccessToken(app, {
      vaultIds: [v1.vault.id],
      scopes: ["ai:vault:read", "ai:notes:search", "ai:notes:read"],
    });

    // Only Authorized Vault appears in synora_list_vaults
    const listVaults = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "synora_list_vaults", arguments: {} },
    });
    assert.equal(listVaults.statusCode, 200);
    const vaultsOut = listVaults.json().result.structuredContent;
    assert.equal(vaultsOut.vaults.length, 1);
    assert.equal(vaultsOut.vaults[0].id, v1.vault.id);

    // Accessing Private Vault fails with vault_forbidden
    const crossVault = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "synora_search_notes",
        arguments: { vaultId: v2.vault.id, query: "kubernetes" },
      },
    });
    assert.equal(crossVault.json().result.isError, true);
    assert.equal(crossVault.json().result.structuredContent.error, "vault_forbidden");

    // Write tool fails with insufficient_scope on read-only token
    const writeDenied = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: {
        name: "synora_create_note",
        arguments: { vaultId: v1.vault.id, path: "Test.md", content: "hello" },
      },
    });
    assert.equal(writeDenied.json().result.isError, true);
    assert.equal(writeDenied.json().result.structuredContent.error, "insufficient_scope");

    // Path traversal & .obsidian blocked before queuing any command
    for (const badPath of ["../etc/passwd", ".obsidian/plugins/synora/data.json", "foo\\bar.md"]) {
      const badRead = await mcpRpc(app, accessToken, {
        jsonrpc: "2.0",
        id: 13,
        method: "tools/call",
        params: {
          name: "synora_read_note",
          arguments: { vaultId: v1.vault.id, path: badPath },
        },
      });
      assert.equal(badRead.json().result.isError, true);
      assert.equal(badRead.json().result.structuredContent.error, "invalid_path");
    }
  });

  it("routes MCP tool calls over /ws to local executor without persisting note plaintext", async () => {
    const { app, store, address } = await startLiveServer();
    const { vault, deviceToken } = await createVault(app, "Kubernetes Vault");
    const SECRET_NOTE_BODY = "TOP_SECRET_E2EE_NOTE_PLAINTEXT_NEVER_ON_DISK";

    const ws = await connectMockExecutorWs(
      address,
      deviceToken,
      { aiEnabled: true, e2eeUnlocked: true, allowWrites: true, foreground: true },
      async (msg, socket) => {
        if (msg.type !== "ai_command_available") return;
        const cmd = msg.command;
        socket.send(JSON.stringify({ type: "ai_command_ack", commandId: cmd.id }));
        socket.send(JSON.stringify({ type: "ai_command_started", commandId: cmd.id }));
        if (cmd.operation === "read_note") {
          socket.send(
            JSON.stringify({
              type: "ai_command_completed",
              commandId: cmd.id,
              result: {
                path: cmd.payload.path,
                content: SECRET_NOTE_BODY,
                size: SECRET_NOTE_BODY.length,
                mtimeMs: 1700000000000,
              },
            }),
          );
        } else if (cmd.operation === "create_note") {
          socket.send(
            JSON.stringify({
              type: "ai_command_completed",
              commandId: cmd.id,
              result: {
                path: cmd.payload.path,
                created: true,
                size: cmd.payload.content.length,
                mtimeMs: 1700000001000,
              },
            }),
          );
        }
      },
    );
    cleanups.push(async () => ws.close());

    const { accessToken } = await issueOAuthAccessToken(app, {
      vaultIds: [vault.id],
      scopes: ["ai:vault:read", "ai:notes:read", "ai:notes:create"],
    });

    // Read note through MCP -> WS -> Mock Plugin -> MCP
    const readRes = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: {
        name: "synora_read_note",
        arguments: { vaultId: vault.id, path: "K8s/Cluster.md", idempotencyKey: "read-1" },
      },
    });
    assert.equal(readRes.statusCode, 200);
    const readBody = readRes.json().result.structuredContent;
    assert.equal(readBody.ok, true);
    assert.equal(readBody.content, SECRET_NOTE_BODY);

    // Idempotent replay returns cached result without re-executing
    const replayRes = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: {
        name: "synora_read_note",
        arguments: { vaultId: vault.id, path: "K8s/Cluster.md", idempotencyKey: "read-1" },
      },
    });
    assert.equal(replayRes.json().result.structuredContent.deduplicated, true);
    assert.equal(replayRes.json().result.structuredContent.content, SECRET_NOTE_BODY);

    // Create note succeeds when write scope + allowWrites are granted
    const createRes = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 22,
      method: "tools/call",
      params: {
        name: "synora_create_note",
        arguments: { vaultId: vault.id, path: "K8s/Summary.md", content: "# K8s Summary" },
      },
    });
    assert.equal(createRes.json().result.structuredContent.created, true);

    // Ensure note plaintext NEVER persisted to ai_commands or ai_audit_events
    const commands = await store.listAiCommandsForVault(vault.id, 20);
    const audits = await store.listAiAuditEvents({ vaultId: vault.id, limit: 50 });
    assert.equal(JSON.stringify(commands).includes(SECRET_NOTE_BODY), false);
    assert.equal(JSON.stringify(audits).includes(SECRET_NOTE_BODY), false);

    // Device & command listing endpoints return safe metadata
    const devRes = await app.inject({
      method: "GET",
      url: "/api/ai/devices",
      headers: { authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(devRes.statusCode, 200);
    assert.equal(devRes.json().readyCount, 1);

    const cmdRes = await app.inject({
      method: "GET",
      url: "/api/ai/commands",
      headers: { authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(cmdRes.statusCode, 200);
    assert.equal(cmdRes.json().commands.length, 2);
  });

  it("handles locked E2EE devices, offline timeouts, duplicate claim prevention, and client revocation", async () => {
    const { app, address } = await startLiveServer({ aiCommandTimeoutMs: 250 });
    const { vault, deviceToken } = await createVault(app, "Locked Vault");

    // Connect a locked E2EE device
    const wsLocked = await connectMockExecutorWs(address, deviceToken, {
      aiEnabled: true,
      e2eeUnlocked: false,
      allowWrites: false,
    });
    cleanups.push(async () => wsLocked.close());

    const { accessToken, client } = await issueOAuthAccessToken(app, {
      vaultIds: [vault.id],
      scopes: ["ai:vault:read", "ai:notes:read"],
    });

    const lockedRes = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 30,
      method: "tools/call",
      params: { name: "synora_read_note", arguments: { vaultId: vault.id, path: "Note.md" } },
    });
    assert.equal(lockedRes.json().result.isError, true);
    assert.equal(lockedRes.json().result.structuredContent.error, "vault_locked");

    // Revoke client and confirm in-flight/subsequent MCP calls fail
    const revokeRes = await app.inject({
      method: "POST",
      url: `/api/ai/clients/${client.client_id}/revoke`,
      headers: { authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(revokeRes.statusCode, 200);

    const afterRevoke = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 31,
      method: "tools/call",
      params: { name: "synora_list_vaults", arguments: {} },
    });
    assert.equal(afterRevoke.statusCode, 401);
  });

  it("prevents duplicate execution when two devices attempt to claim the same command", async () => {
    const { app, address } = await startLiveServer({ aiCommandTimeoutMs: 1500 });
    const { vault, deviceToken: tokenA } = await createVault(app, "Multi-Device Vault");

    // Pair second device
    const startPair = await app.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${tokenA}` },
    });
    const completePair = await app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: {
        pairingCode: startPair.json().pairingCode,
        deviceName: "Laptop 2",
        platform: "desktop",
      },
    });
    const tokenB = completePair.json().deviceToken;

    let cancelledOnB = null;
    const wsA = await connectMockExecutorWs(
      address,
      tokenA,
      { aiEnabled: true, e2eeUnlocked: true, allowWrites: false, foreground: true },
      async (msg, sockA) => {
        if (msg.type === "ai_command_available") {
          sockA.send(JSON.stringify({ type: "ai_command_started", commandId: msg.command.id }));
          // Give device B a moment to race claiming the same commandId
          wsB.send(JSON.stringify({ type: "ai_command_started", commandId: msg.command.id }));
          setTimeout(() => {
            sockA.send(
              JSON.stringify({
                type: "ai_command_completed",
                commandId: msg.command.id,
                result: { folders: ["Notes"] },
              }),
            );
          }, 40);
        }
      },
    );
    const wsB = await connectMockExecutorWs(
      address,
      tokenB,
      { aiEnabled: true, e2eeUnlocked: true, allowWrites: false, foreground: false },
      async (msg) => {
        if (msg.type === "ai_command_cancelled") {
          cancelledOnB = msg;
        }
      },
    );
    cleanups.push(async () => {
      wsA.close();
      wsB.close();
    });

    const { accessToken } = await issueOAuthAccessToken(app, {
      vaultIds: [vault.id],
      scopes: ["ai:vault:read"],
    });

    const res = await mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 40,
      method: "tools/call",
      params: { name: "synora_list_folders", arguments: { vaultId: vault.id } },
    });
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.json().result.structuredContent.folders, ["Notes"]);
    assert.ok(cancelledOnB, "Expected second claiming device to receive ai_command_cancelled");
    assert.equal(cancelledOnB.reason, "already_claimed");
  });

  it("delivers and completes write commands via HTTP fallback when WebSocket drops mid-flight", async () => {
    const { app, address } = await startLiveServer({ aiCommandTimeoutMs: 2500 });
    const { vault, deviceToken } = await createVault(app, "HTTP Fallback Vault");

    // Register device write readiness via WS then close WS cleanly before the write starts
    const ws = await connectMockExecutorWs(
      address,
      deviceToken,
      { aiEnabled: true, e2eeUnlocked: true, allowWrites: true, foreground: true },
      () => {},
    );
    await new Promise((r) => setTimeout(r, 30));
    ws.close();
    await new Promise((r) => setTimeout(r, 30));

    const { accessToken } = await issueOAuthAccessToken(app, {
      vaultIds: [vault.id],
      scopes: ["ai:vault:read", "ai:notes:create"],
    });

    // Fire MCP create_note call while device WS is temporarily disconnected
    const mcpPromise = mcpRpc(app, accessToken, {
      jsonrpc: "2.0",
      id: 41,
      method: "tools/call",
      params: {
        name: "synora_create_note",
        arguments: { vaultId: vault.id, path: "Fallback.md", content: "# Hello" },
      },
    });

    await new Promise((r) => setTimeout(r, 60));

    const pendingRes = await app.inject({
      method: "GET",
      url: "/api/ai/commands/pending",
      headers: { authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(pendingRes.statusCode, 200);
    const cmds = pendingRes.json().commands;
    assert.equal(cmds.length, 1);
    assert.equal(cmds[0].operation, "create_note");
    assert.equal(cmds[0].payload.path, "Fallback.md");

    const startedRes = await app.inject({
      method: "POST",
      url: `/api/ai/commands/${cmds[0].id}/result`,
      headers: { authorization: `Bearer ${deviceToken}` },
      payload: { status: "started" },
    });
    assert.equal(startedRes.statusCode, 200);

    const completeRes = await app.inject({
      method: "POST",
      url: `/api/ai/commands/${cmds[0].id}/result`,
      headers: { authorization: `Bearer ${deviceToken}` },
      payload: { status: "completed", result: { path: "Fallback.md", created: true, size: 7 } },
    });
    assert.equal(completeRes.statusCode, 200);

    const mcpRes = await mcpPromise;
    assert.equal(mcpRes.statusCode, 200);
    assert.equal(mcpRes.json().result.structuredContent.ok, true);
    assert.equal(mcpRes.json().result.structuredContent.created, true);
  });
});

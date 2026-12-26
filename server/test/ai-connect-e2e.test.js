import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import WebSocket from "ws";
import { AiCommandHandler } from "../../plugin/src/ai/command-handler.ts";
import { AiLocalExecutor } from "../../plugin/src/ai/executor.ts";
import {
  createAdapterFromVaultKeyring,
  createPqcVaultConfig,
  unlockLocalVaultKeys,
} from "../../plugin/src/sync/crypto.ts";
import { VaultSyncEngine } from "../../plugin/src/sync/engine.ts";
import { getDefaultExcludePatterns } from "../../plugin/src/sync/filters.ts";
import { buildApp } from "../src/app.js";
import { SqliteStore } from "../src/store/sqlite-store.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

class FsAiVault {
  constructor(rootDir) {
    this.rootDir = rootDir;
  }

  async walkFiles() {
    const out = [];
    const walk = async (dir) => {
      const entries = await fs.readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        const abs = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          await walk(abs);
        } else if (entry.isFile()) {
          const stat = await fs.stat(abs);
          const rel = path.relative(this.rootDir, abs).split(path.sep).join("/");
          out.push({ path: rel, size: stat.size, mtimeMs: stat.mtimeMs });
        }
      }
    };
    await walk(this.rootDir);
    return out;
  }

  // VaultAdapter (for VaultSyncEngine)
  async listFiles() {
    return this.walkFiles();
  }

  async exists(relPath) {
    try {
      await fs.access(path.join(this.rootDir, relPath));
      return true;
    } catch {
      return false;
    }
  }

  async readFile(relPath) {
    const abs = path.join(this.rootDir, relPath);
    try {
      const [buf, stat] = await Promise.all([fs.readFile(abs), fs.stat(abs)]);
      return {
        bytes: buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
        size: stat.size,
        mtimeMs: stat.mtimeMs,
      };
    } catch (err) {
      if (err && err.code === "ENOENT") return null;
      throw err;
    }
  }

  async writeFile(relPath, bytes) {
    const abs = path.join(this.rootDir, relPath);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, Buffer.from(bytes));
    const stat = await fs.stat(abs);
    return { size: stat.size, mtimeMs: stat.mtimeMs };
  }

  async deleteFile(relPath) {
    await fs.rm(path.join(this.rootDir, relPath), { force: true });
  }

  // AiNoteBackend (for AiLocalExecutor)
  async listFolders() {
    const folders = new Set();
    for (const f of await this.walkFiles()) {
      const parts = f.path.split("/");
      parts.pop();
      let cur = "";
      for (const p of parts) {
        cur = cur ? `${cur}/${p}` : p;
        folders.add(cur);
      }
    }
    return Array.from(folders).sort();
  }

  async readText(relPath) {
    const abs = path.join(this.rootDir, relPath);
    try {
      const [content, stat] = await Promise.all([fs.readFile(abs, "utf8"), fs.stat(abs)]);
      return { content, size: stat.size, mtimeMs: stat.mtimeMs };
    } catch (err) {
      if (err && err.code === "ENOENT") return null;
      throw err;
    }
  }

  async createText(relPath, content) {
    const abs = path.join(this.rootDir, relPath);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content, "utf8");
    const stat = await fs.stat(abs);
    return { size: stat.size, mtimeMs: stat.mtimeMs };
  }

  async modifyText(relPath, content) {
    return this.createText(relPath, content);
  }
}

function createHttpTransport(baseUrl, token) {
  const headers = { Authorization: `Bearer ${token}` };
  return {
    async getChanges(sinceSeq, limit = 200) {
      const res = await fetch(
        `${baseUrl}/api/sync/changes?since=${sinceSeq}&limit=${limit}`,
        { headers },
      );
      return res.json();
    },
    async uploadBlob(sha256, bytes) {
      const res = await fetch(`${baseUrl}/api/sync/blobs/${sha256}`, {
        method: "PUT",
        headers: { ...headers, "Content-Type": "application/octet-stream" },
        body: bytes,
      });
      assert.equal(res.ok, true);
    },
    async downloadBlob(sha256) {
      const res = await fetch(`${baseUrl}/api/sync/blobs/${sha256}`, { headers });
      assert.equal(res.ok, true);
      return res.arrayBuffer();
    },
    async commitMutation(payload) {
      const res = await fetch(`${baseUrl}/api/sync/commit`, {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = await res.json();
      return { status: res.status, ok: res.ok, ...json };
    },
  };
}

function createPkcePair() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
  return { verifier, challenge };
}

describe("Synora AI Connect — Phase 6 & 7 Tunnel Discovery, E2EE Boundary & Mobile E2E", () => {
  /** @type {Array<() => Promise<void>>} */
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      await fn();
    }
  });

  it("advertises MCP & OAuth endpoints in /api/capabilities across Quick, Named, and Custom HTTPS URLs", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-cap-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir: tmpDir, logger: false });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    });

    for (const host of [
      "silver-owl.trycloudflare.com",
      "sync.example.com",
      "notes.custom.org:8443",
    ]) {
      const res = await app.inject({
        method: "GET",
        url: "/api/capabilities",
        headers: { "x-forwarded-proto": "https", "x-forwarded-host": host },
      });
      assert.equal(res.statusCode, 200);
      const json = res.json();
      assert.ok(json.features.includes("mcp_oauth"));
      assert.ok(json.features.includes("mcp_gateway"));
      assert.ok(json.features.includes("ai_connect"));
      assert.equal(json.aiConnect.mcpEndpoint, `https://${host}/mcp`);
      assert.equal(
        json.aiConnect.oauthAuthorizationServer,
        `https://${host}/.well-known/oauth-authorization-server`,
      );
    }
  });

  it("executes AI search/read/create through real local E2EE executor and syncs encrypted note to mobile", async () => {
    const serverDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-e2e-srv-"));
    const desktopDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-e2e-desk-"));
    const mobileDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-e2e-mob-"));

    const store = new SqliteStore({ dataDir: serverDir });
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      store,
      dataDir: serverDir,
      logger: false,
      aiCommandTimeoutMs: 3000,
    });
    const baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(serverDir, { recursive: true, force: true });
      await fs.rm(desktopDir, { recursive: true, force: true });
      await fs.rm(mobileDir, { recursive: true, force: true });
    });

    // 1. Create E2EE v2 vault on Desktop
    const createRes = await fetch(`${baseUrl}/api/vaults`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TEST_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ vaultName: "Encrypted Vault", deviceName: "Desktop", platform: "desktop" }),
    });
    assert.equal(createRes.status, 201);
    const { vault, deviceToken: desktopToken } = await createRes.json();

    const passphrase = "correct-horse-battery-staple-e2ee";
    const { config: e2eeConfig, keyring } = await createPqcVaultConfig({
      recoverySecret: passphrase,
      pqcEnabled: true,
    });
    const e2eeRes = await fetch(`${baseUrl}/api/vault/e2ee`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${desktopToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(e2eeConfig),
    });
    assert.equal(e2eeRes.status, 200);

    const desktopVault = new FsAiVault(desktopDir);
    const DESKTOP_SECRET = "Kubernetes Ingress secret research: zero-knowledge vault note.";
    await desktopVault.createText("Research/Kubernetes.md", DESKTOP_SECRET);

    const desktopCrypto = await createAdapterFromVaultKeyring(keyring);
    let desktopState = {
      lastSeq: 0,
      syncedFiles: {},
      pendingQueue: [],
      excludePatterns: getDefaultExcludePatterns(".obsidian"),
      lastSyncAt: null,
      lastConflictCount: 0,
    };
    const desktopSync = new VaultSyncEngine({
      vault: desktopVault,
      transport: createHttpTransport(baseUrl, desktopToken),
      state: desktopState,
      deviceName: "Desktop",
      cryptoProvider: desktopCrypto,
      onPersistState: async (next) => {
        desktopState = next;
      },
    });
    await desktopSync.syncNow();

    // 2. Connect real AiLocalExecutor + AiCommandHandler over WebSocket on Desktop
    let desktopSyncTriggered = false;
    const desktopExecutor = new AiLocalExecutor({
      backend: desktopVault,
      getExcludePatterns: () => desktopState.excludePatterns,
      getSyncStatus: () => ({
        vaultId: vault.id,
        syncEnabled: true,
        e2eeEnabled: true,
        e2eeLocked: false,
      }),
      onNoteMutated: () => {
        desktopSyncTriggered = true;
      },
    });

    const desktopWs = new WebSocket(`${baseUrl.replace(/^http/, "ws")}/ws`);
    cleanups.push(async () => desktopWs.close());

    const desktopHandler = new AiCommandHandler({
      executor: desktopExecutor,
      getVaultId: () => vault.id,
      getPolicy: () => ({
        aiExecutorEnabled: true,
        aiAllowWrites: true,
        aiRequireWriteApprovalModal: false,
      }),
      isE2eeLocked: () => false,
      sendWs: (payload) => {
        if (desktopWs.readyState === WebSocket.OPEN) {
          desktopWs.send(JSON.stringify(payload));
          return true;
        }
        return false;
      },
    });

    await new Promise((resolve, reject) => {
      desktopWs.on("error", reject);
      desktopWs.on("open", () => {
        desktopWs.send(JSON.stringify({ type: "auth", token: desktopToken }));
      });
      desktopWs.on("message", (raw) => {
        const msg = JSON.parse(raw.toString("utf8"));
        if (msg.type === "welcome") {
          desktopWs.send(
            JSON.stringify({
              type: "ai_device_status",
              aiEnabled: true,
              e2eeUnlocked: true,
              allowWrites: true,
              foreground: true,
              platform: "desktop",
            }),
          );
          resolve();
          return;
        }
        if (msg.type === "ai_command_available") {
          void desktopHandler.handleCommand(msg.command);
        } else if (msg.type === "ai_command_cancelled") {
          desktopHandler.handleCancel(msg.commandId);
        }
      });
    });

    // 3. Authorize ChatGPT via OAuth 2.1 + PKCE + AI Approval Code
    const regRes = await fetch(`${baseUrl}/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "ChatGPT",
        redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      }),
    });
    const client = await regRes.json();

    const approvalRes = await fetch(`${baseUrl}/api/ai/oauth/approval-codes`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${desktopToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        provider: "chatgpt",
        allowedScopes: [
          "ai:vault:read",
          "ai:notes:search",
          "ai:notes:read",
          "ai:notes:create",
        ],
        allowWrites: true,
      }),
    });
    const { approvalCode } = await approvalRes.json();

    const pkce = createPkcePair();
    const authRes = await fetch(`${baseUrl}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        client_id: client.client_id,
        redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state: "e2ee-e2e-1",
        approvalCode,
        scopes: ["ai:vault:read", "ai:notes:search", "ai:notes:read", "ai:notes:create"],
        responseMode: "json",
      }),
    });
    const authJson = await authRes.json();
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: client.client_id,
        code: authJson.code,
        redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
        code_verifier: pkce.verifier,
      }),
    });
    const { access_token: accessToken } = await tokRes.json();

    const callMcp = async (id, name, args) => {
      const r = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      });
      assert.equal(r.status, 200);
      return (await r.json()).result;
    };

    // 4. AI searches & creates summary note inside E2EE vault via local executor
    const searchOut = await callMcp(1, "synora_search_notes", {
      vaultId: vault.id,
      query: "Kubernetes",
    });
    assert.equal(searchOut.structuredContent.totalMatches, 1);
    assert.equal(searchOut.structuredContent.matches[0].path, "Research/Kubernetes.md");

    const AI_CREATED_BODY = "# Kubernetes Summary\nSynthesized by ChatGPT inside E2EE vault.";
    const createOut = await callMcp(2, "synora_create_note", {
      vaultId: vault.id,
      path: "Research/Kubernetes Summary.md",
      content: AI_CREATED_BODY,
    });
    assert.equal(createOut.structuredContent.created, true);
    assert.equal(desktopSyncTriggered, true);

    // Sync encrypted changes from Desktop to Server
    await desktopSync.syncNow();

    // Verify server SQLite + blobs contain ZERO note plaintext and ZERO E2EE keys!
    const snapshot = await store.exportSnapshot();
    const serializedStore = JSON.stringify({
      files: snapshot.files,
      aiCommands: snapshot.aiCommands,
      aiAuditEvents: snapshot.aiAuditEvents,
      auditEvents: snapshot.auditEvents,
    });
    assert.equal(serializedStore.includes("Synthesized by ChatGPT"), false);
    assert.equal(serializedStore.includes("Kubernetes Summary.md"), false);
    assert.equal(serializedStore.includes(passphrase), false);
    for (const blob of snapshot.blobs) {
      assert.equal(blob.data.toString("utf8").includes("Synthesized by ChatGPT"), false);
    }

    // 5. Pair Mobile (Android) device, unlock E2EE locally, sync, and verify decrypted AI-created note arrives!
    const pairStart = await fetch(`${baseUrl}/api/pair/start`, {
      method: "POST",
      headers: { Authorization: `Bearer ${desktopToken}` },
    });
    const { pairingCode } = await pairStart.json();
    const pairComplete = await fetch(`${baseUrl}/api/pair/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pairingCode,
        deviceName: "Pixel Android",
        platform: "android",
      }),
    });
    const { deviceToken: mobileToken } = await pairComplete.json();

    const unlockedMobileKeys = await unlockLocalVaultKeys(passphrase, e2eeConfig);
    assert.ok(unlockedMobileKeys);
    const mobileCrypto = unlockedMobileKeys.cryptoAdapter;
    const mobileVault = new FsAiVault(mobileDir);
    let mobileState = {
      lastSeq: 0,
      syncedFiles: {},
      pendingQueue: [],
      excludePatterns: getDefaultExcludePatterns(".obsidian"),
      lastSyncAt: null,
      lastConflictCount: 0,
    };
    const mobileSync = new VaultSyncEngine({
      vault: mobileVault,
      transport: createHttpTransport(baseUrl, mobileToken),
      state: mobileState,
      deviceName: "Pixel Android",
      cryptoProvider: mobileCrypto,
      onPersistState: async (next) => {
        mobileState = next;
      },
    });
    await mobileSync.syncNow();

    const mobileNote = await mobileVault.readText("Research/Kubernetes Summary.md");
    assert.ok(mobileNote, "Expected AI-created note to propagate via E2EE sync to Android device");
    assert.equal(mobileNote.content, AI_CREATED_BODY);

    // 6. Simulate mobile background/offline -> foreground reconnect flush
    desktopWs.close();
    await new Promise((r) => setTimeout(r, 50));

    const mobileExecutor = new AiLocalExecutor({
      backend: mobileVault,
      getExcludePatterns: () => mobileState.excludePatterns,
      getSyncStatus: () => ({ vaultId: vault.id, platform: "android" }),
    });

    // Queue MCP read while no executor is online, then bring Android device to foreground
    const pendingCall = callMcp(3, "synora_read_note", {
      vaultId: vault.id,
      path: "Research/Kubernetes Summary.md",
    });

    await new Promise((r) => setTimeout(r, 80));
    const mobileWs = new WebSocket(`${baseUrl.replace(/^http/, "ws")}/ws`);
    cleanups.push(async () => mobileWs.close());

    const mobileHandler = new AiCommandHandler({
      executor: mobileExecutor,
      getVaultId: () => vault.id,
      getPolicy: () => ({
        aiExecutorEnabled: true,
        aiAllowWrites: false,
        aiRequireWriteApprovalModal: false,
      }),
      isE2eeLocked: () => false,
      sendWs: (payload) => {
        if (mobileWs.readyState === WebSocket.OPEN) {
          mobileWs.send(JSON.stringify(payload));
          return true;
        }
        return false;
      },
    });

    mobileWs.on("open", () => {
      mobileWs.send(JSON.stringify({ type: "auth", token: mobileToken }));
    });
    mobileWs.on("message", (raw) => {
      const msg = JSON.parse(raw.toString("utf8"));
      if (msg.type === "welcome") {
        mobileWs.send(
          JSON.stringify({
            type: "ai_device_status",
            aiEnabled: true,
            e2eeUnlocked: true,
            allowWrites: false,
            foreground: true,
            platform: "android",
          }),
        );
      } else if (msg.type === "ai_command_available") {
        void mobileHandler.handleCommand(msg.command);
      }
    });

    const resumedRead = await pendingCall;
    assert.equal(resumedRead.structuredContent.ok, true);
    assert.equal(resumedRead.structuredContent.content, AI_CREATED_BODY);
  });
});

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AiCommandHandler } from "../src/ai/command-handler.ts";
import { AiLocalExecutor, type AiNoteBackend } from "../src/ai/executor.ts";
import {
  buildMcpEndpointUrl,
  buildOAuthProtectedResourceUrl,
  detectServerUrlKind,
} from "../src/pairing.ts";

class InMemoryAiNoteBackend implements AiNoteBackend {
  files = new Map<string, { content: string; mtimeMs: number }>();
  nowMs = 1700000000000;

  async listFiles() {
    return Array.from(this.files.entries()).map(([path, entry]) => ({
      path,
      size: Buffer.byteLength(entry.content, "utf8"),
      mtimeMs: entry.mtimeMs,
    }));
  }

  async listFolders() {
    const folders = new Set<string>();
    for (const filePath of this.files.keys()) {
      const parts = filePath.split("/");
      parts.pop();
      let cur = "";
      for (const part of parts) {
        cur = cur ? `${cur}/${part}` : part;
        folders.add(cur);
      }
    }
    return Array.from(folders).sort();
  }

  async readText(filePath: string) {
    const entry = this.files.get(filePath);
    if (!entry) return null;
    return {
      content: entry.content,
      size: Buffer.byteLength(entry.content, "utf8"),
      mtimeMs: entry.mtimeMs,
    };
  }

  async createText(filePath: string, content: string) {
    this.nowMs += 1000;
    this.files.set(filePath, { content, mtimeMs: this.nowMs });
    return { size: Buffer.byteLength(content, "utf8"), mtimeMs: this.nowMs };
  }

  async modifyText(filePath: string, content: string) {
    if (!this.files.has(filePath)) throw new Error("Missing file");
    this.nowMs += 1000;
    this.files.set(filePath, { content, mtimeMs: this.nowMs });
    return { size: Buffer.byteLength(content, "utf8"), mtimeMs: this.nowMs };
  }
}

describe("Synora AI Connect — Phase 4 Local Executor & Command Handler", () => {
  it("lists folders, searches notes, reads, creates, appends, updates with optimistic concurrency", async () => {
    const backend = new InMemoryAiNoteBackend();
    await backend.createText("Infrastructure/Kubernetes.md", "# Kubernetes\nPods and Ingress notes.");
    await backend.createText(".obsidian/plugins/synora/data.json", '{"secret":"syn_dev_123"}');

    const mutatedPaths: string[] = [];
    const executor = new AiLocalExecutor({
      backend,
      getExcludePatterns: () => [".obsidian/", ".git/"],
      getSyncStatus: () => ({ syncEnabled: true, phase: "up_to_date" }),
      onNoteMutated: (p) => mutatedPaths.push(p),
    });

    const folders = await executor.execute("list_folders", {});
    assert.deepEqual(folders.folders, ["Infrastructure"]);

    const search = await executor.execute("search_notes", { query: "Ingress" });
    assert.equal(search.totalMatches, 1);
    assert.equal((search.matches as Array<{ path: string }>)[0].path, "Infrastructure/Kubernetes.md");

    const read = await executor.execute("read_note", { path: "Infrastructure/Kubernetes.md" });
    assert.match(String(read.content), /Pods and Ingress/);

    // Excluded system paths rejected
    await assert.rejects(
      () => executor.execute("read_note", { path: ".obsidian/plugins/synora/data.json" }),
      /forbidden/i,
    );

    // Create note & trigger sync notification
    const created = await executor.execute("create_note", {
      path: "Infrastructure/K8s Summary.md",
      content: "# Summary\nInitial research.",
    });
    assert.equal(created.created, true);
    assert.deepEqual(mutatedPaths, ["Infrastructure/K8s Summary.md"]);

    // Append with matching mtime succeeds; stale mtime fails with conflict
    const appended = await executor.execute("append_note", {
      path: "Infrastructure/K8s Summary.md",
      content: "## Next Steps",
      expectedMtimeMs: created.mtimeMs,
    });
    assert.equal(appended.appended, true);

    await assert.rejects(
      () =>
        executor.execute("update_note", {
          path: "Infrastructure/K8s Summary.md",
          content: "Overwrite",
          expectedMtimeMs: created.mtimeMs,
        }),
      /modified locally/i,
    );

    const updated = await executor.execute("update_note", {
      path: "Infrastructure/K8s Summary.md",
      content: "# Updated Summary",
      expectedSha256: appended.sha256,
    });
    assert.equal(updated.updated, true);
  });

  it("enforces E2EE lock, read-only policy, write approval modal, and deduplicates commands", async () => {
    const backend = new InMemoryAiNoteBackend();
    await backend.createText("Notes/Hello.md", "Hello world");

    const sent: Array<Record<string, unknown>> = [];
    let locked = true;
    let allowWrites = false;
    let requireModal = false;
    let modalDecision = false;

    const executor = new AiLocalExecutor({
      backend,
      getExcludePatterns: () => [".obsidian/"],
      getSyncStatus: () => ({ syncEnabled: true }),
    });

    const handler = new AiCommandHandler({
      executor,
      getVaultId: () => "vault-1",
      getPolicy: () => ({
        aiExecutorEnabled: true,
        aiAllowWrites: allowWrites,
        aiRequireWriteApprovalModal: requireModal,
      }),
      isE2eeLocked: () => locked,
      sendWs: (msg) => {
        sent.push(msg);
        return true;
      },
      confirmWrite: async () => modalDecision,
      now: () => 1000,
    });

    // Rejects when vault is E2EE-locked
    await handler.handleCommand({
      id: "cmd-1",
      vaultId: "vault-1",
      operation: "read_note",
      payload: { path: "Notes/Hello.md" },
      expiresAt: new Date(5000).toISOString(),
    });
    assert.equal(sent.at(-1)?.type, "ai_command_failed");
    assert.equal(sent.at(-1)?.errorCode, "vault_locked");

    // Unlock vault, still read-only: create_note rejected
    locked = false;
    await handler.handleCommand({
      id: "cmd-2",
      vaultId: "vault-1",
      operation: "create_note",
      payload: { path: "Notes/New.md", content: "hi" },
      expiresAt: new Date(5000).toISOString(),
    });
    assert.equal(sent.at(-1)?.errorCode, "write_not_permitted");

    // Read succeeds; duplicate commandId is ignored
    await handler.handleCommand({
      id: "cmd-3",
      vaultId: "vault-1",
      operation: "read_note",
      payload: { path: "Notes/Hello.md" },
      expiresAt: new Date(5000).toISOString(),
    });
    const countAfterFirst = sent.length;
    assert.equal(sent.at(-1)?.type, "ai_command_completed");

    await handler.handleCommand({
      id: "cmd-3",
      vaultId: "vault-1",
      operation: "read_note",
      payload: { path: "Notes/Hello.md" },
      expiresAt: new Date(5000).toISOString(),
    });
    assert.equal(sent.length, countAfterFirst);

    // Enable writes with approval modal rejection then approval
    allowWrites = true;
    requireModal = true;
    modalDecision = false;
    await handler.handleCommand({
      id: "cmd-4",
      vaultId: "vault-1",
      operation: "create_note",
      payload: { path: "Notes/Denied.md", content: "no" },
      expiresAt: new Date(5000).toISOString(),
    });
    assert.equal(sent.at(-1)?.errorCode, "user_rejected");

    modalDecision = true;
    await handler.handleCommand({
      id: "cmd-5",
      vaultId: "vault-1",
      operation: "create_note",
      payload: { path: "Notes/Approved.md", content: "yes" },
      expiresAt: new Date(5000).toISOString(),
    });
    assert.equal(sent.at(-1)?.type, "ai_command_completed");
  });

  it("derives MCP & OAuth URLs cleanly across Quick Tunnel, Named Tunnel, Custom HTTPS, and Loopback", () => {
    assert.equal(
      buildMcpEndpointUrl("https://random-fox.trycloudflare.com/"),
      "https://random-fox.trycloudflare.com/mcp",
    );
    assert.equal(
      detectServerUrlKind("https://random-fox.trycloudflare.com"),
      "quick_tunnel",
    );
    assert.equal(
      buildMcpEndpointUrl("https://sync.example.com"),
      "https://sync.example.com/mcp",
    );
    assert.equal(detectServerUrlKind("https://sync.example.com"), "custom_https");
    assert.equal(
      buildOAuthProtectedResourceUrl("https://notes.example.org:8443/"),
      "https://notes.example.org:8443/.well-known/oauth-protected-resource",
    );
    assert.equal(detectServerUrlKind("http://127.0.0.1:3000"), "loopback");
    assert.equal(buildMcpEndpointUrl("http://insecure.example.com"), null);
    assert.equal(buildMcpEndpointUrl("https://user:pass@sync.example.com"), null);
  });

  it("blocks access to custom Vault#configDir paths automatically", async () => {
    const backend = new InMemoryAiNoteBackend();
    await backend.createText(".obsidian-alt/plugins/synora/data.json", '{"secret":"x"}');

    const executor = new AiLocalExecutor({
      backend,
      getExcludePatterns: () => [],
      getConfigDir: () => ".obsidian-alt",
      getSyncStatus: () => ({ syncEnabled: true }),
    });

    await assert.rejects(
      () => executor.execute("read_note", { path: ".obsidian-alt/plugins/synora/data.json" }),
      /forbidden/i,
    );
  });

  it("falls back to HTTP result reporting if WebSocket disconnects during execution", async () => {
    const backend = new InMemoryAiNoteBackend();
    const executor = new AiLocalExecutor({
      backend,
      getExcludePatterns: () => [],
      getConfigDir: () => ".obsidian",
      getSyncStatus: () => ({ syncEnabled: true }),
    });

    const httpReports: Array<{ id: string; body: Record<string, unknown> }> = [];
    const handler = new AiCommandHandler({
      executor,
      getVaultId: () => "vault-http",
      getPolicy: () => ({
        aiExecutorEnabled: true,
        aiAllowWrites: true,
        aiRequireWriteApprovalModal: false,
      }),
      isE2eeLocked: () => false,
      sendWs: () => false,
      reportResultHttp: async (id, body) => {
        httpReports.push({ id, body });
      },
      now: () => 1000,
    });

    await handler.handleCommand({
      id: "cmd-http-1",
      vaultId: "vault-http",
      operation: "create_note",
      payload: { path: "Notes/HttpFallback.md", content: "Saved via HTTP fallback" },
      expiresAt: new Date(5000).toISOString(),
    });

    assert.equal(httpReports.length, 2);
    assert.equal(httpReports[0].body.status, "started");
    assert.equal(httpReports[1].body.status, "completed");
    assert.equal((httpReports[1].body.result as { path: string }).path, "Notes/HttpFallback.md");
  });

  it("never writes a note if approval resolves after command expiration or cancellation", async () => {
    const backend = new InMemoryAiNoteBackend();
    const executor = new AiLocalExecutor({
      backend,
      getExcludePatterns: () => [],
      getConfigDir: () => ".obsidian",
      getSyncStatus: () => ({ syncEnabled: true }),
    });

    let currentNow = 1000;
    const sent: Array<Record<string, unknown>> = [];
    let aborted = false;
    const handler = new AiCommandHandler({
      executor,
      getVaultId: () => "vault-exp",
      getPolicy: () => ({
        aiExecutorEnabled: true,
        aiAllowWrites: true,
        aiRequireWriteApprovalModal: true,
      }),
      isE2eeLocked: () => false,
      sendWs: (msg) => {
        sent.push(msg);
        return true;
      },
      confirmWrite: async (req) => {
        req.signal?.addEventListener("abort", () => {
          aborted = true;
        });
        currentNow = 10_000; // Past expiresAt (5000)
        return true;
      },
      now: () => currentNow,
    });

    await handler.handleCommand({
      id: "cmd-exp-1",
      vaultId: "vault-exp",
      operation: "create_note",
      payload: { path: "Notes/LateWrite.md", content: "Should never write" },
      expiresAt: new Date(5000).toISOString(),
    });

    assert.equal(await backend.readText("Notes/LateWrite.md"), null);
    assert.equal(sent.at(-1)?.type, "ai_command_failed");
    assert.equal(sent.at(-1)?.errorCode, "expired");
    assert.equal(aborted, false);
  });
});

import { generateId, sha256Hex } from "../crypto.js";
import { recordAiAudit } from "./audit.js";

const DEFAULT_COMMAND_TIMEOUT_MS = 30_000;
const IDEMPOTENCY_CACHE_TTL_MS = 60_000;

function sanitizePayloadForStorage(operation, payload) {
  const safe = { operation };
  if (!payload || typeof payload !== "object") return safe;
  if (typeof payload.path === "string" && payload.path) {
    safe.pathSha256 = sha256Hex(payload.path);
  }
  if (typeof payload.folder === "string" && payload.folder) {
    safe.folderSha256 = sha256Hex(payload.folder);
  }
  if (typeof payload.content === "string") {
    safe.contentLength = payload.content.length;
  }
  if (typeof payload.query === "string") {
    safe.queryLength = payload.query.length;
  }
  return safe;
}

function summarizeResultMetadata(operation, result) {
  if (!result || typeof result !== "object") {
    return { ok: true, operation };
  }
  const summary = { ok: true, operation };
  if (typeof result.path === "string") summary.pathSha256 = sha256Hex(result.path);
  if (typeof result.size === "number") summary.size = result.size;
  if (typeof result.mtimeMs === "number") summary.mtimeMs = result.mtimeMs;
  if (Array.isArray(result.matches)) summary.matchCount = result.matches.length;
  if (Array.isArray(result.folders)) summary.folderCount = result.folders.length;
  if (typeof result.created === "boolean") summary.created = result.created;
  if (typeof result.updated === "boolean") summary.updated = result.updated;
  if (typeof result.appended === "boolean") summary.appended = result.appended;
  return summary;
}

export class AiCommandError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {{ commandId?: string }} [meta]
   */
  constructor(code, message, meta = {}) {
    super(message);
    this.name = "AiCommandError";
    this.code = code;
    this.commandId = meta.commandId ?? null;
  }
}

/**
 * Coordinates the AI command lifecycle:
 * queued -> dispatched -> executing -> succeeded | failed | timed_out | cancelled.
 * Keeps note plaintext strictly in memory during active request fulfillment and
 * persists only metadata summaries and sanitized error codes.
 */
export class AiCommandRouter {
  /**
   * @param {{
   *   store: any,
   *   wsHub: any,
   *   deviceRegistry: import("./device-registry.js").AiDeviceRegistry,
   *   now: () => number,
   *   defaultTimeoutMs?: number,
   * }} options
   */
  constructor({ store, wsHub, deviceRegistry, now, defaultTimeoutMs }) {
    this.store = store;
    this.wsHub = wsHub;
    this.deviceRegistry = deviceRegistry;
    this.now = now;
    this.defaultTimeoutMs = defaultTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;

    /** @type {Map<string, { resolve: (val: any) => void, reject: (err: any) => void, timer: any }>} */
    this.waiters = new Map();
    /** @type {Map<string, { payload: Record<string, unknown>, expiresAt: number }>} */
    this.inMemoryPayloads = new Map();
    /** @type {Map<string, { result: any, expiresAt: number }>} */
    this.resultCache = new Map();
  }

  pruneResultCache() {
    const current = this.now();
    for (const [key, entry] of this.resultCache.entries()) {
      if (current >= entry.expiresAt) {
        this.resultCache.delete(key);
      }
    }
    for (const [cmdId, entry] of this.inMemoryPayloads.entries()) {
      if (current >= entry.expiresAt) {
        this.inMemoryPayloads.delete(cmdId);
      }
    }
  }

  cacheKey(clientId, idempotencyKey) {
    return `${clientId}:${idempotencyKey}`;
  }

  buildDispatchEnvelope(command) {
    const memPayload = this.inMemoryPayloads.get(command.id)?.payload ?? command.payload;
    return {
      type: "ai_command_available",
      command: {
        id: command.id,
        vaultId: command.vaultId,
        operation: command.operation,
        payload: memPayload,
        idempotencyKey: command.idempotencyKey,
        createdAt: command.createdAt,
        expiresAt: command.expiresAt,
      },
    };
  }

  async executeCommand({
    clientId,
    authorizationId,
    vaultId,
    operation,
    payload = {},
    idempotencyKey,
    requireWrite = false,
    preferredDeviceId = null,
    timeoutMs = this.defaultTimeoutMs,
  }) {
    this.pruneResultCache();
    const effectiveKey = idempotencyKey || generateId("idem");
    const cKey = this.cacheKey(clientId, effectiveKey);
    const cached = this.resultCache.get(cKey);
    if (cached && this.now() < cached.expiresAt) {
      return { commandId: cached.commandId, result: cached.result, deduplicated: true };
    }

    const currentMs = this.now();
    const createdAt = new Date(currentMs).toISOString();
    const expiresAt = new Date(currentMs + timeoutMs).toISOString();
    const selected = this.deviceRegistry.selectExecutorDevice(vaultId, {
      requireWrite,
      preferredDeviceId,
    });

    const { created, command } = await this.store.createOrGetAiCommand({
      id: generateId("aicmd"),
      clientId,
      authorizationId,
      vaultId,
      targetDeviceId: selected?.deviceId ?? null,
      claimedByDeviceId: null,
      operation,
      payload: sanitizePayloadForStorage(operation, payload),
      idempotencyKey: effectiveKey,
      status: "queued",
      resultSummary: null,
      errorCode: null,
      errorMessage: null,
      createdAt,
      expiresAt,
      updatedAt: createdAt,
    });
    if (created || !this.inMemoryPayloads.has(command.id)) {
      this.inMemoryPayloads.set(command.id, {
        payload,
        expiresAt: currentMs + timeoutMs,
      });
    }

    if (!created) {
      if (command.status === "succeeded") {
        return {
          commandId: command.id,
          result: cached?.result ?? command.resultSummary ?? { ok: true },
          deduplicated: true,
        };
      }
      if (command.status === "failed" || command.status === "timed_out" || command.status === "cancelled") {
        throw new AiCommandError(
          command.errorCode || command.status,
          command.errorMessage || `Command ${command.status}.`,
          { commandId: command.id },
        );
      }
    } else {
      await recordAiAudit(this.store, this.now, {
        vaultId,
        clientId,
        commandId: command.id,
        eventType: "ai_command_queued",
        detail: `op=${operation}`,
      });
    }

    // Check why no executor is ready so user gets an actionable error if timeout hits
    const summary = await this.deviceRegistry.getVaultExecutorSummary(vaultId);
    let dispatchedCommand = command;
    if (selected) {
      const sent = this.wsHub.sendToDevice(
        vaultId,
        selected.deviceId,
        this.buildDispatchEnvelope(command),
      );
      if (sent) {
        dispatchedCommand =
          (await this.store.markAiCommandDispatched(
            command.id,
            selected.deviceId,
            new Date(this.now()).toISOString(),
          )) ?? command;
      }
    }

    const waitMs = Math.max(50, Date.parse(dispatchedCommand.expiresAt) - this.now());
    return new Promise((resolve, reject) => {
      const existing = this.waiters.get(dispatchedCommand.id);
      if (existing) {
        clearTimeout(existing.timer);
      }
      const timer = setTimeout(async () => {
        this.waiters.delete(dispatchedCommand.id);
        const currentSummary = await this.deviceRegistry.getVaultExecutorSummary(vaultId);
        let errorCode = "executor_timeout";
        let errorMessage =
          "Timed out waiting for the Obsidian Synora plugin to complete the AI command.";
        if (currentSummary.onlineCount === 0) {
          errorCode = "executor_offline";
          errorMessage =
            "No Obsidian device is currently online for this vault. Open Obsidian on desktop or mobile and ensure Synora AI Executor is enabled.";
        } else if (currentSummary.lockedCount > 0 && currentSummary.readyCount === 0) {
          errorCode = "vault_locked";
          errorMessage =
            "Connected Obsidian device is currently E2EE-locked. Unlock the vault in Obsidian to process AI requests.";
        } else if (requireWrite && currentSummary.writeReadyCount === 0) {
          errorCode = "executor_write_disabled";
          errorMessage =
            "Online Obsidian device does not allow AI write operations.";
        }

        await this.store.finishAiCommand({
          commandId: dispatchedCommand.id,
          status: "timed_out",
          errorCode,
          errorMessage,
          updatedAt: new Date(this.now()).toISOString(),
        });
        this.inMemoryPayloads.delete(dispatchedCommand.id);
        if (dispatchedCommand.targetDeviceId) {
          this.wsHub.sendToDevice(vaultId, dispatchedCommand.targetDeviceId, {
            type: "ai_command_cancelled",
            commandId: dispatchedCommand.id,
            reason: "expired",
          });
        }
        await recordAiAudit(this.store, this.now, {
          vaultId,
          clientId,
          commandId: dispatchedCommand.id,
          eventType: "ai_command_timed_out",
          detail: `op=${operation} code=${errorCode}`,
        });
        reject(new AiCommandError(errorCode, errorMessage, { commandId: dispatchedCommand.id }));
      }, waitMs);

      this.waiters.set(dispatchedCommand.id, { resolve, reject, timer });
    });
  }

  async handleAck(vaultId, deviceId, commandId) {
    if (typeof commandId !== "string" || !commandId) return;
    const cmd = await this.store.getAiCommandById(commandId);
    if (!cmd || cmd.vaultId !== vaultId) return;
    if (cmd.status === "queued") {
      await this.store.markAiCommandDispatched(
        commandId,
        deviceId,
        new Date(this.now()).toISOString(),
      );
    }
  }

  async handleStarted(vaultId, deviceId, commandId) {
    if (typeof commandId !== "string" || !commandId) return;
    const cmd = await this.store.getAiCommandById(commandId);
    if (!cmd || cmd.vaultId !== vaultId) return;

    const claim = await this.store.claimAiCommand({
      commandId,
      deviceId,
      nowMs: this.now(),
    });
    if (!claim.ok) {
      this.wsHub.sendToDevice(vaultId, deviceId, {
        type: "ai_command_cancelled",
        commandId,
        reason: claim.reason,
      });
    }
  }

  async handleCompleted(vaultId, deviceId, commandId, result) {
    if (typeof commandId !== "string" || !commandId) return;
    const cmd = await this.store.getAiCommandById(commandId);
    if (!cmd || cmd.vaultId !== vaultId) return;

    const resultSummary = summarizeResultMetadata(cmd.operation, result);
    const finished = await this.store.finishAiCommand({
      commandId,
      deviceId,
      status: "succeeded",
      resultSummary,
      updatedAt: new Date(this.now()).toISOString(),
    });
    if (!finished.ok) return;
    this.inMemoryPayloads.delete(commandId);

    this.resultCache.set(this.cacheKey(cmd.clientId, cmd.idempotencyKey), {
      commandId: cmd.id,
      result,
      expiresAt: this.now() + IDEMPOTENCY_CACHE_TTL_MS,
    });

    await recordAiAudit(this.store, this.now, {
      vaultId,
      clientId: cmd.clientId,
      actorDeviceId: deviceId,
      commandId,
      eventType: "ai_command_completed",
      detail: `op=${cmd.operation}`,
    });

    const waiter = this.waiters.get(commandId);
    if (waiter) {
      clearTimeout(waiter.timer);
      this.waiters.delete(commandId);
      waiter.resolve({ commandId, result, deduplicated: false });
    }
  }

  async handleFailed(vaultId, deviceId, commandId, errorCode, errorMessage) {
    if (typeof commandId !== "string" || !commandId) return;
    const cmd = await this.store.getAiCommandById(commandId);
    if (!cmd || cmd.vaultId !== vaultId) return;

    const safeCode = typeof errorCode === "string" && errorCode ? errorCode : "execution_failed";
    const safeMsg =
      typeof errorMessage === "string" && errorMessage
        ? errorMessage.slice(0, 500)
        : "Local executor failed to run the AI command.";

    const finished = await this.store.finishAiCommand({
      commandId,
      deviceId,
      status: "failed",
      errorCode: safeCode,
      errorMessage: safeMsg,
      updatedAt: new Date(this.now()).toISOString(),
    });
    if (!finished.ok) return;
    this.inMemoryPayloads.delete(commandId);

    await recordAiAudit(this.store, this.now, {
      vaultId,
      clientId: cmd.clientId,
      actorDeviceId: deviceId,
      commandId,
      eventType: "ai_command_failed",
      detail: `op=${cmd.operation} code=${safeCode}`,
    });

    const waiter = this.waiters.get(commandId);
    if (waiter) {
      clearTimeout(waiter.timer);
      this.waiters.delete(commandId);
      waiter.reject(new AiCommandError(safeCode, safeMsg, { commandId }));
    }
  }

  async flushPendingForDevice(vaultId, deviceId) {
    const cap = this.deviceRegistry
      .getLiveDevicesForVault(vaultId)
      .find((d) => d.deviceId === deviceId);
    if (!cap || !cap.aiEnabled || !cap.e2eeUnlocked) return;

    const pending = await this.store.listPendingAiCommandsForVault(vaultId, this.now());
    for (const cmd of pending) {
      const requiresWrite =
        cmd.operation === "create_note" ||
        cmd.operation === "append_note" ||
        cmd.operation === "update_note";
      if (requiresWrite && !cap.allowWrites) continue;
      if (cmd.status === "queued" || (cmd.status === "dispatched" && (!cmd.targetDeviceId || cmd.targetDeviceId === deviceId))) {
        const sent = this.wsHub.sendToDevice(vaultId, deviceId, this.buildDispatchEnvelope(cmd));
        if (sent && cmd.status === "queued") {
          await this.store.markAiCommandDispatched(
            cmd.id,
            deviceId,
            new Date(this.now()).toISOString(),
          );
        }
      }
    }
  }

  async listPendingCommandsForDevice(vaultId, deviceId) {
    let cap = this.deviceRegistry
      .getLiveDevicesForVault(vaultId)
      .find((d) => d.deviceId === deviceId);
    if (!cap) {
      const persisted = await this.store.listAiDeviceCapabilitiesForVault(vaultId);
      cap = persisted.find((d) => d.deviceId === deviceId);
    }
    if (!cap || !cap.aiEnabled || !cap.e2eeUnlocked) {
      return [];
    }

    const pending = await this.store.listPendingAiCommandsForVault(vaultId, this.now());
    const deliverable = [];
    for (const cmd of pending) {
      if (cmd.claimedByDeviceId) continue;
      const requiresWrite =
        cmd.operation === "create_note" ||
        cmd.operation === "append_note" ||
        cmd.operation === "update_note";
      if (requiresWrite && !cap.allowWrites) continue;
      if (!this.inMemoryPayloads.has(cmd.id)) continue;
      if (cmd.status === "queued" || (cmd.status === "dispatched" && (!cmd.targetDeviceId || cmd.targetDeviceId === deviceId))) {
        if (cmd.status === "queued") {
          await this.store.markAiCommandDispatched(
            cmd.id,
            deviceId,
            new Date(this.now()).toISOString(),
          );
        }
        deliverable.push(this.buildDispatchEnvelope(cmd).command);
      }
    }
    return deliverable;
  }

  async handleDeviceDisconnect(vaultId, deviceId) {
    await this.deviceRegistry.markDeviceOffline(vaultId, deviceId);
    const pending = await this.store.listPendingAiCommandsForVault(vaultId, this.now());
    for (const cmd of pending) {
      if (cmd.targetDeviceId !== deviceId || cmd.claimedByDeviceId) continue;
      const requiresWrite =
        cmd.operation === "create_note" ||
        cmd.operation === "append_note" ||
        cmd.operation === "update_note";
      const fallback = this.deviceRegistry.selectExecutorDevice(vaultId, {
        requireWrite: requiresWrite,
      });
      if (fallback) {
        const sent = this.wsHub.sendToDevice(
          vaultId,
          fallback.deviceId,
          this.buildDispatchEnvelope(cmd),
        );
        if (sent) {
          await this.store.markAiCommandDispatched(
            cmd.id,
            fallback.deviceId,
            new Date(this.now()).toISOString(),
          );
        }
      }
    }
  }

  async cancelClientCommands(clientId) {
    const cancelledIds = await this.store.cancelPendingAiCommandsForClient(
      clientId,
      new Date(this.now()).toISOString(),
    );
    for (const commandId of cancelledIds) {
      this.inMemoryPayloads.delete(commandId);
      const waiter = this.waiters.get(commandId);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.waiters.delete(commandId);
        waiter.reject(
          new AiCommandError("client_revoked", "OAuth client authorization was revoked.", {
            commandId,
          }),
        );
      }
    }
  }

  close() {
    for (const [, waiter] of this.waiters.entries()) {
      clearTimeout(waiter.timer);
      waiter.reject(new AiCommandError("server_shutting_down", "Synora server closed."));
    }
    this.waiters.clear();
    this.inMemoryPayloads.clear();
  }
}

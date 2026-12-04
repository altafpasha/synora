import type { DiagnosticLogger } from "./diagnostics.ts";
import {
  createConflictCopyPath,
  isPathExcluded,
  sha256HexBrowser,
} from "./filters.ts";
import {
  enqueueDeleteOp,
  enqueueUpsertOp,
  reconcileCompletedOp,
} from "./queue.ts";
import type {
  LocalSyncRecord,
  PendingSyncOp,
  RemoteChangeRecord,
  SyncPhase,
  SyncStateSnapshot,
  SyncTransport,
  VaultAdapter,
  VaultCryptoAdapter,
} from "./types";

export interface SyncRunSummary {
  uploaded: number;
  downloaded: number;
  conflicts: number;
  errors: number;
  lastError: string | null;
  phase: SyncPhase;
}

export interface VaultSyncEngineOptions {
  vault: VaultAdapter;
  transport: SyncTransport;
  state: SyncStateSnapshot;
  deviceName: string;
  cryptoProvider?: VaultCryptoAdapter | null;
  diagnostics?: DiagnosticLogger;
  onPhaseChange?: (phase: SyncPhase) => void;
  onPersistState: (state: SyncStateSnapshot) => Promise<void>;
  onRemoteWriteStart?: (path: string) => void;
  onRemoteWriteEnd?: (path: string) => void;
  onNotice?: (message: string) => void;
  now?: () => Date;
}

/**
 * Bidirectional incremental vault sync engine with content-hash scanning,
 * race-safe persisted offline queue, remote-write loop prevention,
 * optional end-to-end encryption, and non-destructive conflict preservation.
 */
export class VaultSyncEngine {
  private readonly vault: VaultAdapter;
  private readonly transport: SyncTransport;
  readonly state: SyncStateSnapshot;
  private readonly deviceName: string;
  private readonly cryptoProvider: VaultCryptoAdapter | null;
  private readonly diagnostics?: DiagnosticLogger;
  private readonly onPhaseChange?: (phase: SyncPhase) => void;
  private readonly onPersistState: (state: SyncStateSnapshot) => Promise<void>;
  private readonly onRemoteWriteStart?: (path: string) => void;
  private readonly onRemoteWriteEnd?: (path: string) => void;
  private readonly onNotice?: (message: string) => void;
  private readonly now: () => Date;

  private activeSync: Promise<SyncRunSummary> | null = null;
  private rerunRequested = false;

  constructor(options: VaultSyncEngineOptions) {
    this.vault = options.vault;
    this.transport = options.transport;
    this.state = options.state;
    this.deviceName = options.deviceName;
    this.cryptoProvider = options.cryptoProvider ?? null;
    this.diagnostics = options.diagnostics;
    this.onPhaseChange = options.onPhaseChange;
    this.onPersistState = options.onPersistState;
    this.onRemoteWriteStart = options.onRemoteWriteStart;
    this.onRemoteWriteEnd = options.onRemoteWriteEnd;
    this.onNotice = options.onNotice;
    this.now = options.now ?? (() => new Date());
  }

  async syncNow(): Promise<SyncRunSummary> {
    if (this.activeSync) {
      this.rerunRequested = true;
      return this.activeSync;
    }

    const execute = async (): Promise<SyncRunSummary> => {
      const totals: SyncRunSummary = {
        uploaded: 0,
        downloaded: 0,
        conflicts: 0,
        errors: 0,
        lastError: null,
        phase: "up_to_date",
      };
      do {
        this.rerunRequested = false;
        const pass = await this.runSinglePass();
        totals.uploaded += pass.uploaded;
        totals.downloaded += pass.downloaded;
        totals.conflicts += pass.conflicts;
        totals.errors += pass.errors;
        if (pass.lastError) totals.lastError = pass.lastError;
        totals.phase = pass.phase;
      } while (this.rerunRequested);
      return totals;
    };

    this.activeSync = execute().finally(() => {
      this.activeSync = null;
    });
    return this.activeSync;
  }

  private async runSinglePass(): Promise<SyncRunSummary> {
    const summary: SyncRunSummary = {
      uploaded: 0,
      downloaded: 0,
      conflicts: 0,
      errors: 0,
      lastError: null,
      phase: "up_to_date",
    };

    this.onPhaseChange?.("scanning");
    await this.reconcileLocalFiles();

    this.onPhaseChange?.("downloading");
    const pullResult = await this.pullRemoteChanges();
    summary.downloaded += pullResult.downloaded;
    summary.conflicts += pullResult.conflicts;

    if (this.state.pendingQueue.length > 0) {
      this.onPhaseChange?.("uploading");
    }
    const pushResult = await this.flushPendingQueue();
    summary.uploaded += pushResult.uploaded;
    summary.conflicts += pushResult.conflicts;
    summary.errors += pushResult.errors;
    summary.lastError = pushResult.lastError;

    // If a conflict copy was just generated during push or pull, try flushing it immediately.
    if (
      summary.errors === 0 &&
      this.state.pendingQueue.some((op) => op.status === "pending")
    ) {
      this.onPhaseChange?.("uploading");
      const followUp = await this.flushPendingQueue();
      summary.uploaded += followUp.uploaded;
      summary.conflicts += followUp.conflicts;
      summary.errors += followUp.errors;
      if (followUp.lastError) summary.lastError = followUp.lastError;
    }

    if (summary.conflicts > 0) {
      summary.phase = "conflict";
    } else if (summary.errors > 0) {
      summary.phase = "failed";
    } else {
      summary.phase = "up_to_date";
    }

    this.state.lastSyncAt = this.now().toISOString();
    this.state.lastConflictCount = summary.conflicts;
    this.state.lastSyncError = summary.lastError;
    await this.onPersistState(this.state);
    this.diagnostics?.log("persist", "Saved sync pass state", {
      uploaded: summary.uploaded,
      downloaded: summary.downloaded,
      conflicts: summary.conflicts,
      errors: summary.errors,
      lastSeq: this.state.lastSeq,
      pending: this.state.pendingQueue.length,
    });

    this.onPhaseChange?.(summary.phase);

    if (summary.conflicts > 0) {
      this.onNotice?.(
        `Synora detected ${summary.conflicts} conflict ${summary.conflicts === 1 ? "copy" : "copies"} and preserved your notes safely.`,
      );
    }

    return summary;
  }

  /**
   * Scan all eligible vault files and detect changes reliably by content hash
   * (never relying solely on timestamps).
   */
  async reconcileLocalFiles(): Promise<void> {
    const diskFiles = await this.vault.listFiles();
    const diskByPath = new Map(diskFiles.map((f) => [f.path, f]));
    const queuedByPath = new Map(this.state.pendingQueue.map((op) => [op.path, op]));
    const queuedOldPaths = new Set(
      this.state.pendingQueue.map((op) => op.oldPath).filter((p): p is string => Boolean(p)),
    );

    let changed = false;

    for (const file of diskFiles) {
      if (isPathExcluded(file.path, this.state.excludePatterns)) {
        this.diagnostics?.log("filter", "Excluded vault file during scan", { path: file.path });
        continue;
      }

      const read = await this.vault.readFile(file.path);
      if (!read) continue;
      const diskHash = await sha256HexBrowser(read.bytes);
      const tracked = this.state.syncedFiles[file.path];
      const existingQueued = queuedByPath.get(file.path);

      if (existingQueued) {
        // If disk changed again since it was queued, refresh the queued contentHash.
        if (existingQueued.op === "upsert" && existingQueued.contentHash !== diskHash) {
          this.state.pendingQueue = enqueueUpsertOp(this.state.pendingQueue, {
            path: file.path,
            contentHash: diskHash,
            tracked,
            nowIso: this.now().toISOString(),
          });
          changed = true;
        }
        continue;
      }

      if (!tracked) {
        this.state.pendingQueue = enqueueUpsertOp(this.state.pendingQueue, {
          path: file.path,
          contentHash: diskHash,
          nowIso: this.now().toISOString(),
        });
        this.diagnostics?.log("queue", "Queued untracked local file for upload", {
          path: file.path,
          hashPrefix: diskHash.slice(0, 12),
          size: read.size,
        });
        changed = true;
        continue;
      }

      if (diskHash !== tracked.contentHash) {
        this.state.pendingQueue = enqueueUpsertOp(this.state.pendingQueue, {
          path: file.path,
          contentHash: diskHash,
          tracked,
          nowIso: this.now().toISOString(),
        });
        this.diagnostics?.log("queue", "Detected modified local file via content hash", {
          path: file.path,
          expectedRevision: tracked.revision,
          hashPrefix: diskHash.slice(0, 12),
        });
        changed = true;
      } else if (read.size !== tracked.size || Math.trunc(read.mtimeMs) !== Math.trunc(tracked.mtimeMs)) {
        tracked.size = read.size;
        tracked.mtimeMs = read.mtimeMs;
        changed = true;
      }
    }

    for (const [trackedPath, tracked] of Object.entries(this.state.syncedFiles)) {
      if (isPathExcluded(trackedPath, this.state.excludePatterns)) continue;
      if (diskByPath.has(trackedPath)) continue;
      if (queuedByPath.has(trackedPath) || queuedOldPaths.has(trackedPath)) continue;

      this.state.pendingQueue = enqueueDeleteOp(this.state.pendingQueue, {
        path: trackedPath,
        tracked,
        nowIso: this.now().toISOString(),
      });
      this.diagnostics?.log("queue", "Queued missing tracked file for deletion", {
        path: trackedPath,
        expectedRevision: tracked.revision,
      });
      changed = true;
    }

    if (changed) {
      await this.onPersistState(this.state);
    }
  }

  private async pullRemoteChanges(): Promise<{ downloaded: number; conflicts: number }> {
    let downloaded = 0;
    let conflicts = 0;

    while (true) {
      const response = await this.transport.getChanges(this.state.lastSeq, 200);
      this.diagnostics?.log("download", "Fetched remote change batch", {
        since: this.state.lastSeq,
        count: response.changes.length,
        latestSeq: response.latestSeq,
        hasMore: response.hasMore,
      });

      for (const change of response.changes) {
        const outcome = await this.applyRemoteChange(change);
        if (outcome.applied) downloaded += 1;
        if (outcome.conflict) conflicts += 1;
        this.state.lastSeq = Math.max(this.state.lastSeq, change.seq);
      }

      if (response.latestSeq > this.state.lastSeq && !response.hasMore) {
        this.state.lastSeq = response.latestSeq;
      }

      await this.onPersistState(this.state);
      if (!response.hasMore) break;
    }

    return { downloaded, conflicts };
  }

  private findTrackedByFileId(fileId: string): LocalSyncRecord | null {
    for (const rec of Object.values(this.state.syncedFiles)) {
      if (rec.fileId === fileId) return rec;
    }
    return null;
  }

  private async saveConflictCopy(originalPath: string, localBytes: ArrayBuffer): Promise<string> {
    const existing = new Set((await this.vault.listFiles()).map((f) => f.path));
    const conflictPath = createConflictCopyPath(originalPath, this.deviceName, this.now(), existing);
    await this.writeRemoteSafe(conflictPath, localBytes);
    const conflictHash = await sha256HexBrowser(localBytes);
    this.state.pendingQueue = enqueueUpsertOp(this.state.pendingQueue, {
      path: conflictPath,
      contentHash: conflictHash,
      nowIso: this.now().toISOString(),
    });
    this.diagnostics?.log("queue", "Created and queued conflict copy", {
      originalPath,
      conflictPath,
    });
    return conflictPath;
  }

  private async writeRemoteSafe(
    filePath: string,
    bytes: ArrayBuffer,
  ): Promise<{ size: number; mtimeMs: number }> {
    this.onRemoteWriteStart?.(filePath);
    try {
      return await this.vault.writeFile(filePath, bytes);
    } finally {
      this.onRemoteWriteEnd?.(filePath);
    }
  }

  private async deleteRemoteSafe(filePath: string): Promise<void> {
    this.onRemoteWriteStart?.(filePath);
    try {
      await this.vault.deleteFile(filePath);
    } finally {
      this.onRemoteWriteEnd?.(filePath);
    }
  }

  private async decodeRemoteChange(
    change: RemoteChangeRecord,
  ): Promise<{ plainPath: string; targetHash: string } | null> {
    if (this.cryptoProvider) {
      if (!change.encryptedMeta) {
        throw new Error("Encrypted vault received unencrypted file metadata.");
      }
      const meta = await this.cryptoProvider.decryptMeta(change.encryptedMeta);
      return { plainPath: meta.path, targetHash: meta.plaintextHash };
    }
    if (!change.contentHash) return null;
    return { plainPath: change.path, targetHash: change.contentHash };
  }

  private async downloadRemotePlainBytes(change: RemoteChangeRecord): Promise<ArrayBuffer> {
    if (!change.contentHash) {
      throw new Error("Remote file change has no contentHash.");
    }
    const raw = await this.transport.downloadBlob(change.contentHash);
    if (this.cryptoProvider) {
      return this.cryptoProvider.decryptBytes(raw);
    }
    return raw;
  }

  private async applyRemoteChange(
    change: RemoteChangeRecord,
  ): Promise<{ applied: boolean; conflict: boolean }> {
    const trackedById = this.findTrackedByFileId(change.fileId);

    // Remote deletion tombstone.
    if (change.deletedAt !== null) {
      const targetPath = trackedById?.path ?? (this.cryptoProvider ? null : change.path);
      if (!targetPath || isPathExcluded(targetPath, this.state.excludePatterns)) {
        return { applied: false, conflict: false };
      }
      const tracked = trackedById ?? this.state.syncedFiles[targetPath];
      if (tracked && tracked.fileId === change.fileId && change.revision <= tracked.revision) {
        return { applied: false, conflict: false };
      }

      const local = await this.vault.readFile(targetPath);
      if (local) {
        const localHash = await sha256HexBrowser(local.bytes);
        if (tracked && localHash === tracked.contentHash) {
          await this.deleteRemoteSafe(targetPath);
          delete this.state.syncedFiles[targetPath];
          this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== targetPath);
          this.diagnostics?.log("download", "Applied remote deletion", {
            path: targetPath,
            revision: change.revision,
          });
          return { applied: true, conflict: false };
        }
        await this.saveConflictCopy(targetPath, local.bytes);
        await this.deleteRemoteSafe(targetPath);
        delete this.state.syncedFiles[targetPath];
        this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== targetPath);
        return { applied: true, conflict: true };
      }

      if (tracked) {
        delete this.state.syncedFiles[tracked.path];
      }
      this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== targetPath);
      return { applied: false, conflict: false };
    }

    const decoded = await this.decodeRemoteChange(change);
    if (!decoded) return { applied: false, conflict: false };
    const { plainPath, targetHash } = decoded;

    if (isPathExcluded(plainPath, this.state.excludePatterns)) {
      this.diagnostics?.log("filter", "Ignored remote change for excluded path", { path: plainPath });
      return { applied: false, conflict: false };
    }

    const trackedAtPath = this.state.syncedFiles[plainPath];
    const alreadyKnown = trackedById ?? trackedAtPath;
    if (alreadyKnown && alreadyKnown.fileId === change.fileId && change.revision <= alreadyKnown.revision) {
      return { applied: false, conflict: false };
    }

    let hadConflict = false;
    if (trackedById && trackedById.path !== plainPath) {
      const oldLocal = await this.vault.readFile(trackedById.path);
      if (oldLocal) {
        const oldHash = await sha256HexBrowser(oldLocal.bytes);
        if (oldHash !== trackedById.contentHash) {
          await this.saveConflictCopy(trackedById.path, oldLocal.bytes);
          hadConflict = true;
        }
        await this.deleteRemoteSafe(trackedById.path);
      }
      delete this.state.syncedFiles[trackedById.path];
      this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== trackedById.path);
    }

    const existingLocal = await this.vault.readFile(plainPath);
    if (existingLocal) {
      const localHash = await sha256HexBrowser(existingLocal.bytes);
      if (localHash === targetHash) {
        this.state.syncedFiles[plainPath] = {
          fileId: change.fileId,
          path: plainPath,
          revision: change.revision,
          contentHash: targetHash,
          size: existingLocal.size,
          mtimeMs: existingLocal.mtimeMs,
        };
        this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== plainPath);
        return { applied: false, conflict: hadConflict };
      }

      const baseline = trackedAtPath ?? trackedById;
      const isCleanLocal = baseline && localHash === baseline.contentHash;
      if (!isCleanLocal) {
        await this.saveConflictCopy(plainPath, existingLocal.bytes);
        hadConflict = true;
      }
    }

    const remotePlainBytes = await this.downloadRemotePlainBytes(change);
    const actualPlainHash = await sha256HexBrowser(remotePlainBytes);
    if (actualPlainHash !== targetHash) {
      throw new Error(`Decrypted content integrity check failed for ${plainPath}.`);
    }
    const stat = await this.writeRemoteSafe(plainPath, remotePlainBytes);
    this.state.syncedFiles[plainPath] = {
      fileId: change.fileId,
      path: plainPath,
      revision: change.revision,
      contentHash: targetHash,
      size: stat.size,
      mtimeMs: stat.mtimeMs,
    };
    this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== plainPath);
    this.diagnostics?.log("download", "Downloaded and wrote remote file", {
      path: plainPath,
      revision: change.revision,
      seq: change.seq,
      size: stat.size,
    });
    return { applied: true, conflict: hadConflict };
  }

  private async flushPendingQueue(): Promise<{
    uploaded: number;
    conflicts: number;
    errors: number;
    lastError: string | null;
  }> {
    let uploaded = 0;
    let conflicts = 0;
    let errors = 0;
    let lastError: string | null = null;

    const opIds = this.state.pendingQueue.map((item) => item.id);

    for (const opId of opIds) {
      const op: PendingSyncOp | undefined = this.state.pendingQueue.find((item) => item.id === opId);
      if (!op) continue;

      if (isPathExcluded(op.path, this.state.excludePatterns)) {
        this.state.pendingQueue = this.state.pendingQueue.filter((item) => item.id !== op.id);
        continue;
      }

      op.status = "processing";
      await this.onPersistState(this.state);

      if (op.op === "upsert") {
        const local = await this.vault.readFile(op.path);
        if (!local) {
          this.state.pendingQueue = this.state.pendingQueue.filter((item) => item.id !== op.id);
          continue;
        }

        const plainHash = await sha256HexBrowser(local.bytes);
        const tracked = this.state.syncedFiles[op.path];
        if (
          tracked &&
          tracked.contentHash === plainHash &&
          (!op.oldPath || op.oldPath === op.path)
        ) {
          // Local file already matches last confirmed server state; drop redundant op.
          this.state.pendingQueue = reconcileCompletedOp(
            this.state.pendingQueue,
            op.id,
            op.path,
            { fileId: tracked.fileId, revision: tracked.revision },
          );
          continue;
        }

        op.contentHash = plainHash;

        try {
          let uploadBytes = local.bytes;
          let uploadHash = plainHash;
          let commitPath = op.path;
          let encryptedMeta: string | null = null;

          if (this.cryptoProvider) {
            uploadBytes = await this.cryptoProvider.encryptBytes(local.bytes);
            uploadHash = await sha256HexBrowser(uploadBytes);
            commitPath = await this.cryptoProvider.blindPath(op.path);
            encryptedMeta = await this.cryptoProvider.encryptMeta({
              path: op.path,
              size: local.size,
              mtimeMs: local.mtimeMs,
              plaintextHash: plainHash,
            });
          }

          this.diagnostics?.log("upload", "Uploading file blob and committing mutation", {
            path: op.path,
            expectedRevision: op.expectedRevision,
            size: uploadBytes.byteLength,
            hashPrefix: uploadHash.slice(0, 12),
            retryCount: op.retryCount,
          });

          await this.transport.uploadBlob(uploadHash, uploadBytes);
          const commit = await this.transport.commitMutation({
            op: "upsert",
            fileId: op.fileId,
            path: commitPath,
            expectedRevision: op.expectedRevision,
            contentHash: uploadHash,
            size: uploadBytes.byteLength,
            mtimeMs: local.mtimeMs,
            encryptedMeta,
          });

          this.diagnostics?.log("response", "Received commit response", {
            path: op.path,
            status: commit.status,
            ok: commit.ok,
            revision: commit.file?.revision ?? null,
            seq: commit.file?.seq ?? null,
            error: commit.error ?? null,
          });

          if (commit.ok && commit.file) {
            if (op.oldPath && op.oldPath !== op.path) {
              delete this.state.syncedFiles[op.oldPath];
            }
            this.state.syncedFiles[op.path] = {
              fileId: commit.file.fileId,
              path: op.path,
              revision: commit.file.revision,
              contentHash: plainHash,
              size: local.size,
              mtimeMs: local.mtimeMs,
            };
            this.state.pendingQueue = reconcileCompletedOp(
              this.state.pendingQueue,
              op.id,
              op.path,
              { fileId: commit.file.fileId, revision: commit.file.revision },
            );
            if (!commit.convergent) {
              uploaded += 1;
            }
            await this.onPersistState(this.state);
            continue;
          }

          if (commit.status === 409) {
            conflicts += 1;
            await this.resolvePushConflict(op, local.bytes, commit.serverRecord ?? null);
            this.state.pendingQueue = reconcileCompletedOp(
              this.state.pendingQueue,
              op.id,
              op.path,
            );
            await this.onPersistState(this.state);
            continue;
          }

          const message = commit.message || `Commit failed (${commit.status})`;
          this.markOpFailed(op, message);
          errors += 1;
          lastError = message;
          await this.onPersistState(this.state);
          continue;
        } catch (error) {
          const message = error instanceof Error ? error.message : "Upload failed";
          this.markOpFailed(op, message);
          errors += 1;
          lastError = message;
          await this.onPersistState(this.state);
          continue;
        }
      }

      // op.op === "delete"
      try {
        const deletePath = this.cryptoProvider
          ? await this.cryptoProvider.blindPath(op.path)
          : op.path;

        this.diagnostics?.log("upload", "Committing file deletion", {
          path: op.path,
          expectedRevision: op.expectedRevision,
          retryCount: op.retryCount,
        });

        const commit = await this.transport.commitMutation({
          op: "delete",
          fileId: op.fileId,
          path: deletePath,
          expectedRevision: op.expectedRevision,
        });

        this.diagnostics?.log("response", "Received delete commit response", {
          path: op.path,
          status: commit.status,
          ok: commit.ok,
          error: commit.error ?? null,
        });

        if (commit.ok || commit.status === 404) {
          delete this.state.syncedFiles[op.path];
          this.state.pendingQueue = reconcileCompletedOp(
            this.state.pendingQueue,
            op.id,
            op.path,
          );
          if (commit.ok && !commit.convergent) {
            uploaded += 1;
          }
          await this.onPersistState(this.state);
          continue;
        }

        if (commit.status === 409) {
          conflicts += 1;
          this.state.pendingQueue = reconcileCompletedOp(
            this.state.pendingQueue,
            op.id,
            op.path,
          );
          if (commit.serverRecord && !commit.serverRecord.deletedAt && commit.serverRecord.contentHash) {
            const decoded = await this.decodeRemoteChange(commit.serverRecord);
            if (decoded) {
              const remotePlainBytes = await this.downloadRemotePlainBytes(commit.serverRecord);
              const stat = await this.writeRemoteSafe(decoded.plainPath, remotePlainBytes);
              this.state.syncedFiles[decoded.plainPath] = {
                fileId: commit.serverRecord.fileId,
                path: decoded.plainPath,
                revision: commit.serverRecord.revision,
                contentHash: decoded.targetHash,
                size: stat.size,
                mtimeMs: stat.mtimeMs,
              };
            }
          }
          await this.onPersistState(this.state);
          continue;
        }

        const message = commit.message || `Delete commit failed (${commit.status})`;
        this.markOpFailed(op, message);
        errors += 1;
        lastError = message;
        await this.onPersistState(this.state);
      } catch (error) {
        const message = error instanceof Error ? error.message : "Delete failed";
        this.markOpFailed(op, message);
        errors += 1;
        lastError = message;
        await this.onPersistState(this.state);
      }
    }

    return { uploaded, conflicts, errors, lastError };
  }

  private markOpFailed(op: PendingSyncOp, message: string): void {
    op.retryCount += 1;
    op.status = "failed";
    op.lastError = message;
    this.diagnostics?.log("retry", "Sync operation failed and remains queued for retry", {
      path: op.path,
      op: op.op,
      retryCount: op.retryCount,
      error: message,
    });
  }

  private async resolvePushConflict(
    op: PendingSyncOp,
    localBytes: ArrayBuffer,
    serverRecord: RemoteChangeRecord | null,
  ): Promise<void> {
    await this.saveConflictCopy(op.path, localBytes);
    if (serverRecord && !serverRecord.deletedAt && serverRecord.contentHash) {
      const decoded = await this.decodeRemoteChange(serverRecord);
      if (decoded) {
        const remotePlainBytes = await this.downloadRemotePlainBytes(serverRecord);
        const stat = await this.writeRemoteSafe(decoded.plainPath, remotePlainBytes);
        this.state.syncedFiles[decoded.plainPath] = {
          fileId: serverRecord.fileId,
          path: decoded.plainPath,
          revision: serverRecord.revision,
          contentHash: decoded.targetHash,
          size: stat.size,
          mtimeMs: stat.mtimeMs,
        };
        if (op.oldPath && op.oldPath !== decoded.plainPath) {
          delete this.state.syncedFiles[op.oldPath];
        }
        return;
      }
    }

    await this.deleteRemoteSafe(op.path);
    delete this.state.syncedFiles[op.path];
  }
}

import type { LocalSyncRecord, PendingSyncOp } from "./types";

function makeOpId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `op_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Normalize persisted queue items from older plugin versions.
 */
export function normalizePendingQueue(raw: unknown): PendingSyncOp[] {
  if (!Array.isArray(raw)) return [];
  const result: PendingSyncOp[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Partial<PendingSyncOp>;
    if ((rec.op !== "upsert" && rec.op !== "delete") || typeof rec.path !== "string" || !rec.path) {
      continue;
    }
    result.push({
      id: typeof rec.id === "string" && rec.id ? rec.id : makeOpId(),
      op: rec.op,
      path: rec.path,
      oldPath: typeof rec.oldPath === "string" ? rec.oldPath : undefined,
      fileId: typeof rec.fileId === "string" ? rec.fileId : undefined,
      contentHash: typeof rec.contentHash === "string" ? rec.contentHash : undefined,
      expectedRevision:
        typeof rec.expectedRevision === "number" && Number.isInteger(rec.expectedRevision)
          ? rec.expectedRevision
          : 0,
      retryCount:
        typeof rec.retryCount === "number" && Number.isInteger(rec.retryCount) ? rec.retryCount : 0,
      status:
        rec.status === "failed" || rec.status === "processing" || rec.status === "pending"
          ? rec.status === "processing"
            ? "pending"
            : rec.status
          : "pending",
      lastError: typeof rec.lastError === "string" ? rec.lastError : null,
      queuedAt: typeof rec.queuedAt === "string" ? rec.queuedAt : new Date().toISOString(),
    });
  }
  return result;
}

/**
 * Enqueue a file create or modification, coalescing redundant queued ops for the same path.
 */
export function enqueueUpsertOp(
  queue: PendingSyncOp[],
  params: {
    path: string;
    oldPath?: string;
    contentHash?: string;
    tracked?: LocalSyncRecord;
    nowIso?: string;
  },
): PendingSyncOp[] {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const prevSamePath = queue.find((item) => item.path === params.path);

  // Deduplicate if an identical pending upsert is already queued for this exact hash.
  if (
    prevSamePath &&
    prevSamePath.op === "upsert" &&
    prevSamePath.status === "pending" &&
    params.contentHash &&
    prevSamePath.contentHash === params.contentHash
  ) {
    return queue;
  }

  const next = queue.filter((item) => item.path !== params.path);
  const fileId = params.tracked?.fileId ?? prevSamePath?.fileId;
  const expectedRevision = params.tracked?.revision ?? prevSamePath?.expectedRevision ?? 0;

  next.push({
    id: makeOpId(),
    op: "upsert",
    path: params.path,
    oldPath: params.oldPath ?? prevSamePath?.oldPath,
    fileId,
    contentHash: params.contentHash,
    expectedRevision,
    retryCount: 0,
    status: "pending",
    lastError: null,
    queuedAt: nowIso,
  });
  return next;
}

/**
 * Enqueue a file deletion, dropping pending upserts if the file was never synced to server.
 */
export function enqueueDeleteOp(
  queue: PendingSyncOp[],
  params: {
    path: string;
    tracked?: LocalSyncRecord;
    nowIso?: string;
  },
): PendingSyncOp[] {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const prevSamePath = queue.find((item) => item.path === params.path);
  const next = queue.filter((item) => item.path !== params.path);

  const fileId = params.tracked?.fileId ?? prevSamePath?.fileId;
  const expectedRevision = params.tracked?.revision ?? prevSamePath?.expectedRevision ?? 0;

  // Never synced to the server yet: deleting offline cancels out cleanly.
  if (!fileId && expectedRevision === 0) {
    return next;
  }

  next.push({
    id: makeOpId(),
    op: "delete",
    path: params.path,
    fileId,
    expectedRevision,
    retryCount: 0,
    status: "pending",
    lastError: null,
    queuedAt: nowIso,
  });
  return next;
}

/**
 * Enqueue a file rename while preserving stable fileId and expectedRevision.
 */
export function enqueueRenameOp(
  queue: PendingSyncOp[],
  params: {
    oldPath: string;
    newPath: string;
    contentHash?: string;
    trackedOld?: LocalSyncRecord;
    nowIso?: string;
  },
): PendingSyncOp[] {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const prevOld = queue.find((item) => item.path === params.oldPath);
  const next = queue.filter(
    (item) => item.path !== params.oldPath && item.path !== params.newPath,
  );

  const fileId = params.trackedOld?.fileId ?? prevOld?.fileId;
  const expectedRevision = params.trackedOld?.revision ?? prevOld?.expectedRevision ?? 0;

  next.push({
    id: makeOpId(),
    op: "upsert",
    path: params.newPath,
    oldPath: prevOld?.oldPath ?? params.oldPath,
    fileId,
    contentHash: params.contentHash ?? prevOld?.contentHash,
    expectedRevision,
    retryCount: 0,
    status: "pending",
    lastError: null,
    queuedAt: nowIso,
  });
  return next;
}

/**
 * Remove a completed operation by ID, or rebase any newer concurrent operation
 * that superseded it while the network request was in flight.
 */
export function reconcileCompletedOp(
  queue: PendingSyncOp[],
  completedOpId: string,
  committedPath: string,
  committedFile?: { fileId: string; revision: number },
): PendingSyncOp[] {
  const exactMatch = queue.some((item) => item.id === completedOpId);
  if (exactMatch) {
    return queue.filter((item) => item.id !== completedOpId);
  }
  if (!committedFile) return queue;

  return queue.map((item) => {
    if (item.path === committedPath || item.oldPath === committedPath) {
      return {
        ...item,
        fileId: committedFile.fileId,
        expectedRevision: committedFile.revision,
      };
    }
    return item;
  });
}

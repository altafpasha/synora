import type { LocalSyncRecord, PendingSyncOp } from "./types";

function makeOpId(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `op_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Enqueue a file create or modification, coalescing redundant queued ops for the same path.
 */
export function enqueueUpsertOp(
  queue: PendingSyncOp[],
  params: {
    path: string;
    oldPath?: string;
    tracked?: LocalSyncRecord;
    nowIso?: string;
  },
): PendingSyncOp[] {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const next = queue.filter((item) => item.path !== params.path);

  // Preserve fileId and expectedRevision from an earlier queued rename/upsert if present.
  const prevSamePath = queue.find((item) => item.path === params.path);
  const fileId = params.tracked?.fileId ?? prevSamePath?.fileId;
  const expectedRevision = params.tracked?.revision ?? prevSamePath?.expectedRevision ?? 0;

  next.push({
    id: makeOpId(),
    op: "upsert",
    path: params.path,
    oldPath: params.oldPath ?? prevSamePath?.oldPath,
    fileId,
    expectedRevision,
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
    expectedRevision,
    queuedAt: nowIso,
  });
  return next;
}

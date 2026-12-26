import { generateId } from "../crypto.js";

/**
 * Record metadata-only AI audit events.
 * Note bodies, plaintext excerpts, and bearer credentials must never be passed in `detail`.
 */
export async function recordAiAudit(store, now, event) {
  await store.appendAiAuditEvent({
    id: generateId("aiaud"),
    vaultId: event.vaultId ?? null,
    clientId: event.clientId ?? null,
    eventType: event.eventType,
    actorDeviceId: event.actorDeviceId ?? null,
    commandId: event.commandId ?? null,
    detail: event.detail ? String(event.detail).slice(0, 256) : null,
    createdAt: new Date(now()).toISOString(),
  });
}

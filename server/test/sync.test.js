import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import WebSocket from "ws";
import { buildApp } from "../src/app.js";
import { sha256Hex } from "../src/crypto.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async function uploadAndCommit(app, token, params) {
  const bytes = Buffer.isBuffer(params.content)
    ? params.content
    : Buffer.from(params.content, "utf8");
  const contentHash = sha256Hex(bytes);

  const blobRes = await app.inject({
    method: "PUT",
    url: `/api/sync/blobs/${contentHash}`,
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/octet-stream",
    },
    payload: bytes,
  });
  assert.ok(blobRes.statusCode === 200 || blobRes.statusCode === 201);

  return app.inject({
    method: "POST",
    url: "/api/sync/commit",
    headers: { authorization: `Bearer ${token}` },
    payload: {
      op: "upsert",
      fileId: params.fileId,
      path: params.path,
      expectedRevision: params.expectedRevision ?? 0,
      contentHash,
      size: bytes.byteLength,
      mtimeMs: params.mtimeMs ?? 1733330000000,
    },
  });
}

describe("Synora M5 sync API", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it("uploads, pulls incremental changes, renames preserving fileId, and deletes with tombstones", async () => {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-sync-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir, logger: false });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const laptop = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Notes", deviceName: "Laptop", platform: "desktop" },
      })
    ).json();

    const start = (
      await app.inject({
        method: "POST",
        url: "/api/pair/start",
        headers: { authorization: `Bearer ${laptop.deviceToken}` },
      })
    ).json();

    const phone = (
      await app.inject({
        method: "POST",
        url: "/api/pair/complete",
        payload: { pairingCode: start.pairingCode, deviceName: "Phone", platform: "android" },
      })
    ).json();

    // Create markdown note + binary PNG attachment on laptop.
    const noteCreate = await uploadAndCommit(app, laptop.deviceToken, {
      path: "Inbox/Hello.md",
      content: "# Hello Synora\n",
      expectedRevision: 0,
    });
    assert.equal(noteCreate.statusCode, 201);
    const noteRecord = noteCreate.json().file;
    assert.equal(noteRecord.revision, 1);
    assert.equal(noteRecord.seq, 1);

    const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const attCreate = await uploadAndCommit(app, laptop.deviceToken, {
      path: "Attachments/image.png",
      content: pngBytes,
      expectedRevision: 0,
    });
    assert.equal(attCreate.statusCode, 201);

    // Phone pulls changes since 0.
    const pull1 = (
      await app.inject({
        method: "GET",
        url: "/api/sync/changes?since=0",
        headers: { authorization: `Bearer ${phone.deviceToken}` },
      })
    ).json();
    assert.equal(pull1.latestSeq, 2);
    assert.equal(pull1.changes.length, 2);

    const fetchedPng = await app.inject({
      method: "GET",
      url: `/api/sync/blobs/${sha256Hex(pngBytes)}`,
      headers: { authorization: `Bearer ${phone.deviceToken}` },
    });
    assert.equal(fetchedPng.statusCode, 200);
    assert.deepEqual(fetchedPng.rawPayload, pngBytes);

    // Rename note on phone preserving fileId.
    const renameRes = await uploadAndCommit(app, phone.deviceToken, {
      fileId: noteRecord.fileId,
      path: "Archive/HelloRenamed.md",
      content: "# Hello Synora\nUpdated on phone.\n",
      expectedRevision: noteRecord.revision,
    });
    assert.equal(renameRes.statusCode, 201);
    const renamed = renameRes.json().file;
    assert.equal(renamed.fileId, noteRecord.fileId);
    assert.equal(renamed.path, "Archive/HelloRenamed.md");
    assert.equal(renamed.revision, 2);

    // Delete on laptop produces a tombstone.
    const delRes = await app.inject({
      method: "POST",
      url: "/api/sync/commit",
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
      payload: {
        op: "delete",
        fileId: renamed.fileId,
        path: renamed.path,
        expectedRevision: renamed.revision,
      },
    });
    assert.equal(delRes.statusCode, 201);
    const tombstone = delRes.json().file;
    assert.ok(tombstone.deletedAt);
    assert.equal(tombstone.revision, 3);

    const pull2 = (
      await app.inject({
        method: "GET",
        url: `/api/sync/changes?since=${pull1.latestSeq}`,
        headers: { authorization: `Bearer ${phone.deviceToken}` },
      })
    ).json();
    assert.equal(pull2.changes.length, 1);
    assert.equal(pull2.changes[0].fileId, noteRecord.fileId);
    assert.ok(pull2.changes[0].deletedAt);
  });

  it("detects concurrent edit conflicts instead of silently overwriting", async () => {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-conflict-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir, logger: false });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const deviceA = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Notes", deviceName: "A" },
      })
    ).json();

    const v1 = (
      await uploadAndCommit(app, deviceA.deviceToken, {
        path: "Shared.md",
        content: "Version 1",
        expectedRevision: 0,
      })
    ).json().file;

    // Device A advances to revision 2.
    const v2 = await uploadAndCommit(app, deviceA.deviceToken, {
      fileId: v1.fileId,
      path: "Shared.md",
      content: "Version 2 from A",
      expectedRevision: 1,
    });
    assert.equal(v2.statusCode, 201);

    // Offline client tries to commit against stale revision 1 -> must get 409 conflict.
    const stalePush = await uploadAndCommit(app, deviceA.deviceToken, {
      fileId: v1.fileId,
      path: "Shared.md",
      content: "Offline edit from B",
      expectedRevision: 1,
    });
    assert.equal(stalePush.statusCode, 409);
    assert.equal(stalePush.json().error, "conflict");
    assert.equal(stalePush.json().serverRecord.revision, 2);

    // Delete against stale revision also returns 409 conflict.
    const staleDel = await app.inject({
      method: "POST",
      url: "/api/sync/commit",
      headers: { authorization: `Bearer ${deviceA.deviceToken}` },
      payload: {
        op: "delete",
        fileId: v1.fileId,
        path: "Shared.md",
        expectedRevision: 1,
      },
    });
    assert.equal(staleDel.statusCode, 409);
  });

  it("rejects path traversal, hash mismatches, and cross-vault blob access, and emits WS notifications", async () => {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-sec-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir, logger: false });
    const address = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const vaultA = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Vault A", deviceName: "A" },
      })
    ).json();

    const vaultB = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Vault B", deviceName: "B" },
      })
    ).json();

    // Hash mismatch rejected.
    const badHash = await app.inject({
      method: "PUT",
      url: `/api/sync/blobs/${"a".repeat(64)}`,
      headers: {
        authorization: `Bearer ${vaultA.deviceToken}`,
        "content-type": "application/octet-stream",
      },
      payload: Buffer.from("actual content", "utf8"),
    });
    assert.equal(badHash.statusCode, 400);
    assert.equal(badHash.json().error, "hash_mismatch");

    // Path traversal rejected.
    const content = Buffer.from("hi", "utf8");
    const hash = sha256Hex(content);
    await app.inject({
      method: "PUT",
      url: `/api/sync/blobs/${hash}`,
      headers: {
        authorization: `Bearer ${vaultA.deviceToken}`,
        "content-type": "application/octet-stream",
      },
      payload: content,
    });
    const traversal = await app.inject({
      method: "POST",
      url: "/api/sync/commit",
      headers: { authorization: `Bearer ${vaultA.deviceToken}` },
      payload: {
        op: "upsert",
        path: "../etc/passwd",
        expectedRevision: 0,
        contentHash: hash,
        size: content.byteLength,
      },
    });
    assert.equal(traversal.statusCode, 400);
    assert.equal(traversal.json().error, "invalid_path");

    // WebSocket receives sync_available broadcast on commit.
    const ws = new WebSocket(address.replace("http://", "ws://") + "/ws");
    const syncEventPromise = new Promise((resolve, reject) => {
      ws.on("open", () => {
        ws.send(JSON.stringify({ type: "auth", token: vaultA.deviceToken }));
      });
      ws.on("message", (buf) => {
        const msg = JSON.parse(buf.toString("utf8"));
        if (msg.type === "welcome") {
          void uploadAndCommit(app, vaultA.deviceToken, {
            path: "Ping.md",
            content: content,
            expectedRevision: 0,
          });
        } else if (msg.type === "sync_available") {
          resolve(msg);
        }
      });
      ws.on("error", reject);
    });

    const syncEvent = await syncEventPromise;
    assert.equal(syncEvent.vaultId, vaultA.vault.id);
    assert.equal(syncEvent.seq, 1);
    ws.close();

    // Cross-vault blob fetch blocked.
    const crossBlob = await app.inject({
      method: "GET",
      url: `/api/sync/blobs/${hash}`,
      headers: { authorization: `Bearer ${vaultB.deviceToken}` },
    });
    assert.equal(crossBlob.statusCode, 404);
  });
});

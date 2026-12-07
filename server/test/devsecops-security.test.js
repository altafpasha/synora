import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { buildApp } from "../src/app.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function buildValidDevicePublicKeys(seed) {
  const mlKem768Pub = `${seed}_mlkem_`.padEnd(1580, "A");
  const x25519Pub = `${seed}_x25519_`.padEnd(44, "B");
  const fingerprint = crypto
    .createHash("sha256")
    .update(`synora-device-fp-v2|${mlKem768Pub}|${x25519Pub}`)
    .digest("hex");
  return {
    suite: "ml-kem-768+x25519",
    mlKem768Pub,
    x25519Pub,
    fingerprint,
  };
}

describe("Synora DevSecOps Security Suite", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it("Authentication: rejects invalid, forged, revoked, and cross-vault credentials", async () => {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-sec-auth-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir, logger: false });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const v1 = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: {
          vaultName: "Vault Alpha",
          deviceName: "Alpha Laptop",
          platform: "desktop",
          publicKeys: buildValidDevicePublicKeys("alpha1"),
        },
      })
    ).json();

    const v2 = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: {
          vaultName: "Vault Beta",
          deviceName: "Beta Laptop",
          platform: "desktop",
          publicKeys: buildValidDevicePublicKeys("beta1"),
        },
      })
    ).json();

    // Missing, forged, or bootstrap-misused tokens across device endpoints
    for (const [method, url] of [
      ["GET", "/api/devices"],
      ["GET", "/api/devices/keys"],
      ["GET", "/api/audit"],
      ["GET", "/api/sync/changes?since=0"],
      ["GET", "/api/e2ee/envelopes/me"],
      ["POST", "/api/pair/start"],
    ]) {
      const noAuth = await app.inject({ method, url });
      assert.equal(noAuth.statusCode, 401);

      const badToken = await app.inject({
        method,
        url,
        headers: { authorization: "Bearer syn_dev_forged_invalid_token" },
      });
      assert.equal(badToken.statusCode, 401);

      const bootstrapMisuse = await app.inject({
        method,
        url,
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
      });
      assert.equal(bootstrapMisuse.statusCode, 401);
    }

    // Cross-vault device access, revocation, key verification, and blob isolation
    const pairA = (
      await app.inject({
        method: "POST",
        url: "/api/pair/start",
        headers: { authorization: `Bearer ${v1.deviceToken}` },
      })
    ).json();
    const devA2 = (
      await app.inject({
        method: "POST",
        url: "/api/pair/complete",
        payload: {
          pairingCode: pairA.pairingCode,
          deviceName: "Alpha Phone",
          platform: "android",
          publicKeys: buildValidDevicePublicKeys("alpha2"),
        },
      })
    ).json();

    const crossVerify = await app.inject({
      method: "POST",
      url: `/api/devices/${devA2.device.id}/verify`,
      headers: { authorization: `Bearer ${v2.deviceToken}` },
    });
    assert.equal(crossVerify.statusCode, 404);

    const crossRevoke = await app.inject({
      method: "POST",
      url: `/api/devices/${devA2.device.id}/revoke`,
      headers: { authorization: `Bearer ${v2.deviceToken}` },
    });
    assert.equal(crossRevoke.statusCode, 404);

    // Revoke devA2 legitimately and verify token immediately stops working
    const legitRevoke = await app.inject({
      method: "POST",
      url: `/api/devices/${devA2.device.id}/revoke`,
      headers: { authorization: `Bearer ${v1.deviceToken}` },
    });
    assert.equal(legitRevoke.statusCode, 200);

    const afterRevoke = await app.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${devA2.deviceToken}` },
    });
    assert.equal(afterRevoke.statusCode, 401);
    assert.equal(afterRevoke.json().error, "device_revoked");
  });

  it("Pairing: blocks expired, invalid, unauthorized, reused, and concurrent replay pairing attempts", async () => {
    let nowMs = 1_760_000_000_000;
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-sec-pair-"));
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir,
      logger: false,
      now: () => nowMs,
      pairRateLimitMax: 4,
    });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const owner = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Pair Sec Vault", deviceName: "Owner", platform: "desktop" },
      })
    ).json();

    const shortSession = (
      await app.inject({
        method: "POST",
        url: "/api/pair/start",
        headers: { authorization: `Bearer ${owner.deviceToken}` },
        payload: { ttlSeconds: 60 },
      })
    ).json();

    // Advance clock beyond expiration
    nowMs += 61_000;
    const expiredValidate = await app.inject({
      method: "POST",
      url: "/api/pair/validate",
      payload: { pairingCode: shortSession.pairingCode },
    });
    assert.equal(expiredValidate.statusCode, 410);

    const expiredComplete = await app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode: shortSession.pairingCode, deviceName: "Late", platform: "android" },
    });
    assert.equal(expiredComplete.statusCode, 410);

    // Concurrent replay race on fresh pairing code: only 1 succeeds
    const liveSession = (
      await app.inject({
        method: "POST",
        url: "/api/pair/start",
        headers: { authorization: `Bearer ${owner.deviceToken}` },
        payload: { ttlSeconds: 300 },
      })
    ).json();

    const race = await Promise.all(
      [1, 2, 3].map((idx) =>
        app.inject({
          method: "POST",
          url: "/api/pair/complete",
          payload: {
            pairingCode: liveSession.pairingCode,
            deviceName: `Race-${idx}`,
            platform: "android",
          },
        }),
      ),
    );
    const createdCount = race.filter((r) => r.statusCode === 201).length;
    const conflictCount = race.filter((r) => r.statusCode === 409).length;
    assert.equal(createdCount, 1);
    assert.equal(conflictCount, 2);

    // Rate limiting on repeated invalid code guessing
    for (let i = 0; i < 4; i += 1) {
      const failRes = await app.inject({
        method: "POST",
        url: "/api/pair/validate",
        payload: { pairingCode: `zzzz-yyyy-000${i}` },
      });
      assert.equal(failRes.statusCode, 401);
    }
    const throttled = await app.inject({
      method: "POST",
      url: "/api/pair/validate",
      payload: { pairingCode: "zzzz-yyyy-9999" },
    });
    assert.equal(throttled.statusCode, 429);
  });

  it("E2EE & Sync Security: prevents private-key exposure, path traversal, hash mismatch, and cross-vault blob access", async () => {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-sec-sync-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir, logger: false });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const vaultA = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: {
          vaultName: "Sync Sec A",
          deviceName: "Desktop A",
          platform: "desktop",
          publicKeys: buildValidDevicePublicKeys("syncA"),
        },
      })
    ).json();

    const vaultB = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Sync Sec B", deviceName: "Desktop B", platform: "desktop" },
      })
    ).json();

    // Device key registration must reject private-key fields with 400 and never store secrets
    const withExtraSecretField = await app.inject({
      method: "POST",
      url: "/api/devices/keys",
      headers: { authorization: `Bearer ${vaultB.deviceToken}` },
      payload: {
        publicKeys: {
          ...buildValidDevicePublicKeys("syncB"),
          mlKem768Secret: "SHOULD_NEVER_BE_STORED",
          x25519Secret: "SHOULD_NEVER_BE_STORED",
          privateKey: "SHOULD_NEVER_BE_STORED",
        },
      },
    });
    assert.equal(withExtraSecretField.statusCode, 400);

    const keysAfterReject = await app.inject({
      method: "GET",
      url: "/api/devices/keys",
      headers: { authorization: `Bearer ${vaultB.deviceToken}` },
    });
    assert.equal(keysAfterReject.statusCode, 200);
    assert.equal(keysAfterReject.json().publicKeys, null);
    assert.equal(JSON.stringify(keysAfterReject.json()).includes("SHOULD_NEVER_BE_STORED"), false);

    // Upload valid blob under Vault A, verify hash mismatch rejection and cross-vault isolation
    const payloadBuf = Buffer.from("encrypted-syn2-payload-bytes", "utf8");
    const realHash = crypto.createHash("sha256").update(payloadBuf).digest("hex");
    const fakeHash = "b".repeat(64);

    const hashMismatch = await app.inject({
      method: "PUT",
      url: `/api/sync/blobs/${fakeHash}`,
      headers: {
        authorization: `Bearer ${vaultA.deviceToken}`,
        "content-type": "application/octet-stream",
      },
      payload: payloadBuf,
    });
    assert.equal(hashMismatch.statusCode, 400);

    const blobOk = await app.inject({
      method: "PUT",
      url: `/api/sync/blobs/${realHash}`,
      headers: {
        authorization: `Bearer ${vaultA.deviceToken}`,
        "content-type": "application/octet-stream",
      },
      payload: payloadBuf,
    });
    assert.equal(blobOk.statusCode, 201);

    // Vault B must NOT be able to download Vault A's blob
    const crossBlobRead = await app.inject({
      method: "GET",
      url: `/api/sync/blobs/${realHash}`,
      headers: { authorization: `Bearer ${vaultB.deviceToken}` },
    });
    assert.equal(crossBlobRead.statusCode, 404);

    // Path traversal and malicious path sanitization on /api/sync/commit
    const maliciousPaths = [
      "../etc/passwd",
      "notes/../../secret.md",
      "/abs/path.md",
      "windows\\backslash.md",
      "./dot-segment.md",
      "empty//segment.md",
      "null\0byte.md",
      "trailing/",
    ];
    for (const badPath of maliciousPaths) {
      const badCommit = await app.inject({
        method: "POST",
        url: "/api/sync/commit",
        headers: { authorization: `Bearer ${vaultA.deviceToken}` },
        payload: {
          op: "upsert",
          fileId: "file_bad_path_1",
          path: badPath,
          expectedRevision: 0,
          contentHash: realHash,
          size: payloadBuf.length,
          mtimeMs: 1700000000000,
        },
      });
      assert.equal(badCommit.statusCode, 400, `Expected 400 for malicious path: ${badPath}`);
      assert.match(badCommit.json().message, /path/i);
    }

    // Valid commit succeeds, stale expectedRevision triggers 409 conflict instead of silent overwrite
    const firstCommit = await app.inject({
      method: "POST",
      url: "/api/sync/commit",
      headers: { authorization: `Bearer ${vaultA.deviceToken}` },
      payload: {
        op: "upsert",
        fileId: "file_good_1",
        path: "e2ee/a1b2c3d4",
        expectedRevision: 0,
        contentHash: realHash,
        size: payloadBuf.length,
        mtimeMs: 1700000000000,
      },
    });
    assert.equal(firstCommit.statusCode, 201);
    assert.equal(firstCommit.json().file.revision, 1);

    const secondBuf = Buffer.from("conflicting-encrypted-syn2-payload", "utf8");
    const secondHash = crypto.createHash("sha256").update(secondBuf).digest("hex");
    const secondBlobOk = await app.inject({
      method: "PUT",
      url: `/api/sync/blobs/${secondHash}`,
      headers: {
        authorization: `Bearer ${vaultA.deviceToken}`,
        "content-type": "application/octet-stream",
      },
      payload: secondBuf,
    });
    assert.equal(secondBlobOk.statusCode, 201);

    const staleCommit = await app.inject({
      method: "POST",
      url: "/api/sync/commit",
      headers: { authorization: `Bearer ${vaultA.deviceToken}` },
      payload: {
        op: "upsert",
        fileId: "file_good_1",
        path: "e2ee/a1b2c3d4",
        expectedRevision: 0,
        contentHash: secondHash,
        size: secondBuf.length,
        mtimeMs: 1700000001000,
      },
    });
    assert.equal(staleCommit.statusCode, 409);
    assert.equal(staleCommit.json().error, "conflict");
  });
});

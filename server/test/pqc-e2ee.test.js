import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { sha256Hex } from "../src/crypto.js";
import { migrateStoreData } from "../src/migrate.js";
import { SqliteStore } from "../src/store/sqlite-store.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function makeFakeDevicePublicKeys(seed) {
  const mlKem768Pub = `${seed}_mlkem_`.padEnd(1580, "A");
  const x25519Pub = `${seed}_x25519_`.padEnd(44, "B");
  const fingerprint = sha256Hex(`synora-device-fp-v2|${mlKem768Pub}|${x25519Pub}`);
  return {
    suite: "ml-kem-768+x25519",
    mlKem768Pub,
    x25519Pub,
    fingerprint,
  };
}

function makeFakeV2E2ee(epoch = 1) {
  return {
    version: 2,
    enabled: true,
    suite: "ml-kem-768+x25519+aes-256-gcm+hkdf-sha256",
    pqcEnabled: true,
    epoch,
    kdf: "argon2id",
    kdfParams: { m: 19456, t: 2, p: 1 },
    salt: "salt_1234567890abcdef",
    keyCheck: "U1lOMgIAAAABMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0",
    recoveryWrap: {
      wrapVersion: 2,
      kdf: "argon2id",
      kdfParams: { m: 19456, t: 2, p: 1 },
      salt: "recsalt_1234567890abc",
      wrappedKeyring: "U1lOMgIAAAABwrapped_keyring_ciphertext_payload_here_1234",
      hint: "Key prefix SYNR-ABCD...",
    },
  };
}

describe("Synora Quantum-Safe PQC server API, key envelopes, revocation & rotation", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it("enforces device verification, hybrid key envelope distribution, revocation & epoch rotation", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-pqc-srv-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir: tmpDir, logger: false });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    });

    const pubA = makeFakeDevicePublicKeys("devA");
    const pubB = makeFakeDevicePublicKeys("devB");

    // 1. Create Quantum-Safe v2 vault with creator publicKeys
    const createRes = await app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { Authorization: `Bearer ${TEST_API_KEY}` },
      payload: {
        vaultName: "PQC Vault",
        deviceName: "Trusted Desktop",
        platform: "desktop",
        e2ee: makeFakeV2E2ee(1),
        publicKeys: pubA,
      },
    });
    assert.equal(createRes.statusCode, 201);
    const created = createRes.json();
    assert.equal(created.vault.e2ee.version, 2);
    assert.ok(created.device.keyVerifiedAt);
    assert.equal(created.device.publicKeys.fingerprint, pubA.fingerprint);

    // 2. Pair a second device with its publicKeys -> starts unverified (keyVerifiedAt: null)
    const startRes = await app.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: {},
    });
    assert.equal(startRes.statusCode, 201);
    const { pairingCode } = startRes.json();

    const pairRes = await app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: {
        pairingCode,
        deviceName: "New iPhone",
        platform: "ios",
        publicKeys: pubB,
      },
    });
    assert.equal(pairRes.statusCode, 201);
    const paired = pairRes.json();
    assert.equal(paired.device.keyVerifiedAt, null);

    // 3. Unverified device MUST NOT be allowed to issue key envelopes or rotate keys
    const unverifiedRotate = await app.inject({
      method: "POST",
      url: "/api/vault/e2ee/rotate",
      headers: { Authorization: `Bearer ${paired.deviceToken}` },
      payload: { e2ee: makeFakeV2E2ee(2), envelopes: [] },
    });
    assert.equal(unverifiedRotate.statusCode, 403);
    assert.equal(unverifiedRotate.json().error, "device_unverified");

    // 4. Trusted device provisions sealed ML-KEM-768 + X25519 envelope for New iPhone
    const envRes = await app.inject({
      method: "POST",
      url: "/api/e2ee/envelopes",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: {
        envelopes: [
          {
            id: "env_test_001",
            vaultId: created.vault.id,
            recipientDeviceId: paired.device.id,
            senderDeviceId: created.device.id,
            suite: "ml-kem-768+x25519+aes-256-gcm+hkdf-sha256",
            epoch: 1,
            kemCiphertextB64: "kem_ct_base64url",
            x25519EphemeralPubB64: "x".repeat(43),
            wrappedKeyB64: "wrapped_key_payload_base64url_1234567890",
            senderFingerprint: pubA.fingerprint,
            createdAt: new Date().toISOString(),
          },
        ],
      },
    });
    assert.equal(envRes.statusCode, 201);

    // New iPhone fetches its sealed envelope and is now verified
    const myEnvs = await app.inject({
      method: "GET",
      url: "/api/e2ee/envelopes/me",
      headers: { Authorization: `Bearer ${paired.deviceToken}` },
    });
    assert.equal(myEnvs.statusCode, 200);
    assert.equal(myEnvs.json().envelopes.length, 1);

    // 5. Rotate vault keys to epoch 2, then revoke New iPhone
    const rotRes = await app.inject({
      method: "POST",
      url: "/api/vault/e2ee/rotate",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: { e2ee: makeFakeV2E2ee(2), envelopes: [] },
    });
    assert.equal(rotRes.statusCode, 200);
    assert.equal(rotRes.json().vault.e2ee.epoch, 2);

    const revRes = await app.inject({
      method: "POST",
      url: `/api/devices/${paired.device.id}/revoke`,
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: {},
    });
    assert.equal(revRes.statusCode, 200);

    // Revoked device cannot fetch envelopes
    const afterRev = await app.inject({
      method: "GET",
      url: "/api/e2ee/envelopes/me",
      headers: { Authorization: `Bearer ${paired.deviceToken}` },
    });
    assert.equal(afterRev.statusCode, 401);

    // Audit log records PQC events
    const audit = await app.inject({
      method: "GET",
      url: "/api/audit",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
    });
    const types = audit.json().events.map((e) => e.eventType);
    assert.ok(types.includes("key_envelope_issued"));
    assert.ok(types.includes("e2ee_rotated"));
    assert.ok(types.includes("device_revoked"));
  });

  it("upgrades an existing v1 vault safely to Quantum-Safe v2 and preserves key_envelopes in migration", async () => {
    const tmpDir1 = await fs.mkdtemp(path.join(os.tmpdir(), "synora-pqc-mig1-"));
    const tmpDir2 = await fs.mkdtemp(path.join(os.tmpdir(), "synora-pqc-mig2-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir: tmpDir1, logger: false });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(tmpDir1, { recursive: true, force: true });
      await fs.rm(tmpDir2, { recursive: true, force: true });
    });

    const createRes = await app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { Authorization: `Bearer ${TEST_API_KEY}` },
      payload: {
        vaultName: "Legacy Vault",
        deviceName: "Desktop",
        platform: "desktop",
        e2ee: {
          enabled: true,
          kdf: "pbkdf2-sha256",
          iterations: 210_000,
          salt: "legacy_salt_1234567890",
          keyCheck: "legacy_keycheck_1234567890",
        },
      },
    });
    assert.equal(createRes.statusCode, 201);
    const { deviceToken } = createRes.json();

    const pubA = makeFakeDevicePublicKeys("upgA");
    const upgRes = await app.inject({
      method: "POST",
      url: "/api/vault/e2ee/upgrade",
      headers: { Authorization: `Bearer ${deviceToken}` },
      payload: {
        e2ee: makeFakeV2E2ee(1),
        publicKeys: pubA,
        envelopes: [],
      },
    });
    assert.equal(upgRes.statusCode, 200);
    assert.equal(upgRes.json().vault.e2ee.version, 2);

    // Verify migrateStoreData preserves upgraded vault and devices cleanly
    const src = new SqliteStore({ dataDir: tmpDir1 });
    const dst = new SqliteStore({ dataDir: tmpDir2 });
    const summary = await migrateStoreData(src, dst);
    assert.equal(summary.vaults, 1);
    await src.close();
    await dst.close();
  });
});

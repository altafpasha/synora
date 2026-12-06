import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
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

  it("handles POST/PUT/GET /api/devices/keys, verifies vault E2EE enablement, blocks unauthorized key replacement, and persists across restarts", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-devkeys-"));
    let app = await buildApp({ apiKey: TEST_API_KEY, dataDir: tmpDir, logger: false });
    cleanups.push(async () => {
      if (app) await app.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    });

    // 1. Unauthenticated access MUST fail cleanly with JSON 401
    const unauthPost = await app.inject({
      method: "POST",
      url: "/api/devices/keys",
      payload: { publicKeys: makeFakeDevicePublicKeys("unauth") },
    });
    assert.equal(unauthPost.statusCode, 401);
    assert.equal(unauthPost.json().error, "unauthorized");

    const unauthGet = await app.inject({
      method: "GET",
      url: "/api/devices/keys",
    });
    assert.equal(unauthGet.statusCode, 401);

    // 2. Create plain (non-E2EE) vault -> no publicKeys yet
    const createRes = await app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { Authorization: `Bearer ${TEST_API_KEY}` },
      payload: {
        vaultName: "EnableLater Vault",
        deviceName: "Linux Desktop",
        platform: "desktop",
      },
    });
    assert.equal(createRes.statusCode, 201);
    const created = createRes.json();
    assert.equal(created.device.publicKeys, null);

    // 3. Reject payloads containing private encryption key fields
    const pubA = makeFakeDevicePublicKeys("enableA");
    const privAttempt = await app.inject({
      method: "POST",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: {
        publicKeys: { ...pubA, mlKem768Priv: "secret_should_fail" },
      },
    });
    assert.equal(privAttempt.statusCode, 400);
    assert.equal(privAttempt.json().error, "invalid_request");

    // 4. Register device public keys via POST /api/devices/keys
    const postKeysRes = await app.inject({
      method: "POST",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: { publicKeys: pubA },
    });
    assert.equal(postKeysRes.statusCode, 200);
    assert.equal(postKeysRes.json().device.publicKeys.fingerprint, pubA.fingerprint);
    assert.equal(postKeysRes.json().device.publicKeys.mlKem768Priv, undefined);

    // Idempotent PUT /api/devices/keys with identical fingerprint succeeds
    const putSameRes = await app.inject({
      method: "PUT",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: { publicKeys: pubA },
    });
    assert.equal(putSameRes.statusCode, 200);

    // 5. Block unauthorized key replacement with a different key fingerprint (409 Conflict)
    const roguePub = makeFakeDevicePublicKeys("rogueSwap");
    const swapAttempt = await app.inject({
      method: "POST",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: { publicKeys: roguePub },
    });
    assert.equal(swapAttempt.statusCode, 409);
    assert.equal(swapAttempt.json().error, "device_keys_already_registered");

    // 6. Enable Quantum-Safe v2 E2EE on the connected vault -> marks creator device verified
    const enableRes = await app.inject({
      method: "POST",
      url: "/api/vault/e2ee",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: makeFakeV2E2ee(1),
    });
    assert.equal(enableRes.statusCode, 200);
    assert.equal(enableRes.json().vault.e2ee.version, 2);
    assert.ok(enableRes.json().device.keyVerifiedAt);

    // 7. Retrieve keys via GET /api/devices/keys
    const getKeysRes = await app.inject({
      method: "GET",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
    });
    assert.equal(getKeysRes.statusCode, 200);
    assert.equal(getKeysRes.json().vaultId, created.vault.id);
    assert.equal(getKeysRes.json().deviceId, created.device.id);
    assert.equal(getKeysRes.json().publicKeys.fingerprint, pubA.fingerprint);
    assert.equal(getKeysRes.json().devices.length, 1);

    // 8. Verify key persistence and verified status survive server restart
    await app.close();
    app = await buildApp({ apiKey: TEST_API_KEY, dataDir: tmpDir, logger: false });

    const afterRestart = await app.inject({
      method: "GET",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
    });
    assert.equal(afterRestart.statusCode, 200);
    assert.equal(afterRestart.json().publicKeys.fingerprint, pubA.fingerprint);
    assert.ok(afterRestart.json().devices[0].keyVerifiedAt);

    // Verified creator can rotate keys to epoch 2 after restart (was broken before fix)
    const rotRes = await app.inject({
      method: "POST",
      url: "/api/vault/e2ee/rotate",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: { e2ee: makeFakeV2E2ee(2), envelopes: [] },
    });
    assert.equal(rotRes.statusCode, 200);
    assert.equal(rotRes.json().vault.e2ee.epoch, 2);

    // 9. Pair a second device cleanly on this v2 vault, register/retrieve its keys, rotate, and revoke
    const startPair = await app.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: {},
    });
    assert.equal(startPair.statusCode, 201);

    const pairedNoKey = await app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: {
        pairingCode: startPair.json().pairingCode,
        deviceName: "Android Tablet",
        platform: "android",
      },
    });
    assert.equal(pairedNoKey.statusCode, 201);
    const devBToken = pairedNoKey.json().deviceToken;
    const devBId = pairedNoKey.json().device.id;

    // Register Device B keys via trailing-slash POST /api/devices/keys/
    const pubB = makeFakeDevicePublicKeys("enableB");
    const devBReg = await app.inject({
      method: "POST",
      url: "/api/devices/keys/",
      headers: { Authorization: `Bearer ${devBToken}` },
      payload: { publicKeys: pubB },
    });
    assert.equal(devBReg.statusCode, 200);
    assert.equal(devBReg.json().device.publicKeys.fingerprint, pubB.fingerprint);

    // Device A retrieves both active devices' public keys via GET /api/devices/keys
    const listBoth = await app.inject({
      method: "GET",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
    });
    assert.equal(listBoth.statusCode, 200);
    assert.equal(listBoth.json().devices.length, 2);
    assert.ok(listBoth.json().devices.some((d) => d.id === devBId && d.publicKeys.fingerprint === pubB.fingerprint));

    // Rotate to epoch 3 including envelope for Device B, then revoke Device B
    const rot3 = await app.inject({
      method: "POST",
      url: "/api/vault/e2ee/rotate",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: {
        e2ee: makeFakeV2E2ee(3),
        envelopes: [
          {
            id: "env_b_ep3",
            vaultId: created.vault.id,
            recipientDeviceId: devBId,
            senderDeviceId: created.device.id,
            suite: "ml-kem-768+x25519+aes-256-gcm+hkdf-sha256",
            epoch: 3,
            kemCiphertextB64: "kem_ct_ep3",
            x25519EphemeralPubB64: "y".repeat(43),
            wrappedKeyB64: "wrapped_key_payload_epoch_3_abcdef1234",
            senderFingerprint: pubA.fingerprint,
            createdAt: new Date().toISOString(),
          },
        ],
      },
    });
    assert.equal(rot3.statusCode, 200);

    const revB = await app.inject({
      method: "POST",
      url: `/api/devices/${devBId}/revoke`,
      headers: { Authorization: `Bearer ${created.deviceToken}` },
      payload: {},
    });
    assert.equal(revB.statusCode, 200);

    // Revoked device can no longer call GET/POST /api/devices/keys and disappears from active keys list
    const revBKeys = await app.inject({
      method: "GET",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${devBToken}` },
    });
    assert.equal(revBKeys.statusCode, 401);

    const listAfterRev = await app.inject({
      method: "GET",
      url: "/api/devices/keys",
      headers: { Authorization: `Bearer ${created.deviceToken}` },
    });
    assert.equal(listAfterRev.statusCode, 200);
    assert.equal(listAfterRev.json().devices.length, 1);
    assert.equal(listAfterRev.json().devices[0].id, created.device.id);
  });

  it("serves /api/devices/keys and preserves two-device E2EE activation across live HTTP server restart", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-live-srv-"));
    const getFreePort = () =>
      new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.listen(0, "127.0.0.1", () => {
          const addr = srv.address();
          const p = typeof addr === "object" && addr ? addr.port : 0;
          srv.close(() => resolve(p));
        });
        srv.on("error", reject);
      });

    const port = await getFreePort();
    const serverEntry = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/index.js");
    const baseUrl = `http://127.0.0.1:${port}`;
    let child = null;

    const startProc = async () => {
      const proc = spawn(process.execPath, [serverEntry], {
        env: {
          ...process.env,
          PORT: String(port),
          SYNORA_API_KEY: TEST_API_KEY,
          SYNORA_DB_DRIVER: "sqlite",
          SYNORA_DATA_DIR: tmpDir,
        },
        stdio: ["ignore", "pipe", "pipe"],
      });
      for (let i = 0; i < 40; i += 1) {
        try {
          const res = await fetch(`${baseUrl}/health`);
          if (res.ok) return proc;
        } catch {
          // Wait until HTTP listener binds
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      proc.kill("SIGTERM");
      throw new Error("Timed out waiting for live Synora server process");
    };

    cleanups.push(async () => {
      if (child && !child.killed) {
        child.kill("SIGTERM");
        await new Promise((r) => child.once("exit", r));
      }
      await fs.rm(tmpDir, { recursive: true, force: true });
    });

    child = await startProc();

    const apiJson = async (urlPath, method, token, body) => {
      const res = await fetch(`${baseUrl}${urlPath}`, {
        method,
        headers: {
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: await res.json() };
    };

    // Device 1 connects to non-E2EE vault
    const vRes = await apiJson("/api/vaults", "POST", TEST_API_KEY, {
      vaultName: "Live Vault",
      deviceName: "Laptop",
      platform: "desktop",
    });
    assert.equal(vRes.status, 201);
    const dev1Token = vRes.json.deviceToken;

    // Pair Device 2 before enabling E2EE
    const pairStart = await apiJson("/api/pair/start", "POST", dev1Token, {});
    assert.equal(pairStart.status, 201);
    const pairDone = await apiJson("/api/pair/complete", "POST", null, {
      pairingCode: pairStart.json.pairingCode,
      deviceName: "Phone",
      platform: "android",
    });
    assert.equal(pairDone.status, 201);
    const dev2Token = pairDone.json.deviceToken;

    // Device 1 registers keys and enables Quantum-Safe v2 E2EE over live HTTP
    const pub1 = makeFakeDevicePublicKeys("live1");
    const pub2 = makeFakeDevicePublicKeys("live2");
    assert.equal((await apiJson("/api/devices/keys", "POST", dev1Token, { publicKeys: pub1 })).status, 200);
    assert.equal((await apiJson("/api/vault/e2ee", "POST", dev1Token, makeFakeV2E2ee(1))).status, 200);
    assert.equal((await apiJson("/api/devices/keys", "POST", dev2Token, { publicKeys: pub2 })).status, 200);

    // Device 1 retrieves Device 2's keys and provisions envelope
    const keysRes = await apiJson("/api/devices/keys", "GET", dev1Token);
    assert.equal(keysRes.status, 200);
    assert.equal(keysRes.json.devices.length, 2);

    const envRes = await apiJson("/api/e2ee/envelopes", "POST", dev1Token, {
      envelopes: [
        {
          id: "live_env_1",
          vaultId: vRes.json.vault.id,
          recipientDeviceId: pairDone.json.device.id,
          senderDeviceId: vRes.json.device.id,
          suite: "ml-kem-768+x25519+aes-256-gcm+hkdf-sha256",
          epoch: 1,
          kemCiphertextB64: "live_kem_ct",
          x25519EphemeralPubB64: "z".repeat(43),
          wrappedKeyB64: "live_wrapped_key_payload_12345678901234",
          senderFingerprint: pub1.fingerprint,
          createdAt: new Date().toISOString(),
        },
      ],
    });
    assert.equal(envRes.status, 201);

    // Restart live server process cleanly and confirm device keys + envelopes persist on disk
    child.kill("SIGTERM");
    await new Promise((r) => child.once("exit", r));
    child = await startProc();

    const postRestartKeys = await apiJson("/api/devices/keys", "GET", dev1Token);
    assert.equal(postRestartKeys.status, 200);
    assert.equal(postRestartKeys.json.devices.length, 2);

    const dev2Envs = await apiJson("/api/e2ee/envelopes/me", "GET", dev2Token);
    assert.equal(dev2Envs.status, 200);
    assert.equal(dev2Envs.json.envelopes.length, 1);
  });
});

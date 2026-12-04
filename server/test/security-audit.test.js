import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { buildApp } from "../src/app.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

describe("Synora M7 security hardening and audit logs", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it("records vault-scoped audit events without leaking credentials and sets security headers", async () => {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-audit-"));
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir,
      logger: false,
      pairRateLimitMax: 3,
    });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const vaultA = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Secure Vault", deviceName: "Laptop", platform: "desktop" },
      })
    ).json();

    const vaultB = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Other Vault", deviceName: "Other", platform: "desktop" },
      })
    ).json();

    // Enable E2EE on Vault A once.
    const e2eePayload = {
      enabled: true,
      kdf: "pbkdf2-sha256",
      iterations: 210_000,
      salt: "0123456789abcdef0123456789abcdef",
      keyCheck: "abcdef0123456789abcdef0123456789",
    };
    const e2eeRes = await app.inject({
      method: "POST",
      url: "/api/vault/e2ee",
      headers: { authorization: `Bearer ${vaultA.deviceToken}` },
      payload: e2eePayload,
    });
    assert.equal(e2eeRes.statusCode, 200);
    assert.equal(e2eeRes.json().vault.e2ee.enabled, true);

    // Re-enabling E2EE must be rejected with 409.
    const e2eeRepeat = await app.inject({
      method: "POST",
      url: "/api/vault/e2ee",
      headers: { authorization: `Bearer ${vaultA.deviceToken}` },
      payload: e2eePayload,
    });
    assert.equal(e2eeRepeat.statusCode, 409);

    // Pair + replay fail + revoke to populate audit events.
    const start = (
      await app.inject({
        method: "POST",
        url: "/api/pair/start",
        headers: { authorization: `Bearer ${vaultA.deviceToken}` },
      })
    ).json();
    const pairOk = await app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode: start.pairingCode, deviceName: "Phone", platform: "ios" },
    });
    assert.equal(pairOk.statusCode, 201);
    assert.deepEqual(pairOk.json().vault.e2ee, e2eePayload);

    await app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode: start.pairingCode, deviceName: "Replay", platform: "ios" },
    });

    await app.inject({
      method: "POST",
      url: `/api/devices/${pairOk.json().device.id}/revoke`,
      headers: { authorization: `Bearer ${vaultA.deviceToken}` },
    });

    const auditRes = await app.inject({
      method: "GET",
      url: "/api/audit?limit=50",
      headers: { authorization: `Bearer ${vaultA.deviceToken}` },
    });
    assert.equal(auditRes.statusCode, 200);
    assert.equal(auditRes.headers["x-content-type-options"], "nosniff");
    assert.equal(auditRes.headers["cache-control"], "no-store");
    assert.equal(auditRes.headers["referrer-policy"], "no-referrer");

    const types = auditRes.json().events.map((e) => e.eventType);
    for (const expected of [
      "vault_created",
      "e2ee_enabled",
      "pairing_started",
      "pairing_completed",
      "pairing_failed",
      "device_revoked",
    ]) {
      assert.ok(types.includes(expected), `Expected audit event ${expected}`);
    }

    const serializedAudit = JSON.stringify(auditRes.json());
    assert.equal(serializedAudit.includes(vaultA.deviceToken), false);
    assert.equal(serializedAudit.includes(start.pairingCode), false);
    assert.equal(serializedAudit.includes(TEST_API_KEY), false);

    // Vault B only sees its own 1 event (vault_created).
    const auditB = await app.inject({
      method: "GET",
      url: "/api/audit",
      headers: { authorization: `Bearer ${vaultB.deviceToken}` },
    });
    assert.equal(auditB.json().events.length, 1);

    // Rate-limit brute force on POST /api/vaults.
    for (let i = 0; i < 3; i += 1) {
      const badSetup = await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: "Bearer wrong-setup-key" },
        payload: { vaultName: "V", deviceName: "D" },
      });
      assert.equal(badSetup.statusCode, 401);
    }
    const limitedSetup = await app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { authorization: "Bearer wrong-setup-key" },
      payload: { vaultName: "V", deviceName: "D" },
    });
    assert.equal(limitedSetup.statusCode, 429);
  });
});

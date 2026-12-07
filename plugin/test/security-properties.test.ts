import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createPqcVaultConfig,
  decryptSyn2WithEpochResolver,
  encapsulateVaultKeyringForDevice,
  encryptSyn2WithRawKey,
  fromBase64Url,
  generateDeviceKeyPair,
  rotateVaultKeyring,
  unwrapKeyringWithRecovery,
} from "../src/sync/pqc.ts";

describe("Synora Plugin Cryptographic & E2EE Security Properties", () => {
  it("keeps device private keys isolated from publicKeys, vault config, and sealed key envelopes", async () => {
    const devA = generateDeviceKeyPair();
    const devB = generateDeviceKeyPair();

    const pubSerialized = JSON.stringify(devA.publicKeys);
    assert.equal(pubSerialized.includes(devA.mlKem768Priv), false);
    assert.equal(pubSerialized.includes(devA.x25519Priv), false);
    assert.deepEqual(Object.keys(devA.publicKeys).sort(), [
      "fingerprint",
      "mlKem768Pub",
      "suite",
      "x25519Pub",
    ]);

    const { config, keyring, recoveryKey } = await createPqcVaultConfig({
      recoverySecret: "correct horse battery staple",
      pqcEnabled: true,
    });
    const configSerialized = JSON.stringify(config);
    assert.equal(configSerialized.includes("correct horse battery staple"), false);
    assert.equal(configSerialized.includes(recoveryKey), false);
    assert.equal(configSerialized.includes(keyring.epochs[1]), false);

    const envelope = await encapsulateVaultKeyringForDevice({
      keyring,
      vaultId: "vault-sec-1",
      recipientDeviceId: "dev-b",
      recipientPublicKeys: devB.publicKeys,
      senderDeviceId: "dev-a",
      senderPublicKeys: devA.publicKeys,
      usePqc: true,
    });
    const envSerialized = JSON.stringify(envelope);
    assert.equal(envSerialized.includes(devA.mlKem768Priv), false);
    assert.equal(envSerialized.includes(devA.x25519Priv), false);
    assert.equal(envSerialized.includes(devB.mlKem768Priv), false);
    assert.equal(envSerialized.includes(devB.x25519Priv), false);
    assert.equal(envSerialized.includes(keyring.epochs[1]), false);
  });

  it("produces unique random nonces on every SYN2 encryption and rejects ciphertext or AAD tampering", async () => {
    const { keyring } = await createPqcVaultConfig({
      recoverySecret: "nonce-uniqueness-passphrase",
      pqcEnabled: true,
    });
    const rawKey = fromBase64Url(keyring.epochs[1]);
    const plaintext = new TextEncoder().encode("Identical sensitive markdown note content");

    const seenNonces = new Set<string>();
    let sampleEnvelope: Uint8Array | null = null;
    for (let i = 0; i < 40; i += 1) {
      const sealed = await encryptSyn2WithRawKey(rawKey, plaintext, 1, "content");
      const nonceHex = Buffer.from(sealed.slice(9, 21)).toString("hex");
      assert.equal(seenNonces.has(nonceHex), false, "AES-GCM nonce must never repeat under same key");
      seenNonces.add(nonceHex);
      sampleEnvelope = sealed;
    }

    assert.ok(sampleEnvelope);
    // Reject wrong AAD purpose context swap
    await assert.rejects(
      decryptSyn2WithEpochResolver(sampleEnvelope, "meta", () => rawKey),
    );

    // Reject single-bit tampering in ciphertext / authentication tag
    const tampered = new Uint8Array(sampleEnvelope);
    tampered[tampered.length - 1] ^= 0x01;
    await assert.rejects(
      decryptSyn2WithEpochResolver(tampered, "content", () => rawKey),
    );
  });

  it("derives recovery keys locally, rejects wrong passphrases, and rotates to distinct epoch keys", async () => {
    const { config } = await createPqcVaultConfig({
      recoverySecret: "my-local-vault-passphrase",
      pqcEnabled: true,
    });

    const unlocked = await unwrapKeyringWithRecovery(config, "my-local-vault-passphrase");
    assert.equal(unlocked.currentEpoch, 1);

    await assert.rejects(unwrapKeyringWithRecovery(config, "wrong-passphrase"));

    const rotated = await rotateVaultKeyring({
      keyring: unlocked,
      recoverySecret: "my-local-vault-passphrase",
      pqcEnabled: true,
    });
    assert.equal(rotated.keyring.currentEpoch, 2);
    assert.equal(Object.keys(rotated.keyring.epochs).length, 2);
    assert.notEqual(rotated.keyring.epochs[1], rotated.keyring.epochs[2]);
  });
});

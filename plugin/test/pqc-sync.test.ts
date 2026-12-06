import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createAdapterFromVaultKeyring,
  createE2eeVaultConfig,
  createPqcVaultConfig,
  createVaultCryptoAdapter,
  decapsulateVaultKeyringForDevice,
  encapsulateVaultKeyringForDevice,
  formatFingerprintCode,
  generateDeviceKeyPair,
  isSyn2Envelope,
  parseSyn2Epoch,
  rotateVaultKeyring,
  unwrapKeyringWithRecovery,
  upgradeV1ToPqcVaultConfig,
} from "../src/sync/crypto.ts";
import { VaultSyncEngine } from "../src/sync/engine.ts";
import { getDefaultExcludePatterns, sha256HexBrowser } from "../src/sync/filters.ts";
import type {
  ChangesResponse,
  CommitResult,
  RemoteChangeRecord,
  SyncStateSnapshot,
  SyncTransport,
  VaultAdapter,
} from "../src/sync/types.ts";

class InMemoryVault implements VaultAdapter {
  readonly files = new Map<string, { bytes: Uint8Array; mtimeMs: number }>();

  constructor(initial: Record<string, string | Uint8Array> = {}, mtimeMs = 1700000000000) {
    for (const [p, v] of Object.entries(initial)) {
      const bytes = typeof v === "string" ? new TextEncoder().encode(v) : v;
      this.files.set(p, { bytes, mtimeMs });
    }
  }

  async listFiles() {
    return Array.from(this.files.entries()).map(([p, v]) => ({
      path: p,
      size: v.bytes.byteLength,
      mtimeMs: v.mtimeMs,
    }));
  }

  async exists(p: string) {
    return this.files.has(p);
  }

  async readFile(p: string) {
    const item = this.files.get(p);
    if (!item) return null;
    const copy = new Uint8Array(item.bytes);
    return { bytes: copy.buffer, size: copy.byteLength, mtimeMs: item.mtimeMs };
  }

  async writeFile(p: string, bytes: ArrayBuffer) {
    const u8 = new Uint8Array(bytes.slice(0));
    const mtimeMs = Date.now();
    this.files.set(p, { bytes: u8, mtimeMs });
    return { size: u8.byteLength, mtimeMs };
  }

  async deleteFile(p: string) {
    this.files.delete(p);
  }
}

class InMemoryEncryptedServer {
  seq = 0;
  readonly blobs = new Map<string, Uint8Array>();
  readonly filesById = new Map<string, RemoteChangeRecord>();
  readonly idByPath = new Map<string, string>();
  private counter = 0;

  createTransport(deviceId: string): SyncTransport {
    return {
      getChanges: async (sinceSeq: number): Promise<ChangesResponse> => {
        const changes = Array.from(this.filesById.values())
          .filter((f) => f.seq > sinceSeq)
          .sort((a, b) => a.seq - b.seq);
        return { vaultId: "vlt_pqc", since: sinceSeq, latestSeq: this.seq, hasMore: false, changes };
      },
      uploadBlob: async (sha: string, bytes: ArrayBuffer) => {
        const u8 = new Uint8Array(bytes.slice(0));
        const actual = await sha256HexBrowser(u8);
        assert.equal(actual, sha);
        this.blobs.set(sha, u8);
      },
      downloadBlob: async (sha: string) => {
        const b = this.blobs.get(sha);
        assert.ok(b, `Missing blob ${sha}`);
        return new Uint8Array(b).buffer;
      },
      commitMutation: async (payload): Promise<CommitResult> => {
        if (payload.op === "upsert") {
          const existingId = payload.fileId ?? this.idByPath.get(payload.path);
          const existing = existingId ? this.filesById.get(existingId) : undefined;
          const currentRev = existing ? existing.revision : 0;
          if (payload.expectedRevision !== currentRev) {
            return { status: 409, ok: false, error: "revision_conflict", serverRecord: existing ?? null };
          }
          this.seq += 1;
          const fileId = existing?.fileId ?? `fil_${++this.counter}`;
          const rec: RemoteChangeRecord = {
            fileId,
            vaultId: "vlt_pqc",
            path: payload.path,
            revision: currentRev + 1,
            seq: this.seq,
            contentHash: payload.contentHash ?? null,
            size: payload.size ?? 0,
            mtimeMs: payload.mtimeMs ?? Date.now(),
            encryptedMeta: payload.encryptedMeta ?? null,
            deletedAt: null,
            updatedAt: new Date().toISOString(),
            updatedByDeviceId: deviceId,
          };
          this.filesById.set(fileId, rec);
          this.idByPath.set(payload.path, fileId);
          return { status: 200, ok: true, file: rec };
        }

        const existingId = payload.fileId ?? this.idByPath.get(payload.path);
        const existing = existingId ? this.filesById.get(existingId) : undefined;
        const currentRev = existing ? existing.revision : 0;
        if (payload.expectedRevision !== currentRev) {
          return { status: 409, ok: false, error: "revision_conflict", serverRecord: existing ?? null };
        }
        this.seq += 1;
        const fileId = existing?.fileId ?? `fil_${++this.counter}`;
        const rec: RemoteChangeRecord = {
          fileId,
          vaultId: "vlt_pqc",
          path: payload.path,
          revision: currentRev + 1,
          seq: this.seq,
          contentHash: null,
          size: 0,
          mtimeMs: Date.now(),
          encryptedMeta: payload.encryptedMeta ?? null,
          deletedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          updatedByDeviceId: deviceId,
        };
        this.filesById.set(fileId, rec);
        return { status: 200, ok: true, file: rec };
      },
    };
  }
}

function emptyState(): SyncStateSnapshot {
  return {
    lastSeq: 0,
    syncedFiles: {},
    pendingQueue: [],
    excludePatterns: getDefaultExcludePatterns(".obsidian"),
    lastSyncAt: null,
    lastConflictCount: 0,
  };
}

describe("Synora Quantum-Safe Sync (PQC + Hybrid E2EE)", () => {
  it("performs ML-KEM-768 + X25519 hybrid encapsulation/decapsulation and detects tampering", async () => {
    const devA = generateDeviceKeyPair();
    const devB = generateDeviceKeyPair();
    const devC = generateDeviceKeyPair();

    assert.equal(devA.publicKeys.suite, "ml-kem-768+x25519");
    assert.equal(devA.publicKeys.fingerprint.length, 64);
    assert.match(formatFingerprintCode(devA.publicKeys.fingerprint), /^[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/);

    const { config, keyring } = await createPqcVaultConfig({ pqcEnabled: true });

    const envelope = await encapsulateVaultKeyringForDevice({
      keyring,
      vaultId: "vlt_1",
      recipientDeviceId: "dev_B",
      recipientPublicKeys: devB.publicKeys,
      senderDeviceId: "dev_A",
      senderPublicKeys: devA.publicKeys,
      usePqc: true,
    });

    const unwrapped = await decapsulateVaultKeyringForDevice({
      envelope,
      vaultId: "vlt_1",
      localDeviceId: "dev_B",
      localKeys: devB,
      config,
    });
    assert.deepEqual(unwrapped, keyring);

    // Wrong recipient private keys fail decapsulation
    await assert.rejects(
      decapsulateVaultKeyringForDevice({
        envelope,
        vaultId: "vlt_1",
        localDeviceId: "dev_B",
        localKeys: devC,
        config,
      }),
    );

    // Tampered ML-KEM ciphertext fails hybrid key derivation / GCM authentication
    const tamperedBytes = Buffer.from(envelope.kemCiphertextB64, "base64url");
    tamperedBytes[0] ^= 0xff;
    await assert.rejects(
      decapsulateVaultKeyringForDevice({
        envelope: { ...envelope, kemCiphertextB64: tamperedBytes.toString("base64url") },
        vaultId: "vlt_1",
        localDeviceId: "dev_B",
        localKeys: devB,
        config,
      }),
    );

    // Wrong vaultId or recipientDeviceId rejected
    await assert.rejects(
      decapsulateVaultKeyringForDevice({
        envelope,
        vaultId: "vlt_other",
        localDeviceId: "dev_B",
        localKeys: devB,
        config,
      }),
    );
  });

  it("recovers vault keyring independently with Argon2id recovery key and rejects wrong keys", async () => {
    const { config, keyring, recoveryKey } = await createPqcVaultConfig({ pqcEnabled: true });
    assert.ok(recoveryKey.startsWith("SYNR-"));

    const recovered = await unwrapKeyringWithRecovery(config, recoveryKey);
    assert.deepEqual(recovered, keyring);

    await assert.rejects(
      unwrapKeyringWithRecovery(config, "SYNR-WRONG-KEY-0000-0000"),
      /Incorrect recovery key/,
    );
  });

  it("uses unique AES-256-GCM nonces and authenticates SYN2 payloads against tampering & context swap", async () => {
    const { keyring } = await createPqcVaultConfig({ pqcEnabled: true });
    const adapter = await createAdapterFromVaultKeyring(keyring);

    const seenIvs = new Set<string>();
    const plain = new TextEncoder().encode("Secret research note").buffer;
    let sampleCipher!: ArrayBuffer;

    for (let i = 0; i < 60; i += 1) {
      const cipher = await adapter.encryptBytes(plain);
      const u8 = new Uint8Array(cipher);
      assert.equal(isSyn2Envelope(u8), true);
      assert.equal(parseSyn2Epoch(u8), 1);
      const ivHex = Buffer.from(u8.slice(9, 21)).toString("hex");
      assert.equal(seenIvs.has(ivHex), false, "AES-GCM nonce must never repeat");
      seenIvs.add(ivHex);
      sampleCipher = cipher;
    }

    const decrypted = new Uint8Array(await adapter.decryptBytes(sampleCipher));
    assert.equal(new TextDecoder().decode(decrypted), "Secret research note");

    // Bit-flip ciphertext -> authentication failure
    const tampered = new Uint8Array(sampleCipher.slice(0));
    tampered[tampered.length - 1] ^= 0x01;
    await assert.rejects(adapter.decryptBytes(tampered.buffer));

    // Header epoch tampering -> AAD mismatch
    const tamperedEpoch = new Uint8Array(sampleCipher.slice(0));
    tamperedEpoch[8] = 99;
    await assert.rejects(adapter.decryptBytes(tamperedEpoch.buffer));

    // Context swap (encrypted meta fed to decryptBytes) -> AAD mismatch ("meta" vs "blob")
    const encMeta = await adapter.encryptMeta({
      path: "secret.md",
      size: 10,
      mtimeMs: 123,
      plaintextHash: "a".repeat(64),
    });
    const metaBytes = Buffer.from(encMeta, "base64url");
    await assert.rejects(
      adapter.decryptBytes(metaBytes.buffer.slice(metaBytes.byteOffset, metaBytes.byteOffset + metaBytes.byteLength)),
    );
  });

  it("rotates keys to epoch + 1, excludes revoked devices, and preserves readability of prior epochs", async () => {
    const devTrusted = generateDeviceKeyPair();
    const devActive = generateDeviceKeyPair();
    const devRevoked = generateDeviceKeyPair();

    const initial = await createPqcVaultConfig({ pqcEnabled: true });
    const adapterV1 = await createAdapterFromVaultKeyring(initial.keyring);
    const oldCipher = await adapterV1.encryptBytes(new TextEncoder().encode("Epoch 1 note").buffer);

    const rotated = await rotateVaultKeyring({
      keyring: initial.keyring,
      recoverySecret: "new-recovery-passphrase-123",
      pqcEnabled: true,
    });
    assert.equal(rotated.config.epoch, 2);
    assert.equal(rotated.keyring.currentEpoch, 2);

    // Encapsulate epoch 2 only for devActive (NOT devRevoked)
    const envActive = await encapsulateVaultKeyringForDevice({
      keyring: rotated.keyring,
      vaultId: "vlt_rot",
      recipientDeviceId: "dev_active",
      recipientPublicKeys: devActive.publicKeys,
      senderDeviceId: "dev_trusted",
      senderPublicKeys: devTrusted.publicKeys,
    });

    const unwrappedActive = await decapsulateVaultKeyringForDevice({
      envelope: envActive,
      vaultId: "vlt_rot",
      localDeviceId: "dev_active",
      localKeys: devActive,
      config: rotated.config,
    });
    const adapterActive = await createAdapterFromVaultKeyring(unwrappedActive);

    // Epoch 2 adapter writes SYN2 epoch 2 and can still read SYN2 epoch 1
    const newCipher = await adapterActive.encryptBytes(new TextEncoder().encode("Epoch 2 note").buffer);
    assert.equal(parseSyn2Epoch(new Uint8Array(newCipher)), 2);
    assert.equal(new TextDecoder().decode(await adapterActive.decryptBytes(oldCipher)), "Epoch 1 note");
    assert.equal(new TextDecoder().decode(await adapterActive.decryptBytes(newCipher)), "Epoch 2 note");

    // Revoked device with only epoch 1 keyring CANNOT decrypt epoch 2 writes
    await assert.rejects(adapterV1.decryptBytes(newCipher), /Missing vault epoch key 2/);
    void devRevoked;
  });

  it("migrates legacy v1 (PBKDF2 + SYN1) vaults safely to Quantum-Safe v2 without losing files", async () => {
    const v1 = await createE2eeVaultConfig("legacy-passphrase-2025", 100_000);
    const v1Adapter = createVaultCryptoAdapter(v1.keys);
    const v1Blob = await v1Adapter.encryptBytes(new TextEncoder().encode("Legacy note content").buffer);
    const v1Meta = await v1Adapter.encryptMeta({
      path: "Legacy/Folder/Note.md",
      size: 19,
      mtimeMs: 1700000000000,
      plaintextHash: "b".repeat(64),
    });
    const v1Path = await v1Adapter.blindPath("Legacy/Folder/Note.md");

    const upgraded = await upgradeV1ToPqcVaultConfig({
      v1MasterKeyB64: v1.masterKeyB64,
      pqcEnabled: true,
    });
    const v2Adapter = await createAdapterFromVaultKeyring(upgraded.keyring);

    // Blinded path matches v1 exactly so server file records keep continuity
    assert.equal(await v2Adapter.blindPath("Legacy/Folder/Note.md"), v1Path);

    // Upgraded adapter reads existing SYN1 blob & meta
    assert.equal(new TextDecoder().decode(await v2Adapter.decryptBytes(v1Blob)), "Legacy note content");
    assert.equal((await v2Adapter.decryptMeta(v1Meta)).path, "Legacy/Folder/Note.md");

    // New writes use SYN2
    const newBlob = await v2Adapter.encryptBytes(new TextEncoder().encode("Upgraded note").buffer);
    assert.equal(isSyn2Envelope(new Uint8Array(newBlob)), true);

    // Legacy v1-only adapter cannot decrypt SYN2 data (safe rejection)
    await assert.rejects(v1Adapter.decryptBytes(newBlob), /Unsupported Synora encrypted envelope version/);
  });

  it("synchronizes encrypted notes, binary attachments, offline edits, and conflicts across two devices", async () => {
    const server = new InMemoryEncryptedServer();
    const devAKeys = generateDeviceKeyPair();
    const devBKeys = generateDeviceKeyPair();
    const { config, keyring } = await createPqcVaultConfig({ pqcEnabled: true });

    const envB = await encapsulateVaultKeyringForDevice({
      keyring,
      vaultId: "vlt_pqc",
      recipientDeviceId: "dev_B",
      recipientPublicKeys: devBKeys.publicKeys,
      senderDeviceId: "dev_A",
      senderPublicKeys: devAKeys.publicKeys,
    });
    const keyringB = await decapsulateVaultKeyringForDevice({
      envelope: envB,
      vaultId: "vlt_pqc",
      localDeviceId: "dev_B",
      localKeys: devBKeys,
      config,
    });

    const adapterA = await createAdapterFromVaultKeyring(keyring);
    const adapterB = await createAdapterFromVaultKeyring(keyringB);

    const pdfBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37, 0x0a]);
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02]);

    const vaultA = new InMemoryVault({
      "Private/VaultPlan.md": "Top secret Markdown notes",
      "Attachments/spec.pdf": pdfBytes,
      "Attachments/diagram.png": pngBytes,
    });
    const vaultB = new InMemoryVault();

    const engineA = new VaultSyncEngine({
      vault: vaultA,
      transport: server.createTransport("dev_A"),
      state: emptyState(),
      deviceName: "Laptop",
      cryptoProvider: adapterA,
      onPersistState: async () => {},
    });
    const engineB = new VaultSyncEngine({
      vault: vaultB,
      transport: server.createTransport("dev_B"),
      state: emptyState(),
      deviceName: "Mobile",
      cryptoProvider: adapterB,
      onPersistState: async () => {},
    });

    const up = await engineA.syncNow();
    assert.equal(up.uploaded, 3);

    // Server never sees plaintext paths or bytes
    for (const rec of server.filesById.values()) {
      assert.ok(rec.path.startsWith("e2ee/"));
      assert.ok(!rec.path.includes("VaultPlan"));
      assert.ok(!rec.path.includes("spec.pdf"));
    }
    for (const blob of server.blobs.values()) {
      assert.equal(isSyn2Envelope(blob), true);
      assert.equal(Buffer.from(blob).includes(Buffer.from("Top secret")), false);
    }

    const down = await engineB.syncNow();
    assert.equal(down.downloaded, 3);
    assert.deepEqual(vaultB.files.get("Attachments/spec.pdf")?.bytes, pdfBytes);
    assert.deepEqual(vaultB.files.get("Attachments/diagram.png")?.bytes, pngBytes);
    assert.equal(
      new TextDecoder().decode(vaultB.files.get("Private/VaultPlan.md")?.bytes),
      "Top secret Markdown notes",
    );

    // Offline concurrent conflict test without exposing plaintext to server
    await vaultA.writeFile("Private/VaultPlan.md", new TextEncoder().encode("Laptop offline edit").buffer);
    await vaultB.writeFile("Private/VaultPlan.md", new TextEncoder().encode("Mobile offline edit").buffer);
    await engineA.syncNow();
    const resB = await engineB.syncNow();
    assert.equal(resB.conflicts, 1);

    const conflictPaths = Array.from(vaultB.files.keys()).filter((k) => k.includes(".conflict-"));
    assert.equal(conflictPaths.length, 1);
    assert.equal(
      new TextDecoder().decode(vaultB.files.get(conflictPaths[0])?.bytes),
      "Mobile offline edit",
    );
    assert.equal(
      new TextDecoder().decode(vaultB.files.get("Private/VaultPlan.md")?.bytes),
      "Laptop offline edit",
    );
  });
});

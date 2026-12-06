# Synora End-to-End Encryption Specification

Synora supports two versioned, opt-in end-to-end encryption formats so existing installations never lose data during upgrades:

- **v2 (`SYN2`, Recommended): Quantum-Safe Hybrid E2EE** — `ML-KEM-768` + `X25519` key distribution, `Argon2id` recovery wrapping, `HKDF-SHA-256`, `AES-256-GCM`, and `HMAC-SHA-256` path blinding.
- **v1 (`SYN1`, Legacy): Passphrase-Derived E2EE** — `PBKDF2-SHA256` (210,000 iterations) + `HKDF-SHA-256` + `AES-256-GCM` + `HMAC-SHA256`. Existing v1 vaults remain readable and can be upgraded non-destructively in **Settings → Synora → Quantum-Safe Encryption**.

---

## 1. What Gets Encrypted

When E2EE is enabled on a vault, the client plugin (`plugin/src/sync/engine.ts` + `plugin/src/sync/pqc.ts`) encrypts before upload:

- Markdown notes and plain-text files
- Binary attachments (images, PDFs, audio, arbitrary vault files up to the server's 25 MB payload limit)
- File paths and folder hierarchy (blinded locally to `e2ee/<HMAC-SHA-256>`)
- File metadata (`path`, `size`, `mtimeMs`, `plaintextHash`) inside `encryptedMeta`
- Offline conflict copies (`<name>.conflict-<timestamp>-<device>.<ext>`)

Plaintext filenames, folder structures, and note contents are never transmitted to the server.

---

## 2. `SYN2` Authenticated Wire Format

Every encrypted blob and metadata payload in v2 uses a 21-byte header:

```text
[ 4 bytes: "SYN2" (0x53 0x59 0x4E 0x32) ]
[ 1 byte:  0x02 (AES-256-GCM suite) ]
[ 4 bytes: uint32BE epoch ]
[ 12 bytes: fresh CSPRNG 96-bit IV ]
[ N bytes: AES-256-GCM ciphertext + 16-byte authentication tag ]
```

Additional Authenticated Data (AAD) binds the envelope context to prevent cross-context substitution or epoch tampering:

- File blobs: `SYN2|blob|epoch=<N>`
- File metadata: `SYN2|meta|epoch=<N>`
- Verification check: `SYN2|keycheck|epoch=<N>`

Each encryption call generates a fresh 12-byte IV via `crypto.getRandomValues`. Older v1 clients reject `SYN2` payloads immediately instead of silently corrupting files.

---

## 3. Hybrid Device Key Distribution (`ML-KEM-768 + X25519`)

1. Each device generates a local identity keypair on-device:
   - `ML-KEM-768` (`1,184 B` public key, `2,400 B` secret key)
   - `X25519` (`32 B` public key, `32 B` secret key)
   - Deterministic `fingerprint = SHA-256("synora-device-fp-v2|" || mlKem768Pub || x25519Pub)`
2. Private keys never leave the device (`plugin` local data only). Only `publicKeys` are uploaded to the server.
3. When a trusted device approves a newly paired device, it performs:
   - Ephemeral `X25519` shared secret (`ssClassical`)
   - `ML-KEM-768.encapsulate(recipient.mlKem768Pub)` (`kemCiphertext`, `ssPqc`)
   - Transcript-bound `HKDF-SHA-256` combining `ssPqc || ssClassical || kemCiphertext || ephPub || recipientXPub`, domain-separated with `vaultId`, `recipientDeviceId`, and `epoch`
   - `AES-256-GCM` wrapping of the `VaultKeyring` into a `SealedKeyEnvelope` (`POST /api/e2ee/envelopes`).
4. The new device decapsulates locally (`GET /api/e2ee/envelopes/me`), verifies the `keyCheck` token, and starts syncing.

---

## 4. Independent Recovery & Key Rotation

- **Recovery Key (`Argon2id`):** Vault creation generates a 140-bit `SYNR-...` recovery key (or accepts an 8+ char custom recovery passphrase). `Argon2id` (`m=19456`, `t=2`, `p=1`) derives a 32-byte key that wraps the `VaultKeyring` into `vault.e2ee.recoveryWrap`. Any paired device can unlock independently if the original device is unavailable.
- **Key Rotation (`epoch -> epoch + 1`):** Triggered in **Settings → Synora → Quantum-Safe Encryption → Rotate keys / recovery**. Generates a fresh 32-byte epoch secret, wraps it only for verified non-revoked devices, and updates `recoveryWrap`.

---

## 5. Verifying Your Encryption Status

1. Open **Obsidian → Settings → Synora → Quantum-Safe Encryption**.
2. Confirm **Status** reads `Active — Encrypted locally before upload (Epoch N)`.
3. Confirm **Active algorithms** lists `ML-KEM-768 (FIPS 203) · X25519 · AES-256-GCM (SYN2) · HKDF-SHA-256 · Argon2id`.
4. Check **Security & audit log** for `vault_created` / `e2ee_upgraded`, `key_envelope_issued`, and `e2ee_rotated` events.
5. On your VPS, inspect stored records (`deployment/lite/data/api/blobs/`): paths appear as `e2ee/<64-hex>` and blob files begin with magic bytes `SYN2`.

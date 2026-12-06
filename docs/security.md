# Synora Security & Threat Model

This document describes Synora's end-to-end security controls, device authentication model, pairing verification, revocation workflow, and threat boundaries.

---

## 1. Threat Model & Trust Boundaries

| Asset | Protected Against | How Synora Protects It |
| :--- | :--- | :--- |
| Vault notes, PDFs, images, filenames | Curious server host, compromised cloud storage, backup exposure | Optional client-side **Quantum-Safe v2 E2EE** (`SYN2` `AES-256-GCM` + `HMAC-SHA-256` blinded paths) |
| Long-term vault key exchange | Harvest-now-decrypt-later & classical ECDH breaks | Hybrid **ML-KEM-768 (FIPS 203) + X25519** key encapsulation via `HKDF-SHA-256` |
| Unauthorized device enrollment | Stolen/intercepted QR code or rogue pairing attempt | 5-minute single-use pairing codes + rate limiting + **explicit fingerprint verification** before key provisioning |
| Lost or compromised device | Ongoing unauthorized sync | Instant **device revocation** (WS closed `4001`, token rejected, envelopes purged) + **key rotation** (`epoch + 1`) |
| Network eavesdropping | Passive / active network MITM | Strict `https://` & `wss://` enforcement (HTTP allowed only for loopback dev) |

### What the Server Can Still Access
Even with Quantum-Safe E2EE enabled, the server requires minimal operational metadata to route sync traffic:
- Vault ID, vault name (chosen at setup), and device names/platforms
- Device token hashes (`SHA-256`), pairing hashes, and device public keys (`mlKem768Pub`, `x25519Pub`, `fingerprint`)
- Sync sequence numbers (`seq`), ciphertext blob hashes/sizes, update timestamps, `e2ee/<hmac>` path tokens, and vault audit events

---

## 2. Device Pairing & Key Verification Flow

Exchanging a QR code grants a device a vault-scoped API token (`syn_dev_...`), **not** automatic decryption keys:

1. An existing device generates a single-use 5-minute pairing code (`obsidian://synora-pair?...`). QR codes never embed permanent credentials, device keys, or recovery secrets.
2. The new device generates a local `ML-KEM-768 + X25519` keypair and submits only its `publicKeys` during `POST /api/pair/complete`.
3. The server registers the new device in an **unverified** key state (`keyVerifiedAt: null`). Unverified devices cannot rotate keys or provision keys to others.
4. On an existing trusted device (**Registered devices**), compare the new device's **Verification Code** (`XXXX-XXXX-XXXX` derived from `SHA-256(mlKem768Pub || x25519Pub)`) and click **Approve & Send Key**.
5. If no trusted device is online, the user unlocks locally using the independent **Argon2id Recovery Key** (`SYNR-...`).

---

## 3. Lost or Compromised Device Response

1. Open **Settings → Synora → Registered devices** on any remaining trusted device.
2. Click **Revoke** next to the lost device:
   - Server sets `revokedAt`, closes any active WebSocket with close code `4001` (`device_revoked`), invalidates unused pairing codes created by that device, and deletes its sealed key envelopes.
3. Click **Rotate keys / recovery** under **Quantum-Safe Encryption**:
   - Increments `epoch`, generates a fresh 256-bit epoch key, re-wraps `recoveryWrap`, and encapsulates `epoch + 1` **only** for verified non-revoked devices.
   - The revoked device cannot decrypt any files written under `epoch + 1`.

---

## 4. API & Server Hardening

- **Credentials:** Setup key (`SYNORA_API_KEY`) is stored with `0600` permissions in `.env`, used once during vault creation, and discarded by the client. Per-device tokens (`syn_dev_...`) are stored server-side solely as `SHA-256` hashes.
- **WebSocket auth:** `/ws` accepts `Authorization: Bearer ...` or an initial `{ type: "auth", token }` frame within `5000 ms`—never query-string tokens.
- **Rate limiting:** `POST /api/vaults` and `POST /api/pair/complete` rate-limit after 15 failed attempts per 60-second window per IP.
- **HTTP security headers:** `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on all `/api/*` routes.
- **Audit logging & log redaction:** Security events are recorded per vault (`GET /api/audit`); Fastify logs redact `authorization`, `cookie`, `deviceToken`, `pairingCode`, and `apiKey`.

---

## 5. Safe Migration From Existing Installations

- **Unencrypted → Quantum-Safe v2:** Available in **Settings → Synora → Enable Quantum-Safe E2EE** before syncing initial files.
- **Legacy v1 (`PBKDF2` + `SYN1`) → Quantum-Safe v2 (`SYN2`):** Available in **Settings → Synora → Upgrade vault to Quantum-Safe v2**. The v2 keyring retains `legacyV1MasterKeyB64` and derives the identical `HMAC-SHA-256` path key so existing `SYN1` blobs stay readable without losing notes, offline queues, or conflict copies, while all new edits encrypt with `SYN2`. Older v1-only clients reject `SYN2` envelopes rather than corrupting encrypted vaults.

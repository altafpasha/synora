# Synora Quantum-Safe Sync (Post-Quantum Cryptography)

**Synora — Private Knowledge. Encrypted Everywhere. Ready for the Quantum Era.**

Synora Quantum-Safe Sync protects Obsidian vaults using **client-side end-to-end encryption (`AES-256-GCM`)** paired with **hybrid post-quantum key establishment (`ML-KEM-768` + `X25519`)** and **memory-hard recovery key derivation (`Argon2id`)**.

> **Honest security positioning:** Synora does not claim to be "quantum-proof." It implements **post-quantum-resistant (quantum-ready) hybrid key establishment** (`ML-KEM-768` FIPS 203 combined with classical `X25519`) for device key provisioning and key rotation, alongside `AES-256-GCM` for symmetric content encryption.

---

## Cryptographic Architecture

| Component | Algorithm | Implementation | Purpose |
| :--- | :--- | :--- | :--- |
| Key encapsulation | **ML-KEM-768** (FIPS 203) | `@noble/post-quantum` | Post-quantum-resistant device key establishment |
| Classical key exchange | **X25519** | `@noble/curves` | Classical ECDH protection in hybrid combiner |
| File & metadata encryption | **AES-256-GCM** | Web Crypto (`crypto.subtle`) | Authenticated encryption of vault notes, attachments & metadata (`SYN2`) |
| Key derivation | **HKDF-SHA-256** | `@noble/hashes` | Domain-separated hybrid secret combiner & epoch subkeys |
| Password-based recovery | **Argon2id** (RFC 9106) | `@noble/hashes` | Memory-hard recovery key wrapping (`m=19456, t=2, p=1`) |
| Path blinding | **HMAC-SHA-256** | Web Crypto (`crypto.subtle`) | Blinded server paths (`e2ee/<64-hex>`) |

---

## Why Post-Quantum Cryptography & Hybrid Mode Matter

1. **Harvest now, decrypt later:** Encrypted backups or captured network traffic stored today could be decrypted years from now if cryptographically relevant quantum computers break classical elliptic-curve key exchange (`X25519`).
2. **What ML-KEM-768 does:** `ML-KEM-768` (standardized in **NIST FIPS 203**) is a lattice-based Key Encapsulation Mechanism (KEM). It is used to securely establish shared secrets for wrapping vault keys between trusted devices—never to encrypt bulk note payloads directly. `AES-256-GCM` encrypts the actual vault files and metadata.
3. **Why Hybrid (`ML-KEM-768 + X25519`):** Combining a NIST-standardized post-quantum KEM with battle-tested `X25519` via domain-separated `HKDF-SHA-256` ensures security holds as long as **either** primitive remains unbroken.
4. **Why local encryption:** Your Markdown notes, PDFs, images, and folder names are encrypted on your Desktop, Android, or iOS device before upload. Private device keys and recovery keys never leave your device.

---

## Implemented vs. Planned Capabilities

### Implemented and Verified
- Local `ML-KEM-768` + `X25519` device identity keypair generation (pure JS/Web Crypto; zero native dependencies; Desktop, Android & iOS compatible).
- Hybrid `ML-KEM-768` + `X25519` + `HKDF-SHA-256` + `AES-256-GCM` sealed key envelope distribution (`POST /api/e2ee/envelopes`, `GET /api/e2ee/envelopes/me`).
- Explicit device verification fingerprints (`XXXX-XXXX-XXXX`) and trusted-device approval before key provisioning.
- Independent `Argon2id` recovery key (`SYNR-...` 140-bit or custom passphrase) wrapping the vault keyring (`recoveryWrap`).
- Epoch-based key rotation (`POST /api/vault/e2ee/rotate`) that increments `epoch`, issues new epoch keys only to verified non-revoked devices, and prevents revoked devices from decrypting future writes.
- `SYN2` authenticated binary envelope for notes, images, PDFs, attachments, and encrypted metadata (`path`, `size`, `mtimeMs`, `plaintextHash`) with unique 96-bit random IVs and AAD binding.
- Safe backward-compatible upgrade from legacy `v1` (`PBKDF2-SHA256` + `SYN1`) to `v2` (`SYN2`).
- SQLite (Lite) and CouchDB (Standard) persistence and verified migration (`server/src/migrate.js`).

### Planned / Future Enhancements
- Background full-vault re-encryption sweep after key rotation (currently new/edited files use the rotated `epoch + 1` key immediately while prior-epoch server blobs remain readable via the wrapped epoch keyring).
- Optional hardware key / WebAuthn PRF recovery key wrapping.
- Post-quantum TLS termination at external Cloudflare Tunnel / reverse proxy edges (controlled by Cloudflare / browser TLS stacks rather than Synora plugin code).

---

## Current Limitations

- **Optional per vault:** E2EE is opt-in when creating or configuring a vault. Unencrypted vaults rely on HTTPS/WSS transport security and per-device tokens.
- **Argon2id memory tuning:** Pure-JS Argon2id uses `m = 19456` KiB (`~19 MiB`), `t = 2`, `p = 1` so mobile WebViews (Android/iOS) do not hit memory pressure or UI freezes.
- **Metadata visibility:** Servers still observe operational metadata required to sync (vault ID, device names/platforms, `epoch`, timestamps, ciphertext byte lengths, SHA-256 of ciphertext blobs, and `e2ee/<hmac>` blinded path tokens).
- **No server-side recovery reset:** If you lose both your recovery key and all already-unlocked devices, encrypted notes cannot be decrypted.

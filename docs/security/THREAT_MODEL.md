# Synora Threat Model

## System Scope

Synora synchronizes Obsidian vaults across Desktop (Windows, macOS, Linux), Android, and iOS clients through a self-hosted Node.js 22 / Fastify backend deployed in either **Lite Mode** (SQLite WAL + filesystem blobs) or **Standard Mode** (CouchDB 3.4 over private Docker network), exposed over HTTPS/WSS via Cloudflare Tunnel or Caddy TLS.

## Trust Boundaries

1. **Client Device Boundary (Obsidian Plugin):** Trusted execution context holding plaintext Markdown/attachments, E2EE passphrases/recovery keys, and device private keys (`ML-KEM-768` + `X25519`). Private keys and plaintext passphrases must never leave the device.
2. **Transport Boundary (Internet -> Cloudflare Tunnel / Caddy -> Fastify):** Enforces HTTPS/WSS (`wss://`) for remote deployments (loopback `localhost`/`127.0.0.1` permitted only for local development/testing), HTTP security headers (`HSTS`, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on `/api/*`), and redacted logging.
3. **API & Storage Boundary (`api` container -> SQLite / CouchDB):** Enforces per-device bearer authentication, cross-vault isolation, path validation, content-hash integrity, rate limiting, and non-root read-only container execution (`USER node`, `read_only: true`, `cap_drop: ALL`).

## Assets & Protections

| Asset | Threat | Mitigation in Synora |
|---|---|---|
| Vault setup key (`SYNORA_API_KEY`) | Leakage via QR code or device persistence | Setup key is used once in `POST /api/vaults`, never saved on clients, and never placed in QR codes; protected by constant-time comparison and rate limiting |
| Per-device token (`syn_dev_...`) | Theft of lost mobile device or log leakage | Stored server-side only as SHA-256 digest; individually revocable (`POST /api/devices/:id/revoke`), immediately terminating HTTP and WebSocket access; redacted in logs |
| QR pairing enrollment (`obsidian://synora-pair`) | Interception, brute-force, or replay attack | Single-use atomic redemption, 5-minute TTL (`300s`), IP rate limiting (`15`/min), pairing code contains no permanent secrets or encryption keys |
| Vault notes & attachments (E2EE enabled) | Untrusted VPS host / database compromise | Client-side `AES-256-GCM` encryption (`SYN2`) with random 96-bit nonces and context AAD, `HMAC-SHA-256` blinded file paths (`e2ee/<digest>`), and local `Argon2id` recovery key derivation |
| Multi-device E2EE key distribution | Unauthorized device impersonation / rogue key swap | Explicit device verification fingerprints (`computePublicKeyFingerprint`), server enforcement blocking unauthorized key replacement (`409 device_keys_already_registered`), sealed key envelopes via hybrid `ML-KEM-768` + `X25519` + `HKDF-SHA-256`, and epoch key rotation excluding revoked devices |
| Synced filesystem / blobs | Path traversal (`../`), blob tampering | Strict `validateVaultPath` rejecting `..`, `.`, `\`, leading `/`, null bytes, and empty segments; SHA-256 hash verification on blob upload and commit; stale-revision `409` conflict preservation |

## Cryptographic Scope & Honest Limitations

- **Hybrid PQC boundary:** Synora v2 E2EE uses **hybrid `ML-KEM-768` (FIPS 203) + `X25519`** key encapsulation (`@noble/post-quantum` + `@noble/curves`) for **sealed device key envelopes** (`pqc.ts`). Symmetric content encryption (`AES-256-GCM`), path blinding (`HMAC-SHA-256`), recovery wrapping (`Argon2id`), and external transport TLS (Cloudflare/Caddy HTTPS) rely on standard symmetric/classical primitives rather than end-to-end post-quantum transport signatures.
- **Malicious server operator caveat:** A compromised server cannot decrypt `SYN2`-encrypted file payloads or paths without a client passphrase/device private key, but can still withhold sync updates (denial of service), observe timing/ciphertext sizes, or refuse revocations unless verified client-side.
- **Shared Obsidian host:** Security of local plaintext notes and stored device credentials assumes the user's OS/device keychain and Obsidian runtime are uncompromised.

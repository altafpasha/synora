# Synora — Project Context

## Product vision

Synora is a simple, self-hosted, optionally end-to-end encrypted synchronization plugin for Obsidian across desktop, Android, and iOS.

A user can:
1. Install the same Synora Obsidian plugin on laptop, Android, and iOS.
2. Deploy Synora Server on an Ubuntu VPS using one guided installer that automatically adapts between **Lite Mode** (1 GB RAM / 1 vCPU, SQLite) and **Standard Mode** (2+ GB RAM / 2+ vCPU, CouchDB), or upgrade from Lite to Standard without data loss.
3. Connect a first device (optionally enabling client-side E2EE with a vault passphrase), pair additional devices with a short-lived single-use QR code, and manage/revoke devices or inspect vault audit logs.
4. Synchronize Markdown notes and attachments incrementally, recover cleanly after offline periods or mobile background suspension, and resolve conflicts via preserved conflict copies.

## Platform & security constraints

- **Obsidian mobile runtime:** Zero Node.js or Electron APIs in `plugin/`. Uses Obsidian APIs (`Vault`, `FileManager`, `requestUrl`, `Platform`, `Modal`) and Web Crypto (`crypto.subtle`) + `uqr`.
- **Mobile background suspension:** Android and iOS suspend background apps/WebViews; Synora focuses on foreground sync, WebSocket triggers while active, `visibilitychange` / `pageshow` / `online` resume sync, and persisted offline queuing.
- **E2EE design:** `PBKDF2-SHA256` (210k iterations) + `HKDF-SHA256` derives `AES-256-GCM` (`contentKey`) and `HMAC-SHA256` (`pathMacKey`). Passphrases never leave the device and are never included in QR codes.

## Implemented milestones: M1–M7

- **M1:** Desktop/mobile Obsidian plugin foundation with HTTPS enforcement.
- **M2:** Adaptive Ubuntu installer (`installer/install.sh`, `installer/lib/system-detect.sh`), Lite/Standard Compose stacks (`deployment/lite/`, `deployment/standard/`), Lite → Standard upgrade (`installer/upgrade-to-standard.sh`), and backup/restore (`installer/backup-and-restore.sh`).
- **M3 & M4:** Vault creation, short-lived single-use pairing codes with lock/transaction replay protection, QR enrollment (`obsidian://synora-pair?...` without secrets), per-device tokens, and device listing/revocation.
- **M5:** Incremental cursor sync (`GET /api/sync/changes`), content-addressed blobs (`PUT/GET /api/sync/blobs/:hash` with 0-byte proxy fallback), optimistic revision commits (`POST /api/sync/commit`), WebSocket `sync_available` events + 15s active-window polling fallback, content-hash initial/offline vault scanning, race-safe persistent queue (`contentHash`, `revision`, `retryCount`, `status`, `lastError`), structured diagnostic logging, `.obsidian/` exclusion, and conflict preservation.
- **M6 (Lifecycle hardening + QA checklist):** `pageshow`/`pagehide`/`visibilitychange`/`online` handlers, transient retry backoff, conflict recovery modal (`ConflictRecoveryModal`), and [docs/MOBILE_QA.md](docs/MOBILE_QA.md) for physical device testing.
- **M7 (E2EE + security hardening):** Zero-knowledge Web Crypto E2EE (`plugin/src/sync/crypto.ts`), vault audit log (`GET /api/audit`), rate limiting on setup & pairing, and `no-store`/`nosniff` API response headers.

## Remaining verification outside this workspace

- Physical Android and iOS device QA per [docs/MOBILE_QA.md](docs/MOBILE_QA.md).
- Live Ubuntu VPS execution of `install.sh`, `upgrade-to-standard.sh`, and Cloudflare Tunnels.

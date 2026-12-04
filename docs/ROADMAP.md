# Synora roadmap

## M1 — Plugin foundation (completed)
- TypeScript Obsidian plugin (`isDesktopOnly: false`), zero Node.js/Electron APIs, HTTPS enforcement

## M2 — Adaptive VPS deployment (completed)
- Hardware/OS/Docker/port/install detection (`installer/lib/system-detect.sh`)
- Lite Mode (SQLite + WebSocket + Cloudflare Tunnel) and Standard Mode (CouchDB + WebSocket + Cloudflare Tunnel / Caddy)
- Verified Lite → Standard migration (`installer/upgrade-to-standard.sh`) and backup/restore (`installer/backup-and-restore.sh`)

## M3 & M4 — Vault creation, pairing & QR onboarding (completed)
- One-time setup key vault creation, 5-min single-use pairing codes, QR enrollment without secrets
- Per-device SHA-256 hashed tokens, device listing, immediate revocation, WebSocket auth

## M5 — Sync engine (completed)
- Incremental cursor feed, content-addressed binary blobs, optimistic revision commits
- Persisted offline queue, startup/reconnect reconciliation, `.obsidian/` exclusion, attachments
- Non-destructive `.conflict-...` preservation

## M6 — Mobile lifecycle hardening & QA (hardening completed; physical device QA pending)
- `visibilitychange`/`pageshow`/`pagehide`/`online` lifecycle hooks, transient retry backoff, conflict recovery modal
- Physical Android/iOS validation checklist documented in [docs/MOBILE_QA.md](MOBILE_QA.md)

## M7 — End-to-end encryption & security hardening (completed)
- Client-side Web Crypto E2EE (PBKDF2-SHA256 + HKDF-SHA256 + AES-256-GCM + HMAC-SHA256 blinded paths)
- Vault-scoped audit log (`GET /api/audit`) and UI viewer
- Setup & pairing rate limiting, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`

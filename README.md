# Synora

**Synora — Private Knowledge. Encrypted Everywhere. Ready for the Quantum Era.**

An open-source, self-hosted synchronization plugin for Obsidian across desktop and mobile (Windows, macOS, Linux, Android, and iOS), with QR pairing, offline recovery, conflict preservation, and optional **Quantum-Safe Sync** (`ML-KEM-768` + `X25519` hybrid key exchange, `AES-256-GCM`, `HKDF-SHA-256`, and `Argon2id` recovery).

- **Official Website:** [https://synora.codesec.me/](https://synora.codesec.me/)
- **Documentation:** [https://synora.codesec.me/docs/](https://synora.codesec.me/docs/)
- **Technical Blog & Guides:** [https://synora.codesec.me/blog/](https://synora.codesec.me/blog/)
- **Obsidian Community Plugin:** [Synora Directory](https://community.obsidian.md/plugins/synora) (`obsidian://show-plugin?id=synora`)
- **GitHub Repository:** [https://github.com/altafpasha/synora](https://github.com/altafpasha/synora)

Synora lets you run your own private Obsidian sync server on an Ubuntu VPS in one guided command, connect your first vault with a URL and setup key, pair additional devices using a short-lived QR code, and optionally encrypt your notes end-to-end before they ever leave your device.

### One-Line Server Installation

```bash
curl -fsSL https://synora.codesec.me/install.sh | sudo bash
```

Pinned by default to verified release tags (override with `-s -- --version <tag|main>` or `SYNORA_VERSION=<tag|main>`). See the [Server Installation Guide](https://synora.codesec.me/docs/server-installation/) for options and manual verification.

---

## Supported Platforms & Requirements

- **Server OS & Architecture:** Ubuntu `22.04 LTS`, `24.04 LTS`, and `26.04 LTS` on `AMD64` (`x86_64`) and `ARM64` (`aarch64`).
- **Server Resources:**
  - **Lite Mode:** Minimum `1 GB RAM` / `1 vCPU` (SQLite WAL + Cloudflare Tunnel).
  - **Standard Mode:** Recommended `2+ GB RAM` / `2+ vCPU` (CouchDB 3.4 + Cloudflare Tunnel or Caddy HTTPS).
  - Root/`sudo` privileges; `git`, `curl`, `tar`, `openssl`, and `sha256sum` (installed automatically on Ubuntu if missing), plus Docker Engine & Docker Compose v2 (installed automatically by `installer/install.sh` if missing).
  - No domain name or open firewall ports needed for **Cloudflare Quick Tunnel**. A Cloudflare Tunnel token or open ports `80`/`443` (Standard Mode Caddy) are required for a custom domain.
- **Obsidian Clients:** Obsidian `1.5.0+` on **Desktop** (Windows, macOS, Linux), **Android**, and **iOS** (`isDesktopOnly: false`).

---

## Overview

Existing self-hosted sync setups often require configuring databases, reverse proxies, CORS rules, and complex client settings by hand. Synora hides that complexity behind:

- **One guided VPS installer** (`installer/install.sh`) that inspects your server's hardware and automatically selects **Lite Mode** (1 GB RAM / 1 vCPU) or **Standard Mode** (2+ GB RAM / 2+ vCPU).
- **Zero-config HTTPS via Cloudflare Tunnel** (instant Quick Tunnel or your own Permanent Cloudflare Tunnel, plus optional Caddy HTTPS in Standard Mode).
- **QR-code device pairing** that uses short-lived, single-use enrollment codes (`obsidian://synora-pair?...`) and never embeds permanent credentials or encryption keys in QR codes.
- **Bidirectional incremental sync** for Markdown notes and binary attachments, with an offline queue and non-destructive `.conflict-...` copies instead of silent overwrites.
- **Optional client-side Quantum-Safe E2EE (`SYN2`):** Uses **ML-KEM-768 (FIPS 203)** + **X25519** hybrid key establishment (`@noble/post-quantum` & `@noble/curves`), **HKDF-SHA-256** domain-separated key derivation, **Argon2id** recovery wrapping, **AES-256-GCM** file/metadata encryption, and **HMAC-SHA-256** blinded paths (`e2ee/<digest>`). Backward-compatible with legacy `v1` (`PBKDF2-SHA256` + `SYN1`) vaults.
- **Synora AI Connect (`v0.5.0` — Remote MCP + OAuth 2.1):** Connect **ChatGPT**, **Claude**, or any compatible MCP client to your Obsidian vault over `/mcp` (Streamable HTTP) with OAuth 2.1 + PKCE `S256`, Dynamic Client Registration, single-use plugin approval codes, per-vault read-only defaults, and E2EE-safe local execution inside the Obsidian plugin.
- **Desktop & mobile compatibility** — built purely with Obsidian APIs and audited pure-JS/Web Crypto primitives (no Node.js or Electron dependencies inside the plugin).

> **Important notes & current status**
> - **Mobile background limits:** Android and iOS suspend background apps and WebViews, so Synora focuses on fast foreground sync, real-time WebSocket updates + 15s active-window polling fallback, and reliable reconnect/resume sync rather than continuous background syncing.
> - **Testing scope:** Automated unit and integration suites pass locally (`51` server tests including OAuth 2.1, MCP Gateway, command routing, zero-knowledge E2EE AI Connect, PQC envelope/rotation/upgrade & two-vault HTTP + server-restart E2E tests; `34` plugin tests including local AI executor, ML-KEM-768 + X25519 hybrid E2EE, nonce uniqueness, key rotation, v1→v2 upgrade, and encrypted attachment/conflict sync). Physical Android/iOS device QA ([docs/MOBILE_QA.md](docs/MOBILE_QA.md)) and live Ubuntu VPS container runs should still be validated on your target hardware.

---

## How It Works

### 1. Adaptive Server Architecture (Lite & Standard)

The Obsidian plugin uses the exact same HTTP + WebSocket API regardless of which mode your server runs:

```text
Obsidian (Desktop / Android / iOS)
        │  HTTPS + WSS (Bearer deviceToken)
        ▼
Cloudflare Tunnel (or Caddy HTTPS)
        │
        ▼
Synora API (Node.js 22 + Fastify + WebSocket)
   ├── Lite Mode     ──▶ SQLite (WAL) + Content-Addressed Blobs   [1 GB RAM / 1 vCPU]
   └── Standard Mode ──▶ CouchDB 3.4 (internal Docker network)    [2+ GB RAM / 2+ vCPU]
```

- **Lite Mode (`deployment/lite/docker-compose.yml`):** Lightweight stack (`api` + `cloudflared`) backed by Node.js built-in SQLite (`node:sqlite`) and memory caps tuned for 1 GB RAM VPS instances.
- **Standard Mode (`deployment/standard/docker-compose.yml`):** Backed by CouchDB 3.4 on a private Docker bridge network (port `5984` is never exposed publicly), suitable for larger vaults and more devices.
- **Non-destructive upgrades:** You can upgrade from Lite Mode to Standard Mode anytime with `installer/upgrade-to-standard.sh`, which backs up SQLite data, migrates vaults, devices, pairings, files, blobs, and audit logs to CouchDB, verifies integrity, and keeps existing device tokens working.

### 2. Security, Pairing & Quantum-Safe Encryption

1. **Vault creation:** Your first device sends the one-time server setup key (`SYNORA_API_KEY`) to `POST /api/vaults` (alongside its local `ML-KEM-768` + `X25519` public keys), receives a per-device bearer token (`syn_dev_...`), and discards the setup key.
2. **QR device pairing & verification:** An already-connected device calls `POST /api/pair/start` to generate a single-use, 5-minute code (`XXXX-XXXX-XXXX`) encoded in `obsidian://synora-pair?url=...&code=...&exp=...&vault=...`. The joining device generates its own `ML-KEM-768` + `X25519` keypair locally and enters a pending verification state until either a trusted device verifies its fingerprint (`XXXX-XXXX-XXXX`) and provisions a sealed hybrid key envelope, or the user unlocks independently via the `Argon2id` recovery key.
3. **Device revocation, key rotation & audit log:** Any verified device in a vault can list devices (`GET /api/devices`), immediately revoke a lost device (`POST /api/devices/:id/revoke`, closing its WebSocket and purging its key envelopes), rotate vault keys (`epoch + 1`, excluding revoked devices), and inspect vault security events (`GET /api/audit`).
4. **Quantum-Safe End-to-End Encryption (`SYN2`, optional):** When enabled:
   - **Key establishment:** `ML-KEM-768` (FIPS 203) + `X25519` combined via domain-separated `HKDF-SHA-256`.
   - **File & metadata encryption:** Notes, PDFs, images, attachments, and metadata (`path`, `size`, `mtimeMs`, `plaintextHash`) are encrypted locally with `AES-256-GCM` (`SYN2` header + epoch + fresh 96-bit IV + AAD) before upload.
   - **Recovery & path blinding:** Independent `Argon2id` recovery key (`SYNR-...`) wraps the vault keyring; server paths are blinded with `HMAC-SHA-256` (`e2ee/<digest>`).
   - **Legacy v1 compatibility:** Existing `PBKDF2-SHA256` (`SYN1`) vaults remain supported and can upgrade non-destructively in **Settings → Synora → Quantum-Safe Encryption**.

### 3. Bidirectional Sync & Conflict Safety

- **Incremental cursor & blobs:** Devices upload binary content once (`PUT /api/sync/blobs/:hash` verified by SHA-256), commit revisions (`POST /api/sync/commit`), and pull changes monotonically (`GET /api/sync/changes?since=<seq>`).
- **Content-hash scanning & race-safe queue:** Startup/sync scans verify files by SHA-256 content hash (not timestamps alone). Each queued operation tracks `path`, `op`, `contentHash`, `expectedRevision`, `retryCount`, `status`, and `lastError`, using operation IDs so concurrent edits made mid-upload are preserved and rebased instead of dropped.
- **Real-time + polling + offline recovery:** Active clients receive `sync_available` notifications over `/ws`, fall back to 15-second polling while visible, flush active editor buffers before manual sync, and flush persisted offline changes on startup, network reconnect (`online`), or mobile foreground resume (`visibilitychange` / `pageshow`).
- **Accurate status & diagnostics:** Status distinguishes `Connected`, `Scanning vault`, `Uploading`, `Downloading`, `Up to date`, `Offline`, `Failed`, and `Conflict detected`, reports exact uploaded/downloaded/conflict counts (or `Already up to date.`), and records sanitized diagnostic logs in **Settings → Synora → Sync diagnostics** without logging tokens or note contents.
- **Conflict preservation:** If two devices edit the same note concurrently—or one deletes a note edited offline on another—Synora never overwrites silently. It saves the local edit as `<name>.conflict-<timestamp>-<device>.<ext>` and surfaces it in **Synora: Review sync conflicts**.
- **Default exclusions:** `.obsidian/`, `.git/`, `.trash/`, `.DS_Store`, and `Thumbs.db` are excluded by default (configurable in plugin settings).

---

## How to Use

### Step 1: Deploy the Synora Server (Ubuntu 22.04 / 24.04 / 26.04 LTS VPS)

Requirements:
- An Ubuntu 22.04, 24.04, or 26.04 LTS VPS (AMD64 or ARM64, minimum 1 GB RAM recommended).
- No domain name or open ports needed if using **Cloudflare Quick Tunnel** (default). Use a Cloudflare Tunnel token or open ports `80`/`443` for a permanent custom hostname.

SSH into your VPS and run the one-line bootstrap installer:

```bash
curl -fsSL https://synora.codesec.me/install.sh | sudo bash
```

Or install manually from Git:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone --branch 0.5.0 https://github.com/altafpasha/synora.git
cd synora
sudo bash installer/install.sh
```

The installer detects your CPU, RAM, disk, architecture, OS, Docker, ports, and existing installations, recommends **Lite** or **Standard**, asks how you want HTTPS exposed, starts the containers, and prints your **Server URL** and one-time **Connection key** (save it in a password manager).

### Step 2: Install the Obsidian Plugin

- **Option A — Obsidian Community Plugins (Recommended — Desktop, Android, iOS):**
  Open Obsidian → **Settings → Community plugins → Turn on community plugins → Browse**, search for **"Synora"** (or open [`obsidian://show-plugin?id=synora`](obsidian://show-plugin?id=synora) / [community.obsidian.md/plugins/synora](https://community.obsidian.md/plugins/synora)), then click **Install** and **Enable**.

- **Option B — Manual GitHub Release:**
  Download `main.js`, `manifest.json`, and `styles.css` from the tagged [GitHub Release (`0.5.0`)](https://github.com/altafpasha/synora/releases) into `<YourVault>/.obsidian/plugins/synora/`.

- **Option C — Build locally from source (requires Node.js 22+ and npm):**

```bash
cd plugin
npm install
npm run build
```

Copy `plugin/main.js`, `plugin/manifest.json`, and `plugin/styles.css` into your vault's plugin directory:

```text
<YourVault>/.obsidian/plugins/synora/
```

Then in Obsidian: **Settings → Community plugins → Turn on community plugins → Reload → Enable Synora**.

### Step 3: Connect Your First Device

1. Open Obsidian → **Settings → Synora**.
2. Select **Create new vault (First device)**.
3. Enter:
   - **Server URL** (e.g. `https://...trycloudflare.com` or `https://sync.example.com`)
   - **Server setup key** (printed once by `install.sh`)
   - **Vault name** and **This device name**
   - **Encryption passphrase** *(optional, 8+ chars — recommended)*
4. Click **Create vault & connect**. Sync starts automatically.

### Step 4: Pair Additional Devices (Phone, Tablet, Second Computer)

1. Generate a 5-minute, single-use pairing QR code in **either** of two ways:
   - **In Obsidian (on any connected device):** Click **Generate QR code** in **Settings → Synora** (or run **Synora: Pair another device (QR code)**), **or**
   - **On your VPS terminal:** Run `sudo bash installer/pair.sh` to print a scannable QR code and 12-character code directly in SSH.
2. On the new device:
   - Scan the QR code with your camera to open Obsidian's pairing confirmation modal, **or**
   - Paste the `obsidian://synora-pair?...` link or 12-character code (`XXXX-XXXX-XXXX`) under **Pair existing vault (QR / code)**.
3. If your vault uses E2EE, enter your **Vault passphrase** when prompted to unlock decryption and sync.

### Step 5: Connect AI Assistants via Synora AI Connect (Optional)

1. Open **Obsidian → Settings → Synora → AI Connections**.
2. Copy your **MCP Endpoint** (`https://<your-synora-host>/mcp` — works with Cloudflare Quick Tunnel, Permanent Cloudflare Tunnel, or your own HTTPS domain).
3. Click **Connect with ChatGPT**, **Connect with Claude**, or **Authorize MCP Client**, choose read-only (default) or explicit write permissions, and click **Generate OAuth Approval Code**.
4. Paste the MCP Endpoint into your AI client and enter the one-time `AI-XXXX-YYYY-ZZZZ` approval code on the OAuth consent page. AI requests execute locally inside Obsidian without exposing E2EE keys to the server.

---

## Operations: Upgrade, Backup & Restore

- **Upgrade existing server installation & rebuild Docker** (preserves `deployment/<mode>/.env`, vaults, device tokens, E2EE key envelopes, OAuth authorizations, and blobs — automatically applies SQLite/CouchDB schema migrations including AI Connect `v0.5.0`):
  ```bash
  curl -fsSL https://synora.codesec.me/install.sh | sudo bash -s -- --upgrade --latest
  # Or upgrade directly from the latest main branch before a release tag is published:
  curl -fsSL https://synora.codesec.me/install.sh | sudo bash -s -- --upgrade --version main
  ```
  Or directly from your VPS installation directory:
  ```bash
  sudo bash /opt/synora/installer/upgrade.sh                  # pulls latest release, backs up, builds Docker & deploys
  sudo bash /opt/synora/installer/upgrade.sh --version main   # upgrades directly from main branch
  sudo bash /opt/synora/installer/upgrade.sh --local          # rebuilds Docker from local files only
  ```
  (Interactive runs of `install.sh` or `installer/install.sh` on an existing `/opt/synora` server also offer downloading the new update, rebuilding Docker, and deploying automatically.)
- **Upgrade Lite Mode → Standard Mode** (preserves all vaults, devices, tokens, files, blobs, and audit logs):
  ```bash
  sudo bash installer/upgrade-to-standard.sh
  ```
- **Back up your server** (`lite` or `standard`):
  ```bash
  sudo bash installer/backup-and-restore.sh backup lite
  ```
- **Restore from backup**:
  ```bash
  sudo bash installer/backup-and-restore.sh restore lite deployment/backups/<archive>.tar.gz
  ```

---

## Development & Automated Tests

```bash
# Server unit & integration tests (detection, Lite/Standard, WebSocket, pairing, sync, E2EE/audit)
cd server
npm install
npm test

# Plugin type-check, browser bundle, and sync/E2EE unit tests
cd ../plugin
npm install
npm run build
npm test

# Validate installer scripts and Docker Compose definitions
bash -n docs/install.sh installer/install.sh installer/pair.sh installer/upgrade-to-standard.sh installer/backup-and-restore.sh installer/lib/system-detect.sh
SYNORA_API_KEY=0123456789abcdef0123456789abcdef SYNORA_DOMAIN=sync.example.com ACME_EMAIL=test@example.com COUCHDB_USER=synora COUCHDB_PASSWORD=testpass CLOUDFLARE_TUNNEL_TOKEN=test-token docker compose -f deployment/lite/docker-compose.yml --profile quick --profile named config --quiet
SYNORA_API_KEY=0123456789abcdef0123456789abcdef SYNORA_DOMAIN=sync.example.com ACME_EMAIL=test@example.com COUCHDB_USER=synora COUCHDB_PASSWORD=testpass CLOUDFLARE_TUNNEL_TOKEN=test-token docker compose -f deployment/standard/docker-compose.yml --profile quick --profile named --profile caddy config --quiet
```

---

## Repository Structure

```text
├── plugin/          # Obsidian TypeScript plugin (Desktop, Android, iOS)
├── server/          # Fastify + WebSocket API (SQLite Lite & CouchDB Standard stores)
├── deployment/      # Separated lite/, standard/, and shared/ Docker Compose configs
├── installer/       # Hardware detection, guided installer, Lite->Standard upgrade, backups
├── docs/            # GitHub Pages site (synora.codesec.me), bootstrap installer, roadmap, QA
```

## Security Notes

- **Transport & credentials:** Remote server URLs require HTTPS (`wss://` for WebSockets). WebSocket auth uses the `Authorization` header or initial auth frame—never query-string tokens.
- **Per-device revocable tokens:** Setup keys (`SYNORA_API_KEY`) are used once during initial vault creation and discarded by the client. Devices receive unique `syn_dev_...` tokens stored server-side only as SHA-256 digests and revocable at any time.
- **QR enrollment safety:** Pairing QR codes carry only short-lived (5-minute), single-use enrollment codes and never embed `SYNORA_API_KEY`, device tokens, or E2EE passphrases.
- **Server hardening:** Pairing and vault-creation endpoints are rate-limited (`15` failed attempts per `60s`), responses include `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` (on `/api/*`), and sensitive fields are redacted from server logs.
- **Optional Quantum-Safe E2EE (`SYN2`):** Enabling encryption protects notes, PDFs, images, and metadata locally with `AES-256-GCM`, binds paths via `HMAC-SHA-256`, wraps device keys with hybrid `ML-KEM-768` + `X25519` (`HKDF-SHA-256`), and protects recovery keys via `Argon2id`. Private keys and recovery secrets never leave your device.

## Further Documentation & Guides

- [Synora Documentation Hub](https://synora.codesec.me/docs/) — Getting Started, Server Install, Quantum-Safe Sync, Mobile Setup, and Troubleshooting
- [Synora Technical Blog](https://synora.codesec.me/blog/) — Android & Desktop sync, Obsidian Sync alternatives comparison, 1 GB VPS tuning, QR pairing, conflict preservation, and SQLite vs. CouchDB architecture
- [docs/quantum-safe-sync.md](docs/quantum-safe-sync.md) — Quantum-Safe Sync (PQC) architecture, implemented vs. planned scope, and limitations
- [docs/encryption.md](docs/encryption.md) — `SYN2` / `SYN1` specification, hybrid KEM, recovery, and key rotation
- [docs/security.md](docs/security.md) — threat model, device verification, revocation, and server hardening
- [docs/SEO-AUDIT-AND-STRATEGY.md](docs/SEO-AUDIT-AND-STRATEGY.md) — SEO/GEO strategy, keyword mapping, social copy, Search Console & validation audit
- [docs/ROADMAP.md](docs/ROADMAP.md) — milestone status from M1 through M8
- [docs/AI_CONNECT_ARCHITECTURE.md](docs/AI_CONNECT_ARCHITECTURE.md) — Synora AI Connect (MCP + OAuth 2.1) architecture & repository audit
- [docs/AI_CONNECT_SECURITY.md](docs/AI_CONNECT_SECURITY.md) — AI Connect OAuth 2.1, scope isolation, and E2EE privacy model
- [docs/AI_CONNECT_API.md](docs/AI_CONNECT_API.md) — OAuth, `/mcp` tools, `/api/ai/*`, and WebSocket `ai_*` protocol reference
- [docs/AI_CONNECT_ROADMAP.md](docs/AI_CONNECT_ROADMAP.md) — AI Connect implementation phases and future extensions
- [docs/MOBILE_QA.md](docs/MOBILE_QA.md) — physical Android & iOS verification checklist

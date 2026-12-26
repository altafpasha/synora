# Synora AI Connect — Architecture & Phase 0 Repository Audit

> **Status:** Phase 0 (Repository Audit & Architecture Specification)  
> **Branch:** `feature/ai-connect`  
> **Scope:** Extending the existing Synora self-hosted Obsidian sync platform (`server/` + `plugin/`) with authenticated remote MCP access and local E2EE-safe command execution.

---

## 1. Phase 0 Repository Audit

Before designing Synora AI Connect, the existing codebase was audited across the Fastify server, SQLite/CouchDB storage adapters, WebSocket hub, Obsidian plugin, E2EE/PQC modules, pairing flow, and deployment/tunnel templates.

### 1.1 Current Server Architecture
- **Entrypoint & Runtime:** [server/src/index.js](../server/src/index.js) boots a Node.js 22 ES module Fastify v5 (`^5.2.1`) application (`buildApp` in [server/src/app.js](../server/src/app.js)).
- **Capability Discovery & Versioning:** [server/src/app.js](../server/src/app.js) exports `SYNORA_API_VERSION = 2`, `SYNORA_MIN_PLUGIN_VERSION = "0.4.6"`, and `SYNORA_SERVER_FEATURES` (`pairing_validate`, `pairing_complete`, `device_keys`, `device_verify`, `e2ee_v2_envelopes`, `sync_ws`) exposed via `GET /health` and `GET /api/capabilities`.
- **Authentication Model:**
  - `SYNORA_API_KEY` (minimum 32 chars) acts as the one-time bootstrap/admin credential for `POST /api/vaults` and admin `GET /api/status`.
  - Paired devices receive `syn_dev_<random>` bearer tokens (`generateDeviceToken` in [server/src/crypto.js](../server/src/crypto.js)), stored server-side only as SHA-256 hex digests (`token_hash`) and validated by `requireDeviceAuth` in [server/src/app.js](../server/src/app.js).
  - There are currently **no human user accounts or passwords**; authentication is strictly per-vault bootstrap key + per-device bearer token.
- **Security Headers & Logging:** `onSend` hook sets `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`. Fastify logger redacts `req.headers.authorization`, `req.headers.cookie`, `*.deviceToken`, `*.pairingCode`, and `*.apiKey`.

### 1.2 Existing Server URL Handling
- **Validation & Normalization:** [plugin/src/pairing.ts](../plugin/src/pairing.ts) defines `normalizeAndValidateServerUrl(raw)`:
  - Trims whitespace and trailing slashes.
  - Parses with standard `URL`.
  - Rejects embedded credentials (`username`/`password`), query strings (`search`), and fragments (`hash`).
  - Requires `https:` for all remote hosts, permitting `http:` strictly for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`, `::1`).
- **Usage:** [plugin/src/main.ts](../plugin/src/main.ts), [plugin/src/settings.ts](../plugin/src/settings.ts), and [plugin/src/api.ts](../plugin/src/api.ts) reuse this single configured `settings.serverUrl` for REST API requests and WebSocket URL derivation (`urlCheck.url.replace(/^http/, "ws") + "/ws"`).

### 1.3 Tunnel & Reverse Proxy Integration
- **Deployment Profiles:** Both [deployment/lite/docker-compose.yml](../deployment/lite/docker-compose.yml) and [deployment/standard/docker-compose.yml](../deployment/standard/docker-compose.yml) route external HTTPS traffic to `api:3000` via Docker profiles documented in [deployment/shared/cloudflared/README.md](../deployment/shared/cloudflared/README.md):
  1. **Cloudflare Quick Tunnel (`COMPOSE_PROFILES=quick`):** `cloudflared tunnel --no-autoupdate --url http://api:3000` (`https://<random>.trycloudflare.com`, ephemeral across container recreation).
  2. **Permanent Cloudflare Tunnel (`COMPOSE_PROFILES=named`):** `cloudflared tunnel --no-autoupdate run --token "${CLOUDFLARE_TUNNEL_TOKEN}"` (`https://sync.example.com`).
  3. **Custom Domain / Caddy TLS (`COMPOSE_PROFILES=caddy`):** [deployment/shared/configuration/Caddyfile](../deployment/shared/configuration/Caddyfile) terminates TLS via Let's Encrypt and reverse-proxies to `api:3000`.
- **Container Constraints:** The `api` service runs with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and a writable volume mounted only at `/app/data` (`SYNORA_DATA_DIR`), plus `/tmp` tmpfs. Any new state (OAuth records, permissions, command queues, audit logs) **must** persist in the configured store (`dataDir` SQLite or CouchDB), never on the container root filesystem.

### 1.4 Existing Pairing Flow
- **Server Endpoints:** `POST /api/pair/start` issues a 12-character unambiguous pairing code (60 bits entropy, 300s default TTL, stored as SHA-256 hash), `POST /api/pair/validate` checks code validity without redeeming, and `POST /api/pair/complete` atomically redeems the code (`redeemPairing`) and issues a new `syn_dev_*` device token.
- **Rate Limiting:** [server/src/rate-limit.js](../server/src/rate-limit.js) (`PairingRateLimiter`) limits failed attempts per IP (default 15/minute).
- **Plugin Enrollment:** [plugin/src/pairing.ts](../plugin/src/pairing.ts) and [plugin/src/pairing-view.ts](../plugin/src/pairing-view.ts) generate/parse `obsidian://synora-pair?url=...&code=...&exp=...&vault=...` URIs and QR codes containing no permanent credentials or encryption keys.

### 1.5 Device Communication (WebSocket & HTTP)
- **Server Hub:** [server/src/ws.js](../server/src/ws.js) registers `/ws` via `@fastify/websocket`. Clients authenticate via `Authorization: Bearer <token>` or an initial `{ type: "auth", token }` frame within `AUTH_TIMEOUT_MS = 5000` ms.
- **Session Tracking:** `vaultSockets` maps `vaultId -> Set<{ socket, deviceId }>` and exposes `broadcastToVault(vaultId, payload)` and `disconnectDevice(vaultId, deviceId, reason)`. Currently `ws.js` handles `ping` from authenticated clients and broadcasts `sync_available`, `device_paired`, `device_revoked`, `key_envelope_available`, and `vault_e2ee_*` events.
- **Plugin Lifecycle:** [plugin/src/main.ts](../plugin/src/main.ts) maintains `this.ws`, handles exponential reconnect backoff (`scheduleWsReconnect`), and listens to Obsidian/DOM lifecycle events (`visibilitychange`, `pageshow`, `pagehide`, `online`) for mobile resilience.

### 1.6 E2EE Execution Boundary
- **Client-Side Cryptography:** [plugin/src/sync/crypto.ts](../plugin/src/sync/crypto.ts) and `plugin/src/sync/pqc.ts` implement v1 (`PBKDF2-SHA256` + `SYN1`) and v2 Quantum-Safe (`Argon2id` recovery + `ML-KEM-768` + `X25519` hybrid sealed envelopes + `AES-256-GCM` `SYN2` + `HMAC-SHA-256` blinded `e2ee/<digest>` paths).
- **Strict Zero-Knowledge Boundary:** Private keys (`mlKem768Priv`, `x25519Priv`), passphrases, and master keys never leave the Obsidian client. `server/src/app.js` explicitly rejects private key fields (`FORBIDDEN_PRIVATE_KEY_FIELDS`) and stores only opaque content blobs and encrypted metadata (`encryptedMeta`).
- **Implication for AI Connect:** The server **cannot** search, read, or write encrypted vault notes directly. All vault operations must be dispatched as commands to an online, unlocked Obsidian plugin ("Local Executor") that operates on the real local vault via `ObsidianVaultAdapter` ([plugin/src/sync/obsidian-vault-adapter.ts](../plugin/src/sync/obsidian-vault-adapter.ts)) and propagates changes through the existing `VaultSyncEngine` ([plugin/src/sync/engine.ts](../plugin/src/sync/engine.ts)).

### 1.7 Storage Adapters & Migration
- **Store Factory:** [server/src/store/index.js](../server/src/store/index.js) selects `SqliteStore` (`SYNORA_DB_DRIVER=sqlite`, using built-in `node:sqlite` `DatabaseSync` + WAL mode) or `CouchDbStore` (`SYNORA_DB_DRIVER=couchdb`, using HTTP REST against CouchDB 3.4 with `withLock` serialization).
- **Migration Parity:** Both stores implement `exportSnapshot()` and `importSnapshot(snapshot)`, verified end-to-end by `migrateStoreData()` in [server/src/migrate.js](../server/src/migrate.js). Any new AI Connect tables/collections must be added to **both** adapters, `SqliteStore.applyMigrations()`, and `exportSnapshot()` / `importSnapshot()` / `migrateStoreData()`.

### 1.8 Recommended Integration Points
| Existing Component | Integration Role for AI Connect |
|---|---|
| `server/src/app.js` | Register OAuth 2.1 routes, `.well-known` discovery routes, `/mcp` Streamable HTTP gateway, and `/api/ai/*` management routes; advertise `"ai_connect"` and `"mcp_oauth"` in `SYNORA_SERVER_FEATURES`. |
| `server/src/ws.js` | Extend `wsHub` to track active AI-capable executor devices per vault (`deviceId`, capabilities, foreground status) and route bidirectional `ai_command_*` and `ai_device_status` events alongside existing sync events. |
| `server/src/store/{sqlite,couchdb}-store.js` + `migrate.js` | Add schema migration v4+ (SQLite) and prefixed docs (CouchDB) for OAuth clients, auth codes, access/refresh tokens, AI vault permissions, AI commands, and AI audit events, with full snapshot parity. |
| `plugin/src/pairing.ts` | Extract/extend a shared URL builder & validator (`buildMcpEndpointUrl`, `derivePublicBaseUrl`) without duplicating `normalizeAndValidateServerUrl`. |
| `plugin/src/main.ts` | Initialize an `AiCommandExecutor` wired to `this.app`, `this.ws`, `this.syncEngine`, and `this.isE2eeLocked()`; route `ai_command_available` WS frames without touching existing sync handlers. |
| `plugin/src/settings.ts` | Add a dedicated **AI Connections** section reusing existing connectivity status and server URL state. |

---

## 2. Target Architecture: Synora AI Connect

```
┌───────────────────────────┐        HTTPS (Quick Tunnel / Named Tunnel / Caddy)        ┌──────────────────────────────┐
│  AI Client                │ ────────────────────────────────────────────────────────► │  Synora Fastify Server       │
│  (ChatGPT / Claude / MCP) │   OAuth 2.1 + PKCE S256 (/oauth/*, /.well-known/*)        │  - OAuth 2.1 Auth Server     │
└───────────────────────────┘   MCP Streamable HTTP (/mcp)                              │  - MCP Gateway (@mcp/sdk)    │
                                                                                        │  - AI Permissions & Audit    │
                                                                                        │  - AI Command Router         │
                                                                                        └──────────────┬───────────────┘
                                                                                                       │ WSS (/ws)
                                                                                                       │ ai_command_* events
                                                                                                       ▼
┌───────────────────────────┐                                                           ┌──────────────────────────────┐
│  Existing Synora Sync     │ ◄──── VaultSyncEngine propagates local changes ────────── │  Obsidian Plugin             │
│  (/api/sync/* + /ws)      │                                                           │  - AI Connections UI         │
└───────────────────────────┘                                                           │  - Local AI Command Executor │
                                                                                        │  - Local E2EE / Obsidian API │
                                                                                        └──────────────────────────────┘
```

### 2.1 Component A: Fastify MCP Gateway & OAuth 2.1 Server
Planned server modules:
- `server/src/auth/oauth.js` — Authorization Code + PKCE (`S256`), `.well-known/oauth-authorization-server`, `.well-known/oauth-protected-resource`, Dynamic Client Registration (`/oauth/register`), `/oauth/authorize` consent UI/API, `/oauth/token`, `/oauth/revoke`.
- `server/src/auth/tokens.js` — Opaque or signed short-lived access tokens, refresh token rotation, family-based reuse detection, SHA-256 hashed persistence.
- `server/src/auth/scopes.js` — Fine-grained AI scopes (`vault:read`, `notes:search`, `notes:read`, `notes:create`, `notes:append`, `notes:update`, `device:status`) mapped to per-vault permissions.
- `server/src/mcp/transport.js` & `server/src/mcp/index.js` — `@modelcontextprotocol/sdk` Streamable HTTP transport mounted at `/mcp`, validating bearer OAuth tokens, enforcing `WWW-Authenticate` protected-resource metadata on `401`, and instantiating scoped MCP tool handlers.
- `server/src/mcp/tools.js` — Initial 9 tools with strict schema validation and timeout handling:
  - Vault: `synora_list_vaults`, `synora_list_folders`
  - Notes: `synora_search_notes`, `synora_read_note`, `synora_create_note`, `synora_append_note`, `synora_update_note`
  - Device/Sync: `synora_get_device_status`, `synora_get_sync_status`
- `server/src/ai/command-router.js`, `device-registry.js`, `permissions.js`, `audit.js` — Command lifecycle persistence, atomic claiming, executor selection, vault permission checks, and metadata-only audit logging.

### 2.2 Browser OAuth Consent Authentication Model (Critical Design Decision)
Because Synora has **no user login database** (only `SYNORA_API_KEY` and per-device `syn_dev_*` tokens), the browser-based OAuth `/oauth/authorize` flow must authenticate the vault owner without ever embedding `SYNORA_API_KEY` or `syn_dev_*` into AI client credentials:
1. **Plugin-Assisted Approval (Primary UX):** The user initiates "Connect with ChatGPT / Claude" (or opens `/oauth/authorize` from a client), and approves the OAuth request either:
   - By entering a short-lived one-time **AI Approval Code** generated from an already-paired, unlocked Obsidian plugin (mirroring Synora's existing pairing-code UX), **or**
   - When self-hosting/headless, via an explicit server-configured `SYNORA_AI_ADMIN_PASSCODE` / `SYNORA_API_KEY` verification strictly on the server-rendered `/oauth/authorize` POST form (never returned to the AI client).
2. During consent, the user explicitly selects **which vault(s)** and **which permissions** (defaulting to read-only) the OAuth client receives.
3. The resulting OAuth access/refresh tokens are bound strictly to `{ clientId, vaultIds, scopes }` and stored independently of `devices.token_hash`.

### 2.3 Component B: Tunnel & Public URL Reuse
- Reuse `normalizeAndValidateServerUrl` and derive:
  - Public base URL: `https://sync.example.com` or `https://<random>.trycloudflare.com`
  - MCP endpoint: `<baseUrl>/mcp`
  - Protected Resource Metadata: `<baseUrl>/.well-known/oauth-protected-resource`
  - Authorization Server Metadata: `<baseUrl>/.well-known/oauth-authorization-server`
- **No Cloudflare coupling:** The server derives issuer/resource URLs from configuration (`SYNORA_PUBLIC_URL` when set, or validated `Host` / `X-Forwarded-Proto` behind Caddy/Cloudflared when `trustProxy: true`).
- **Quick Tunnel Restart Handling:** When a Quick Tunnel hostname changes, the plugin detects the mismatch against previously authorized OAuth client metadata and prompts the user to update the server URL and re-authorize AI clients.

### 2.4 Component C: Command Lifecycle & WebSocket Events
Every AI note/vault tool call translates into an atomic persisted command:
- **States:** `queued -> dispatched -> executing -> succeeded | failed | timed_out | cancelled`
- **Fields:** `id`, `clientId`, `vaultId`, `targetDeviceId`, `operation`, `payloadSummary` (never note plaintext in audit logs), `idempotencyKey`, `status`, `createdAt`, `expiresAt`, `claimedByDeviceId`, `sanitizedResult`, `errorCode`.
- **WebSocket Events (additive to `/ws`, preserving all existing sync events):**
  - Server -> Plugin: `ai_command_available`
  - Plugin -> Server: `ai_device_status` (executor ready, E2EE unlocked/locked, platform, active foreground state), `ai_command_ack`, `ai_command_started`, `ai_command_completed`, `ai_command_failed`
- **Concurrency & Offline Handling:**
  - If no unlocked executor device is online for the target vault, read/write note tools fail fast or wait up to a bounded short timeout before transitioning the command to `timed_out` with an actionable `"executor_offline"` / `"vault_locked"` message.
  - Multiple devices online: commands target a preferred online unlocked device (or atomic first-claimer via store lock/transaction) so duplicate execution cannot occur.

### 2.5 Component D: Synora Local Executor (`plugin/src/ai/`)
- Uses `this.app.vault` and `this.app.metadataCache` (via cross-platform Obsidian APIs only—no Node/Electron APIs, preserving `isDesktopOnly: false` for Android/iOS).
- Checks local vault permissions, E2EE unlock state (`!plugin.isE2eeLocked()`), and path safety (excluding `.obsidian/`, rejecting traversal).
- Executes `create`, `append`, and `update` directly on local vault files so existing `VaultSyncEngine` watchers and `syncNow()` automatically encrypt (if E2EE is enabled) and sync changes to all other paired devices.
- Supports interactive confirmation / approval prompts for sensitive or newly granted write actions when configured, plus conflict-safe optimistic checks (`expectedMtimeMs` / hash verification).

### 2.6 Component E: AI Connections UI (`plugin/src/settings.ts`)
- New **AI Connections** section inside Synora Settings (`Synora -> AI Connections`):
  - **Connectivity Card:** Configured server URL, derived MCP endpoint (`<serverUrl>/mcp`) with copy button, server availability, tunnel/HTTPS status, and local executor status (`Online / Locked / Offline`).
  - **Provider Cards:** ChatGPT, Claude, and Other MCP Clients—each showing authentic compatibility notes, authorization flow launcher, authorized vaults, scope summary, and Revoke/Disconnect button.
  - **Permissions Screen / Modal:** Per-vault toggles for `Read`, `Search`, `Create`, `Append`, and `Update` (read-only by default; writes require explicit opt-in) and immediate client revocation.

---

## 3. Platform & Mobile Execution Model

| Platform | Local Executor Behavior | Background Constraint |
|---|---|---|
| **Desktop (Windows, macOS, Linux)** | Runs continuously while Obsidian is open; maintains `/ws` with reconnect backoff. | Stops when Obsidian quits. |
| **Android** | Runs in foreground while Obsidian is active; reconnects via existing `visibilitychange`/`online` hooks. | OS Doze / background limits may close `/ws` when backgrounded. |
| **iOS** | Runs strictly in foreground when Obsidian is open and unlocked. | iOS aggressively suspends background WebSockets; UI explicitly documents foreground-only execution and displays queued/expired command state. |

No platform requires running a local Cloudflare Tunnel inside Obsidian; all platforms connect outbound to the existing Synora server.

---

## 4. Phased Implementation Plan

1. **Phase 0 — Repository Audit (Current):** Audit existing codebase, document architecture & security boundaries.
2. **Phase 1 — OAuth 2.1 Foundation:** Storage schema v4 + CouchDB/migration parity, PKCE `S256`, discovery metadata, DCR, consent flow, token rotation/reuse detection, revocation.
3. **Phase 2 — MCP Gateway:** `@modelcontextprotocol/sdk` Streamable HTTP `/mcp`, scoped auth middleware, 9 initial MCP tools.
4. **Phase 3 — AI Command Infrastructure:** Command router, atomic claiming, idempotency, timeouts, WebSocket `ai_command_*` & `ai_device_status` protocol.
5. **Phase 4 — Local Executor:** `plugin/src/ai/` note search/read/create/append/update, E2EE lock enforcement, path validation, conflict-safe writes.
6. **Phase 5 — AI Connections UI:** Settings cards, OAuth browser launch & return handling, permissions UI, pending command / revocation controls.
7. **Phase 6 — Tunnel & URL Integration:** Shared URL helper, Quick Tunnel / Named Tunnel / Caddy verification.
8. **Phase 7 — Mobile & E2EE Verification:** Foreground/reconnect, offline queueing, E2EE zero-knowledge tests.
9. **Phase 8 — Security Audit & Docs:** Full test suite, `docs/AI_CONNECT_API.md`, `docs/AI_CONNECT_ROADMAP.md`, and docs site navigation updates.

# Synora AI Connect — Security & Privacy Specification

> **Extends:** [docs/security/THREAT_MODEL.md](security/THREAT_MODEL.md)  
> **Scope:** OAuth 2.1, Remote MCP Gateway (`/mcp`), AI Command Routing, and E2EE Execution Boundaries.

---

## 1. Core Security Principles

1. **Zero-Knowledge Server Invariant Preserved:** Adding AI Connect must never weaken Synora's existing E2EE model. The server gateway never receives E2EE passphrases, recovery keys, `ML-KEM-768` / `X25519` private keys, or decrypted vault keys, and never builds server-side plaintext search indexes.
2. **Strict Credential Separation:** OAuth 2.1 client credentials, authorization codes, access tokens, and refresh tokens are completely isolated from:
   - `SYNORA_API_KEY` (server bootstrap key)
   - `syn_dev_*` device bearer tokens (sync & WebSocket transport)
   - `CLOUDFLARE_TUNNEL_TOKEN` (tunnel infrastructure)
3. **Least Privilege by Default:** Newly authorized AI connections default to **read-only** scopes on explicitly selected vaults. Write operations (`create`, `append`, `update`) require explicit user opt-in.
4. **No Arbitrary Execution or Destructive Tools:** Initial MCP tools do not include note deletion, vault deletion, shell execution, or arbitrary filesystem access outside Obsidian's vault APIs.
5. **Tunnel ≠ Authorization:** Cloudflare Quick Tunnels, Named Tunnels, and Caddy TLS provide transport encryption only. Every `/mcp` and `/api/ai/*` request must independently pass OAuth/device authentication, scope checks, and vault authorization checks.

---

## 2. E2EE & AI Provider Disclosure Boundary

### 2.1 How Encrypted Vaults Work with AI Connect
- **At rest & in transit within Synora:** Notes remain `SYN1` / `SYN2` (`AES-256-GCM`) encrypted with `HMAC-SHA-256` blinded paths (`e2ee/<digest>`).
- **Command execution:** When an authorized AI client invokes `synora_search_notes` or `synora_read_note`, the server creates an encrypted-blind command envelope targeting the vault's online, unlocked Obsidian plugin. The plugin searches/reads locally using its in-memory decrypted vault keys and returns **only the requested note subset** back through the authenticated `/ws` channel to fulfill that MCP tool response.
- **Zero plaintext retention:** The server never persists note plaintext, search query excerpts, or note bodies in SQLite, CouchDB, `ai_commands`, `ai_audit_events`, or Fastify structured logs. Active command payloads (`content`, `query`, raw `path`) are held strictly in memory (`inMemoryPayloads`) for the brief command TTL and evicted on completion, while persisted command rows retain only SHA-256 path hashes and byte/count summaries (`sanitizePayloadForStorage` / `summarizeResultMetadata`).

### 2.2 Explicit User Privacy Disclosure
E2EE protects vault data at rest on the Synora server and in transit between Synora components, **but cannot prevent disclosure to an external AI provider once the user authorizes that AI client and asks it to read or write notes**. The AI Connections UI and OAuth consent screen must display this disclosure clearly before granting access.

---

## 3. OAuth 2.1 Security Controls

| Requirement | Enforcement Design |
|---|---|
| **Grant Type** | Authorization Code flow only (`response_type=code`). Implicit and password grants are forbidden. |
| **PKCE** | Mandatory `code_challenge_method=S256` (`plain` rejected). `code_verifier` verified with SHA-256 + constant-time comparison at `/oauth/token`. |
| **Redirect URI Validation** | Exact string match against registered client `redirect_uris` (no wildcards, no open redirects). Remote redirect URIs must use `https://` (loopback `http://127.0.0.1` / `http://localhost` permitted only for native/local MCP clients). |
| **CSRF Protection** | OAuth `state` parameter preserved end-to-end; browser consent form additionally protected by a server-issued CSRF token bound to the authorization session. |
| **Token Lifetimes** | Authorization codes: single-use, <= 5 minutes TTL. Access tokens: short-lived (e.g., 15 minutes). Refresh tokens: bounded TTL (e.g., 30 days) with rotation. |
| **Refresh Token Rotation & Reuse Detection** | Every refresh issues a new refresh token and marks the prior token used/rotated within a token family. Presenting an already-rotated refresh token immediately revokes the entire token family and client authorization, and records an `ai_token_reuse_detected` audit event. |
| **Storage Security** | Authorization codes, access tokens, and refresh tokens are stored as SHA-256 digests (`crypto.js` `sha256Hex`), never plaintext. Sensitive parameters are redacted in Fastify logs. |
| **Revocation** | Supports RFC 7009 `/oauth/revoke` and Synora UI/API revocation (`POST /api/ai/clients/:clientId/revoke`), immediately invalidating all access/refresh tokens and cancelling queued commands for that client. |
| **Dynamic Client Registration (DCR)** | Rate-limited `/oauth/register` validating metadata, strict `redirect_uris`, and rejecting `javascript:` / `data:` / non-HTTPS remote URIs. |

---

## 4. Vault, Scope, and Path Authorization

### 4.1 Scope Model
Each OAuth grant binds a `clientId` to an explicit list of `vaultIds` and granular scopes:

| Scope | Authorized MCP Tools | Default |
|---|---|---|
| `ai:vault:read` | `synora_list_vaults`, `synora_list_folders`, `synora_get_device_status`, `synora_get_sync_status` | Opt-in on grant |
| `ai:notes:search` | `synora_search_notes` | Opt-in on grant |
| `ai:notes:read` | `synora_read_note` | Opt-in on grant |
| `ai:notes:create` | `synora_create_note` | **Disabled by default** |
| `ai:notes:append` | `synora_append_note` | **Disabled by default** |
| `ai:notes:update` | `synora_update_note` | **Disabled by default** |

### 4.2 Dual-Layer Enforcement
1. **Gateway Layer (Server):** Before queuing any command, the MCP tool handler verifies:
   - Valid, non-expired, non-revoked OAuth access token.
   - Required scope present on token.
   - Target `vaultId` is in the token's authorized `vaultIds` and matches active consent in `ai_permissions`.
   - Vault path passes strict `validateVaultPath` (relative, <= 512 chars, no `\0`, `\`, `.`, `..`, leading/trailing `/`) and rejects `.obsidian/` system paths (matching `isPathExcluded` in [plugin/src/sync/filters.ts](../plugin/src/sync/filters.ts)).
2. **Local Executor Layer (Plugin):** Before executing any command against Obsidian's vault, the plugin independently verifies:
   - Command target `vaultId` matches the local connected vault.
   - Local device AI execution is enabled and local vault permission policy permits the requested operation (read vs create/append/update).
   - E2EE vault is unlocked (`!plugin.isE2eeLocked()`).
   - Path normalized via Obsidian `normalizePath()` remains inside the vault and outside `.obsidian/`.

---

## 5. Command Execution Integrity & Concurrency

- **Idempotency & Deduplication:** Every command carries a unique `id` and `idempotencyKey`. Re-submitting the same `idempotencyKey` returns the existing command/result rather than duplicating a note creation or append.
- **Atomic Claiming:** Commands transition `queued -> dispatched -> executing` via atomic store conditional update so at most one executor device can claim a command.
- **Expiration & Cancellation:** Commands carry an explicit `expiresAt` (short TTL, e.g. 60s). Expired commands transition to `timed_out` and are rejected by the executor if delivered late.
- **Optimistic Concurrency & Conflict Preservation:** `synora_update_note` and `synora_append_note` check expected file hash / mtime when supplied, preventing silent overwrites of concurrent user edits in Obsidian. Local writes flow through Obsidian's vault APIs and `VaultSyncEngine`'s non-destructive `.conflict-...` protection.
- **Rate Limiting:** Reuse `PairingRateLimiter` ([server/src/rate-limit.js](../server/src/rate-limit.js)) patterns for `/oauth/register`, `/oauth/authorize`, `/oauth/token`, and per-client `/mcp` tool calls.

---

## 6. Threat Matrix

| Threat | Mitigation |
|---|---|
| **OAuth CSRF / Authorization Injection** | Mandatory `state` validation + server-bound consent CSRF token + explicit owner approval step. |
| **Redirect URI Manipulation** | Strict exact-match validation against registered `redirect_uris`; HTTPS required for remote URIs. |
| **Access / Refresh Token Theft or Replay** | Short-lived access tokens, SHA-256 hashed token storage, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, log redaction, single-use refresh token rotation with family revocation on reuse. |
| **Cross-Vault / Cross-Tenant Access** | Every OAuth token is bound to explicit `vaultIds`; command router and plugin executor independently enforce `vaultId` match. |
| **Path Traversal & `.obsidian/` Tampering** | Server `validateVaultPath` + plugin `normalizePath` + `.obsidian/` exclusion check before any file read/write. |
| **Prompt Injection Escalating to Destructive Actions** | No delete/shell tools exist; write operations disabled by default; optional user approval modal in plugin for write commands; strict JSON schema validation on all tool inputs. |
| **Duplicate Command Execution on Reconnect** | Unique `commandId` + `idempotencyKey` + atomic `claimedByDeviceId` transition + short `expiresAt`. |
| **Plaintext Leakage in Logs or Database** | Audit events store `{ id, vaultId, eventType, clientId, targetDeviceId, operation, status, createdAt }` only — never note content, file excerpts, or bearer credentials. |
| **Quick Tunnel URL Hijack / Drift** | Quick Tunnel URL changes invalidate prior OAuth metadata/client alignment; server and plugin surface explicit reconnection notice without auto-trusting mismatched origins. |

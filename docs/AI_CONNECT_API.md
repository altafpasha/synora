# Synora AI Connect — API & Protocol Reference

## 1. Capability Discovery

### `GET /api/capabilities`
Returns server features and derived AI Connect endpoints when a valid public URL (`SYNORA_PUBLIC_URL` or `X-Forwarded-Proto` + `X-Forwarded-Host`) is present:
```json
{
  "ok": true,
  "service": "Synora",
  "version": "0.4.9",
  "apiVersion": 2,
  "features": [
    "pairing_validate",
    "pairing_complete",
    "device_keys",
    "device_verify",
    "e2ee_v2_envelopes",
    "sync_ws",
    "mcp_oauth",
    "mcp_gateway",
    "ai_connect"
  ],
  "aiConnect": {
    "mcpEndpoint": "https://sync.example.com/mcp",
    "oauthProtectedResource": "https://sync.example.com/.well-known/oauth-protected-resource",
    "oauthAuthorizationServer": "https://sync.example.com/.well-known/oauth-authorization-server"
  }
}
```

---

## 2. OAuth 2.1 Discovery & Authorization Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/.well-known/oauth-protected-resource` | `GET` | RFC 9728 protected resource metadata for `/mcp` |
| `/.well-known/oauth-protected-resource/mcp` | `GET` | Path-suffixed RFC 9728 alias |
| `/.well-known/oauth-authorization-server` | `GET` | RFC 8414 OAuth 2.1 server metadata (`S256`, `code`, `refresh_token`) |
| `/oauth/register` | `POST` | RFC 7591 Dynamic Client Registration (validates HTTPS or loopback HTTP `redirect_uris`) |
| `/oauth/authorize` | `GET` / `POST` | CSRF-protected consent page & code issuance via AI Approval Code (`AI-XXXX-YYYY-ZZZZ`) or Setup Key |
| `/oauth/token` | `POST` | Exchanges `authorization_code` + PKCE `code_verifier`, or rotates `refresh_token` with reuse detection |
| `/oauth/revoke` | `POST` | RFC 7009 token / refresh family revocation |

### Supported OAuth Scopes
- `ai:vault:read` — `synora_list_vaults`, `synora_list_folders`, `synora_get_device_status`, `synora_get_sync_status`
- `ai:notes:search` — `synora_search_notes`
- `ai:notes:read` — `synora_read_note`
- `ai:notes:create` — `synora_create_note` (write, opt-in only)
- `ai:notes:append` — `synora_append_note` (write, opt-in only)
- `ai:notes:update` — `synora_update_note` (write, opt-in only)

---

## 3. MCP Gateway (`/mcp`)

Authenticated Streamable HTTP endpoint powered by `@modelcontextprotocol/sdk` (`WebStandardStreamableHTTPServerTransport`).

- **Authentication:** `Authorization: Bearer syn_at_...`
- **Unauthorized (`401`):** Includes `WWW-Authenticate: Bearer resource_metadata="<baseUrl>/.well-known/oauth-protected-resource"`.
- **Supported HTTP method:** `POST /mcp` (`Accept: application/json, text/event-stream`). `GET` and `DELETE` return `405 Method Not Allowed` (`Allow: POST`).

### Initial 9 Tools
1. `synora_list_vaults` (`{}`) — Scope: `ai:vault:read`
2. `synora_list_folders` (`{ vaultId, path?, idempotencyKey? }`) — Scope: `ai:vault:read`
3. `synora_search_notes` (`{ vaultId, query, folder?, limit?, idempotencyKey? }`) — Scope: `ai:notes:search`
4. `synora_read_note` (`{ vaultId, path, idempotencyKey? }`) — Scope: `ai:notes:read`
5. `synora_create_note` (`{ vaultId, path, content, overwrite?, idempotencyKey? }`) — Scope: `ai:notes:create`
6. `synora_append_note` (`{ vaultId, path, content, expectedMtimeMs?, idempotencyKey? }`) — Scope: `ai:notes:append`
7. `synora_update_note` (`{ vaultId, path, content, expectedMtimeMs?, expectedSha256?, idempotencyKey? }`) — Scope: `ai:notes:update`
8. `synora_get_device_status` (`{ vaultId }`) — Scope: `ai:vault:read`
9. `synora_get_sync_status` (`{ vaultId, idempotencyKey? }`) — Scope: `ai:vault:read`

---

## 4. Device-Authenticated AI Management Routes (`/api/ai/*`)

Authenticated via existing per-device Bearer credential (`syn_dev_...`) via `requireDeviceAuth`:

- `POST /api/ai/oauth/approval-codes` — Issue a 10-minute single-use `AI-XXXX-YYYY-ZZZZ` approval code scoped to the device's vault (`allowWrites: true` required for write scopes).
- `GET /api/ai/clients` — List OAuth client authorizations for the current vault.
- `PATCH /api/ai/clients/:authorizationId/permissions` — Update scopes (`allowWrites: true` required for writes) and revoke existing active tokens so changes apply immediately.
- `POST /api/ai/clients/:clientId/revoke` — Revoke all authorizations/tokens for the client on this vault and cancel pending commands.
- `GET /api/ai/devices` — Inspect live online/unlocked/write-ready executor status for the vault.
- `GET /api/ai/commands` — Inspect recent command status metadata (`queued`, `dispatched`, `executing`, `succeeded`, `failed`, `timed_out`, `cancelled`).
- `GET /api/ai/audit` — Inspect metadata-only AI audit events (`ai_audit_events`).

---

## 5. WebSocket AI Protocol (`/ws`)

Additive JSON frames over Synora's existing authenticated `/ws` connection:

- **Plugin → Server:**
  - `ai_device_status`: `{ type, aiEnabled, e2eeUnlocked, allowWrites, foreground, platform }`
  - `ai_command_ack`: `{ type, commandId }`
  - `ai_command_started`: `{ type, commandId }`
  - `ai_command_completed`: `{ type, commandId, result }`
  - `ai_command_failed`: `{ type, commandId, errorCode, errorMessage }`
- **Server → Plugin:**
  - `ai_command_available`: `{ type, command: { id, vaultId, operation, payload, idempotencyKey, createdAt, expiresAt } }`
  - `ai_command_cancelled`: `{ type, commandId, reason }`

# Synora AI Connect — Implementation Roadmap

## Delivered Phases (`feature/ai-connect`)

- **Phase 0 — Repository Audit & Design (`23ccfba`):** Audited Fastify server, `/ws` hub, SQLite/CouchDB storage & migration, URL validation, Cloudflare Tunnels, and E2EE/PQC boundaries. Created [AI_CONNECT_ARCHITECTURE.md](AI_CONNECT_ARCHITECTURE.md) and [AI_CONNECT_SECURITY.md](AI_CONNECT_SECURITY.md).
- **Phase 1 — OAuth 2.1 Foundation (`b00303b`):** Implemented OAuth 2.1 discovery metadata, Dynamic Client Registration, Authorization Code + PKCE `S256`, CSRF-protected consent page, single-use plugin AI Approval Codes, refresh token rotation with family reuse detection, revocation, and SQLite/CouchDB schema v4 + migration parity.
- **Phase 3 — AI Command Infrastructure (`52c8406`):** Implemented SQLite/CouchDB schema v5 (`ai_commands`, `ai_device_capabilities`), `/ws` `ai_*` protocol events, `AiDeviceRegistry`, `AiCommandRouter` (atomic claiming, idempotency, timeouts, fallback), and metadata-only audit logging.
- **Phase 2 — MCP Gateway (`5e0a3b5`):** Integrated `@modelcontextprotocol/sdk` (`WebStandardStreamableHTTPServerTransport`) at `/mcp` with OAuth bearer enforcement, RFC 9728 `WWW-Authenticate`, and 9 scoped tools.
- **Phase 4 — Local Executor (`367a648`):** Implemented cross-platform Obsidian vault executor (`plugin/src/ai/`) supporting folder listing, local search, read, create, append, update with optimistic concurrency, optional write-approval modal, E2EE lock enforcement, and sync propagation.
- **Phase 5 — AI Connections UI (`1f47c02`):** Added **Synora → AI Connections** in plugin settings with Connectivity/MCP Endpoint summary, ChatGPT/Claude/Other MCP Client cards, read-only default permission modals, device executor toggles, and immediate revocation controls.
- **Phase 6 & 7 — Tunnel Integration, Zero-Knowledge E2EE & Mobile Reconnect (`478df35`):** Wired `/api/capabilities` `aiConnect` discovery across Quick Tunnel, Permanent Tunnel, and Custom HTTPS; ensured command payloads containing plaintext/paths stay strictly in memory (`inMemoryPayloads`) and never touch disk; verified E2EE v2 sync and mobile foreground reconnect end-to-end.
- **Phase 8 — Documentation & Release Prep:** Completed API reference, user-facing documentation hub guide, roadmap, and full test/build verification.

---

## Future Extensions

- **Read-only metadata tools:** Tags (`synora_list_tags`), backlinks/outgoing links (`synora_get_links`), and frontmatter property queries executed locally via Obsidian `metadataCache`.
- **Daily notes helpers:** `synora_get_daily_note` / `synora_append_daily_note` respecting Obsidian Daily Notes / Periodic Notes settings.
- **Batch & move workflows:** Explicit multi-note review/approval batches with preview diffs in `AiWriteApprovalModal`.
- **Physical device QA:** Validation matrix on physical Android and iOS devices for OAuth browser round-trip and foreground executor resume (extending [MOBILE_QA.md](MOBILE_QA.md)).

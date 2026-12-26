import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { authenticateOAuthBearer } from "../src/auth/oauth.js";
import { migrateStoreData } from "../src/migrate.js";
import { CouchDbStore } from "../src/store/couchdb-store.js";
import { SqliteStore } from "../src/store/sqlite-store.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function createPkcePair() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
  return { verifier, challenge };
}

function extractCsrfFromHtml(html) {
  const match = html.match(/name="csrfToken"\s+value="([^"]+)"/);
  assert.ok(match, "Expected csrfToken hidden input in consent HTML");
  return match[1];
}

async function startMockCouchDb() {
  /** @type {Map<string, Map<string, any>>} */
  const dbs = new Map();
  const readJsonBody = (req) =>
    new Promise((resolve, reject) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        if (chunks.length === 0) return resolve(null);
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch (err) {
          reject(err);
        }
      });
      req.on("error", reject);
    });

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    const send = (status, payload) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(payload));
    };

    if (url.pathname === "/_up") return send(200, { status: "ok" });
    if (parts.length === 1) {
      const dbName = parts[0];
      if (req.method === "PUT") {
        if (dbs.has(dbName)) return send(412, { error: "file_exists" });
        dbs.set(dbName, new Map());
        return send(201, { ok: true });
      }
      if (req.method === "GET") {
        if (!dbs.has(dbName)) return send(404, { error: "not_found" });
        return send(200, { db_name: dbName, doc_count: dbs.get(dbName).size });
      }
    }
    if (parts.length === 2) {
      const [dbName, docId] = parts;
      const db = dbs.get(dbName);
      if (!db) return send(404, { error: "not_found" });
      if (docId === "_all_docs" && req.method === "GET") {
        const startRaw = url.searchParams.get("startkey");
        const endRaw = url.searchParams.get("endkey");
        const startKey = startRaw ? JSON.parse(startRaw) : "";
        const endKey = endRaw ? JSON.parse(endRaw) : "\ufff0";
        const rows = Array.from(db.entries())
          .filter(([id]) => id >= startKey && id <= endKey)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([id, doc]) => ({ id, key: id, value: { rev: doc._rev }, doc: { ...doc } }));
        return send(200, { total_rows: rows.length, rows });
      }
      if (req.method === "GET") {
        const doc = db.get(docId);
        return doc ? send(200, { ...doc }) : send(404, { error: "not_found" });
      }
      if (req.method === "PUT") {
        const body = await readJsonBody(req);
        const existing = db.get(docId);
        if (existing && body._rev !== existing._rev) return send(409, { error: "conflict" });
        const revNum = existing ? Number(existing._rev.split("-")[0]) + 1 : 1;
        const nextDoc = { ...body, _id: docId, _rev: `${revNum}-mock` };
        db.set(docId, nextDoc);
        return send(201, { ok: true, id: docId, rev: nextDoc._rev });
      }
      if (req.method === "DELETE") {
        if (!db.has(docId)) return send(404, { error: "not_found" });
        db.delete(docId);
        return send(200, { ok: true });
      }
    }
    return send(404, { error: "not_found" });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

describe("Synora AI Connect — Phase 1 OAuth 2.1 Foundation", () => {
  /** @type {Array<() => Promise<void>>} */
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      await fn();
    }
  });

  async function createTestApp(options = {}) {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-oauth-"));
    let nowMs = options.initialNowMs ?? Date.parse("2026-12-26T12:00:00.000Z");
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: tmpDir,
      logger: false,
      now: () => nowMs,
      ...options,
    });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    });
    return {
      app,
      tmpDir,
      advanceMs: (ms) => {
        nowMs += ms;
      },
      getNowMs: () => nowMs,
    };
  }

  async function createVault(app, name = "AI Vault") {
    const res = await app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { authorization: `Bearer ${TEST_API_KEY}` },
      payload: { vaultName: name, deviceName: "MacBook Pro", platform: "desktop" },
    });
    assert.equal(res.statusCode, 201);
    return res.json();
  }

  it("exposes RFC 8414 & RFC 9728 metadata across Quick Tunnel, Named Tunnel, and loopback URLs", async () => {
    const { app } = await createTestApp();

    const namedRes = await app.inject({
      method: "GET",
      url: "/.well-known/oauth-authorization-server",
      headers: { "x-forwarded-proto": "https", "x-forwarded-host": "sync.example.com" },
    });
    assert.equal(namedRes.statusCode, 200);
    assert.equal(namedRes.json().issuer, "https://sync.example.com");
    assert.equal(namedRes.json().authorization_endpoint, "https://sync.example.com/oauth/authorize");
    assert.equal(namedRes.json().token_endpoint, "https://sync.example.com/oauth/token");
    assert.equal(namedRes.json().registration_endpoint, "https://sync.example.com/oauth/register");
    assert.deepEqual(namedRes.json().code_challenge_methods_supported, ["S256"]);

    const quickRes = await app.inject({
      method: "GET",
      url: "/.well-known/oauth-protected-resource/mcp",
      headers: { "x-forwarded-proto": "https", "x-forwarded-host": "silver-fox.trycloudflare.com" },
    });
    assert.equal(quickRes.statusCode, 200);
    assert.equal(quickRes.json().resource, "https://silver-fox.trycloudflare.com/mcp");
    assert.deepEqual(quickRes.json().authorization_servers, ["https://silver-fox.trycloudflare.com"]);

    const badHostRes = await app.inject({
      method: "GET",
      url: "/.well-known/oauth-protected-resource",
      headers: { "x-forwarded-proto": "http", "x-forwarded-host": "evil.example.com" },
    });
    assert.equal(badHostRes.statusCode, 400);
  });

  it("validates DCR redirect URIs strictly and completes PKCE S256 flow via plugin AI Approval Code", async () => {
    const { app } = await createTestApp();
    const { vault, deviceToken } = await createVault(app, "Research Vault");

    // Reject unsafe redirect URIs
    const badDcr = await app.inject({
      method: "POST",
      url: "/oauth/register",
      payload: {
        client_name: "Evil Client",
        redirect_uris: ["http://evil.example.com/callback"],
      },
    });
    assert.equal(badDcr.statusCode, 400);

    const wildcardDcr = await app.inject({
      method: "POST",
      url: "/oauth/register",
      payload: {
        client_name: "Wildcard Client",
        redirect_uris: ["https://chatgpt.com/*"],
      },
    });
    assert.equal(wildcardDcr.statusCode, 400);

    // Valid DCR for ChatGPT
    const regRes = await app.inject({
      method: "POST",
      url: "/oauth/register",
      payload: {
        client_name: "ChatGPT",
        redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
        token_endpoint_auth_method: "none",
      },
    });
    assert.equal(regRes.statusCode, 201);
    const client = regRes.json();
    assert.equal(client.provider, "chatgpt");
    assert.ok(client.client_id.startsWith("syn_cli_"));

    // Write scopes must require explicit consent on approval code creation
    const deniedWriteApproval = await app.inject({
      method: "POST",
      url: "/api/ai/oauth/approval-codes",
      headers: { authorization: `Bearer ${deviceToken}` },
      payload: { provider: "chatgpt", allowedScopes: ["ai:notes:create"] },
    });
    assert.equal(deniedWriteApproval.statusCode, 400);
    assert.equal(deniedWriteApproval.json().error, "write_consent_required");

    // Create default read-only approval code
    const approvalRes = await app.inject({
      method: "POST",
      url: "/api/ai/oauth/approval-codes",
      headers: { authorization: `Bearer ${deviceToken}` },
      payload: { provider: "chatgpt" },
    });
    assert.equal(approvalRes.statusCode, 201);
    const { approvalCode, allowedScopes } = approvalRes.json();
    assert.deepEqual(allowedScopes, ["ai:vault:read", "ai:notes:search", "ai:notes:read"]);

    // GET /oauth/authorize renders consent HTML + CSRF token
    const pkce = createPkcePair();
    const redirectUri = "https://chatgpt.com/connector_platform_oauth_redirect";
    const state = "csrf-state-xyz-123";
    const authGet = await app.inject({
      method: "GET",
      url: `/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256&state=${encodeURIComponent(state)}&scope=${encodeURIComponent("ai:vault:read ai:notes:read ai:notes:create")}`,
    });
    assert.equal(authGet.statusCode, 200);
    assert.match(authGet.headers["content-type"], /text\/html/);
    assert.equal(authGet.headers["x-frame-options"], "DENY");
    assert.match(authGet.body, /class="glass-card"/);
    assert.match(authGet.body, /backdrop-filter:\s*blur/);
    assert.match(authGet.body, /@media \(max-width: 560px\)/);
    assert.match(authGet.body, /viewport-fit=cover/);
    assert.match(authGet.headers["content-security-policy"], /script-src 'sha256-[^']+'/);
    assert.match(
      authGet.headers["content-security-policy"],
      /form-action 'self' https:\/\/chatgpt\.com/,
    );
    const csrfToken = extractCsrfFromHtml(authGet.body);

    // Reject form POST with missing/bad CSRF token
    const badCsrfPost = await app.inject({
      method: "POST",
      url: "/oauth/authorize",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({
        csrfToken: "wrong-csrf",
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state,
        approvalCode,
        decision: "approve",
      }).toString(),
    });
    assert.equal(badCsrfPost.statusCode, 403);

    // Re-fetch CSRF token and submit valid form approval (attempting to request write scope too)
    const authGet2 = await app.inject({
      method: "GET",
      url: `/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256&state=${encodeURIComponent(state)}`,
    });
    const csrfToken2 = extractCsrfFromHtml(authGet2.body);

    const authPost = await app.inject({
      method: "POST",
      url: "/oauth/authorize",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({
        csrfToken: csrfToken2,
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state,
        approvalCode,
        scopes: "ai:vault:read ai:notes:read ai:notes:create",
        decision: "approve",
      }).toString(),
    });
    assert.equal(authPost.statusCode, 302);
    const redirected = new URL(authPost.headers.location);
    assert.equal(redirected.origin + redirected.pathname, redirectUri);
    assert.equal(redirected.searchParams.get("state"), state);
    const code = redirected.searchParams.get("code");
    assert.ok(code && code.startsWith("syn_code_"));

    // Wrong PKCE verifier is rejected
    const badVerifierRes = await app.inject({
      method: "POST",
      url: "/oauth/token",
      payload: {
        grant_type: "authorization_code",
        client_id: client.client_id,
        code,
        redirect_uri: redirectUri,
        code_verifier: "wrong-verifier-that-is-at-least-43-characters-long-12345",
      },
    });
    assert.equal(badVerifierRes.statusCode, 400);

    // Code was consumed on first exchange attempt; issue a fresh code for happy path
    const approval2 = await app.inject({
      method: "POST",
      url: "/api/ai/oauth/approval-codes",
      headers: { authorization: `Bearer ${deviceToken}` },
      payload: { provider: "chatgpt" },
    });
    const authJson = await app.inject({
      method: "POST",
      url: "/oauth/authorize",
      headers: { accept: "application/json" },
      payload: {
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state,
        approvalCode: approval2.json().approvalCode,
        scopes: ["ai:vault:read", "ai:notes:read", "ai:notes:create"],
        responseMode: "json",
      },
    });
    assert.equal(authJson.statusCode, 200);
    // Write scope was stripped because approval code only permitted read-only scopes
    assert.deepEqual(authJson.json().scopes, ["ai:vault:read", "ai:notes:read"]);

    // Valid token exchange
    const tokenRes = await app.inject({
      method: "POST",
      url: "/oauth/token",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: client.client_id,
        code: authJson.json().code,
        redirect_uri: redirectUri,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    assert.equal(tokenRes.statusCode, 200);
    assert.equal(tokenRes.headers["cache-control"], "no-store");
    const tokens = tokenRes.json();
    assert.ok(tokens.access_token.startsWith("syn_at_"));
    assert.ok(tokens.refresh_token.startsWith("syn_rt_"));
    assert.equal(tokens.scope, "ai:vault:read ai:notes:read");

    // Device endpoints reject OAuth access token (strict credential isolation)
    const statusWithOAuth = await app.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    assert.equal(statusWithOAuth.statusCode, 401);

    // Verify client appears in vault AI client list
    const listRes = await app.inject({
      method: "GET",
      url: "/api/ai/clients",
      headers: { authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(listRes.statusCode, 200);
    assert.ok(listRes.json().clients.some((c) => c.clientId === client.client_id && c.vaultIds.includes(vault.id)));
  });

  it("enforces refresh token rotation, detects reuse, revokes token family, and respects permission updates", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-oauth-rot-"));
    let nowMs = Date.parse("2026-12-26T12:00:00.000Z");
    const store = new SqliteStore({ dataDir: tmpDir, now: () => nowMs });
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      store,
      dataDir: tmpDir,
      logger: false,
      now: () => nowMs,
    });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    });

    const { vault, deviceToken } = await createVault(app, "Rotation Vault");
    const regRes = await app.inject({
      method: "POST",
      url: "/oauth/register",
      payload: {
        client_name: "Claude",
        redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
        token_endpoint_auth_method: "client_secret_post",
      },
    });
    assert.equal(regRes.statusCode, 201);
    const client = regRes.json();
    assert.equal(client.provider, "claude");
    assert.ok(client.client_secret.startsWith("syn_sec_"));

    const pkce = createPkcePair();
    const authRes = await app.inject({
      method: "POST",
      url: "/oauth/authorize",
      headers: { accept: "application/json" },
      payload: {
        client_id: client.client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state: "st-1",
        adminKey: TEST_API_KEY,
        vaultIds: [vault.id],
        scopes: ["ai:vault:read", "ai:notes:search", "ai:notes:read"],
        responseMode: "json",
      },
    });
    assert.equal(authRes.statusCode, 200);

    const tok1Res = await app.inject({
      method: "POST",
      url: "/oauth/token",
      payload: {
        grant_type: "authorization_code",
        client_id: client.client_id,
        client_secret: client.client_secret,
        code: authRes.json().code,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        code_verifier: pkce.verifier,
      },
    });
    assert.equal(tok1Res.statusCode, 200);
    const tok1 = tok1Res.json();

    // Rotate refresh token once
    nowMs += 60_000;
    const tok2Res = await app.inject({
      method: "POST",
      url: "/oauth/token",
      payload: {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret,
        refresh_token: tok1.refresh_token,
      },
    });
    assert.equal(tok2Res.statusCode, 200);
    const tok2 = tok2Res.json();
    assert.notEqual(tok2.refresh_token, tok1.refresh_token);

    // Latest access token authenticates cleanly; device token is rejected
    const okAuth = await authenticateOAuthBearer(
      { headers: { authorization: `Bearer ${tok2.access_token}` } },
      store,
      () => nowMs,
    );
    assert.equal(okAuth.ok, true);
    assert.deepEqual(okAuth.vaultIds, [vault.id]);

    const devAuthRejected = await authenticateOAuthBearer(
      { headers: { authorization: `Bearer ${deviceToken}` } },
      store,
      () => nowMs,
    );
    assert.equal(devAuthRejected.ok, false);

    // Replay old refresh token -> reuse detection revokes entire token family & authorization!
    const replayRes = await app.inject({
      method: "POST",
      url: "/oauth/token",
      payload: {
        grant_type: "refresh_token",
        client_id: client.client_id,
        client_secret: client.client_secret,
        refresh_token: tok1.refresh_token,
      },
    });
    assert.equal(replayRes.statusCode, 400);
    assert.equal(replayRes.json().error, "invalid_grant");

    // Newer tokens in that family are now revoked
    const revokedAfterReuse = await authenticateOAuthBearer(
      { headers: { authorization: `Bearer ${tok2.access_token}` } },
      store,
      () => nowMs,
    );
    assert.equal(revokedAfterReuse.ok, false);

    const auditRes = await app.inject({
      method: "GET",
      url: "/api/ai/audit",
      headers: { authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(auditRes.statusCode, 200);
    assert.ok(auditRes.json().events.some((e) => e.eventType === "ai_token_reuse_detected"));
  });

  it("revokes client access from vault management API and migrates OAuth state from SQLite to CouchDB", async () => {
    const couch = await startMockCouchDb();
    cleanups.push(couch.close);

    const liteDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-oauth-lite-"));
    cleanups.push(() => fs.rm(liteDir, { recursive: true, force: true }));

    const liteApp = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: liteDir,
      logger: false,
    });
    const { vault, deviceToken } = await createVault(liteApp, "Migrated AI Vault");

    const reg = await liteApp.inject({
      method: "POST",
      url: "/oauth/register",
      payload: {
        client_name: "MCP Client",
        redirect_uris: ["http://127.0.0.1:4100/callback"],
      },
    });
    const client = reg.json();

    const pkce = createPkcePair();
    const authz = await liteApp.inject({
      method: "POST",
      url: "/oauth/authorize",
      headers: { accept: "application/json" },
      payload: {
        client_id: client.client_id,
        redirect_uri: "http://127.0.0.1:4100/callback",
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state: "mig-1",
        adminKey: TEST_API_KEY,
        vaultIds: [vault.id],
        scopes: ["ai:vault:read", "ai:notes:read"],
        responseMode: "json",
      },
    });
    const tokRes = await liteApp.inject({
      method: "POST",
      url: "/oauth/token",
      payload: {
        grant_type: "authorization_code",
        client_id: client.client_id,
        code: authz.json().code,
        redirect_uri: "http://127.0.0.1:4100/callback",
        code_verifier: pkce.verifier,
      },
    });
    const accessToken = tokRes.json().access_token;
    await liteApp.close();

    // Migrate SQLite -> CouchDB
    const src = new SqliteStore({ dataDir: liteDir });
    const dst = new CouchDbStore({ url: couch.url, user: "synora", password: "secret" });
    await migrateStoreData(src, dst);
    await src.close();
    await dst.close();

    // Boot Standard Mode against CouchDB and verify OAuth token survived migration
    const stdStore = new CouchDbStore({ url: couch.url, user: "synora", password: "secret" });
    const stdApp = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: liteDir,
      store: stdStore,
      logger: false,
    });
    cleanups.push(() => stdApp.close());

    const authOk = await authenticateOAuthBearer(
      { headers: { authorization: `Bearer ${accessToken}` } },
      stdStore,
    );
    assert.equal(authOk.ok, true);
    assert.equal(authOk.client.id, client.client_id);

    // Revoke client from device API and confirm access token is immediately rejected
    const revokeRes = await stdApp.inject({
      method: "POST",
      url: `/api/ai/clients/${client.client_id}/revoke`,
      headers: { authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(revokeRes.statusCode, 200);

    const authRevoked = await authenticateOAuthBearer(
      { headers: { authorization: `Bearer ${accessToken}` } },
      stdStore,
    );
    assert.equal(authRevoked.ok, false);
  });

  it("keeps CSRF tokens resilient across failed attempts, browser Back retries, and server restarts", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-oauth-csrf-"));
    cleanups.push(() => fs.rm(dir, { recursive: true, force: true }));

    let currentApp = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: dir,
      logger: false,
    });

    const { deviceToken } = await createVault(currentApp, "CSRF Vault");

    const regRes = await currentApp.inject({
      method: "POST",
      url: "/oauth/register",
      payload: {
        client_name: "ChatGPT",
        redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
        token_endpoint_auth_method: "none",
      },
    });
    assert.equal(regRes.statusCode, 201);
    const client = regRes.json();

    const pkce = createPkcePair();
    const redirectUri = "https://chatgpt.com/connector_platform_oauth_redirect";
    const state = "resilient-csrf-state";
    const getConsent = await currentApp.inject({
      method: "GET",
      url: `/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256&state=${encodeURIComponent(state)}`,
    });
    assert.equal(getConsent.statusCode, 200);
    const originalCsrf = extractCsrfFromHtml(getConsent.body);

    // 1. User submits before generating an approval code -> renders HTML error banner, keeps CSRF usable
    const badSubmit = await currentApp.inject({
      method: "POST",
      url: "/oauth/authorize",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({
        csrfToken: originalCsrf,
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state,
        approvalCode: "BAD-CODE-999",
        decision: "approve",
      }).toString(),
    });
    assert.equal(badSubmit.statusCode, 401);
    assert.match(badSubmit.headers["content-type"], /text\/html/);
    assert.match(badSubmit.body, /alert-error/);
    extractCsrfFromHtml(badSubmit.body);

    // 2. Restart server while the user still has the original browser tab open, then generate approval code
    await currentApp.close();
    currentApp = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: dir,
      logger: false,
    });
    cleanups.push(() => currentApp.close());

    const approvalRes = await currentApp.inject({
      method: "POST",
      url: "/api/ai/oauth/approval-codes",
      headers: { authorization: `Bearer ${deviceToken}` },
      payload: { provider: "chatgpt" },
    });
    assert.equal(approvalRes.statusCode, 201);
    const { approvalCode } = approvalRes.json();

    // 3. User hits Back (submitting originalCsrf) after generating approval code -> succeeds with 302
    const retryPost = await currentApp.inject({
      method: "POST",
      url: "/oauth/authorize",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({
        csrfToken: originalCsrf,
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state,
        approvalCode,
        decision: "approve",
      }).toString(),
    });
    assert.equal(retryPost.statusCode, 302);
    const redirected = new URL(retryPost.headers.location);
    assert.ok(redirected.searchParams.get("code")?.startsWith("syn_code_"));

    // 4. Replaying the already-completed CSRF token must fail with 403
    const replayPost = await currentApp.inject({
      method: "POST",
      url: "/oauth/authorize",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({
        csrfToken: originalCsrf,
        client_id: client.client_id,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state,
        approvalCode,
        decision: "approve",
      }).toString(),
    });
    assert.equal(replayPost.statusCode, 403);
  });

  it("coalesces concurrent double-clicks on POST /oauth/authorize and accepts empty-secret Basic auth for public clients", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-oauth-dbl-"));
    cleanups.push(() => fs.rm(tmpDir, { recursive: true, force: true }));
    const slowStore = new SqliteStore({ dataDir: tmpDir });
    const origRedeem = slowStore.redeemOAuthApprovalSession.bind(slowStore);
    slowStore.redeemOAuthApprovalSession = async (args) => {
      await new Promise((resolve) => setTimeout(resolve, 25));
      return origRedeem(args);
    };
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: tmpDir,
      store: slowStore,
      logger: false,
    });
    cleanups.push(() => app.close());

    const { deviceToken } = await createVault(app, "Double Click Vault");

    const regRes = await app.inject({
      method: "POST",
      url: "/oauth/register",
      payload: {
        client_name: "ChatGPT",
        redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
        token_endpoint_auth_method: "none",
      },
    });
    assert.equal(regRes.statusCode, 201);
    const client = regRes.json();

    const approvalRes = await app.inject({
      method: "POST",
      url: "/api/ai/oauth/approval-codes",
      headers: { authorization: `Bearer ${deviceToken}` },
      payload: { provider: "chatgpt" },
    });
    assert.equal(approvalRes.statusCode, 201);
    const { approvalCode } = approvalRes.json();

    const pkce = createPkcePair();
    const redirectUri = "https://chatgpt.com/connector_platform_oauth_redirect";
    const state = "double-click-state";
    const consentRes = await app.inject({
      method: "GET",
      url: `/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256&state=${encodeURIComponent(state)}`,
    });
    assert.equal(consentRes.statusCode, 200);
    const csrfToken = extractCsrfFromHtml(consentRes.body);

    const payload = new URLSearchParams({
      csrfToken,
      client_id: client.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      state,
      approvalCode,
      decision: "approve",
    }).toString();

    const [first, second] = await Promise.all([
      app.inject({
        method: "POST",
        url: "/oauth/authorize",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        payload,
      }),
      app.inject({
        method: "POST",
        url: "/oauth/authorize",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        payload,
      }),
    ]);

    assert.equal(first.statusCode, 302);
    assert.equal(second.statusCode, 302);
    assert.equal(first.headers.location, second.headers.location);

    const code = new URL(first.headers.location).searchParams.get("code");
    const basicHeader = Buffer.from(`${encodeURIComponent(client.client_id)}:`, "utf8").toString("base64");
    const tokRes = await app.inject({
      method: "POST",
      url: "/oauth/token",
      headers: {
        authorization: `Basic ${basicHeader}`,
        "content-type": "application/x-www-form-urlencoded",
      },
      payload: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    assert.equal(tokRes.statusCode, 200);
    assert.ok(tokRes.json().access_token.startsWith("syn_at_"));
  });
});

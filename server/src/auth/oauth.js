import crypto from "node:crypto";
import { constantTimeEqual, generateId, sha256Hex } from "../crypto.js";
import {
  AI_SCOPE_DEFINITIONS,
  ALL_AI_SCOPES,
  READ_ONLY_AI_SCOPES,
  hasWriteScopes,
  intersectScopes,
  parseRequestedScopes,
} from "./scopes.js";
import {
  ACCESS_TOKEN_TTL_MS,
  APPROVAL_CODE_TTL_MS,
  AUTH_CODE_TTL_MS,
  REFRESH_TOKEN_TTL_MS,
  generateAccessToken,
  generateApprovalCode,
  generateAuthorizationCode,
  generateOAuthAuthorizationId,
  generateOAuthClientId,
  generateOAuthClientSecret,
  generateOAuthFamilyId,
  generateRefreshToken,
  hashOAuthSecret,
  normalizeApprovalCode,
  validatePkceChallenge,
  verifyPkceS256,
} from "./tokens.js";
import {
  buildOAuthServerMetadata,
  buildProtectedResourceMetadata,
  resolvePublicBaseUrl,
  validateRedirectUri,
} from "./url.js";

const VALID_PROVIDERS = new Set(["chatgpt", "claude", "mcp", "unknown"]);
const VALID_AUTH_METHODS = new Set(["none", "client_secret_post", "client_secret_basic"]);
const CSRF_TTL_MS = 30 * 60 * 1000;
const MAX_CSRF_SESSIONS = 2000;

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function inferProvider(rawProvider, clientName, redirectUris) {
  if (typeof rawProvider === "string" && VALID_PROVIDERS.has(rawProvider)) {
    return rawProvider;
  }
  const haystack = `${clientName} ${(redirectUris || []).join(" ")}`.toLowerCase();
  if (haystack.includes("chatgpt") || haystack.includes("openai")) return "chatgpt";
  if (haystack.includes("claude") || haystack.includes("anthropic")) return "claude";
  return "mcp";
}

function buildTokenPairRecords({ familyId, clientId, authorizationId, scopes, vaultIds, nowMs }) {
  const rawAccessToken = generateAccessToken();
  const rawRefreshToken = generateRefreshToken();
  const createdAt = new Date(nowMs).toISOString();
  return {
    rawAccessToken,
    rawRefreshToken,
    accessToken: {
      tokenHash: sha256Hex(rawAccessToken),
      tokenType: "access",
      familyId,
      clientId,
      authorizationId,
      scopes,
      vaultIds,
      createdAt,
      expiresAt: new Date(nowMs + ACCESS_TOKEN_TTL_MS).toISOString(),
      rotatedAt: null,
      revokedAt: null,
    },
    refreshToken: {
      tokenHash: sha256Hex(rawRefreshToken),
      tokenType: "refresh",
      familyId,
      clientId,
      authorizationId,
      scopes,
      vaultIds,
      createdAt,
      expiresAt: new Date(nowMs + REFRESH_TOKEN_TTL_MS).toISOString(),
      rotatedAt: null,
      revokedAt: null,
    },
  };
}

function extractClientAuth(request, body) {
  const authHeader = request.headers.authorization;
  if (typeof authHeader === "string" && authHeader.startsWith("Basic ")) {
    try {
      const decoded = Buffer.from(authHeader.slice(6).trim(), "base64").toString("utf8");
      const idx = decoded.indexOf(":");
      if (idx > 0) {
        return {
          method: "client_secret_basic",
          clientId: decodeURIComponent(decoded.slice(0, idx)),
          clientSecret: decodeURIComponent(decoded.slice(idx + 1)),
        };
      }
    } catch {
      return { method: "invalid", clientId: "", clientSecret: "" };
    }
  }

  const clientId = typeof body.client_id === "string" ? body.client_id.trim() : "";
  const clientSecret = typeof body.client_secret === "string" ? body.client_secret : "";
  return {
    method: clientSecret ? "client_secret_post" : "none",
    clientId,
    clientSecret,
  };
}

/**
 * Authenticate an incoming OAuth 2.1 Bearer access token for MCP or AI endpoints.
 * Strictly isolated from `syn_dev_*` device tokens and `SYNORA_API_KEY`.
 */
export async function authenticateOAuthBearer(request, store, now = () => Date.now()) {
  const authHeader = request.headers.authorization;
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) {
    return { ok: false, status: 401, error: "invalid_token", message: "OAuth bearer token required." };
  }
  const rawToken = authHeader.slice(7).trim();
  if (!rawToken || !rawToken.startsWith("syn_at_")) {
    return { ok: false, status: 401, error: "invalid_token", message: "Invalid OAuth access token." };
  }

  const token = await store.getOAuthTokenByHash(sha256Hex(rawToken));
  if (!token || token.tokenType !== "access") {
    return { ok: false, status: 401, error: "invalid_token", message: "Invalid OAuth access token." };
  }
  if (token.revokedAt !== null) {
    return { ok: false, status: 401, error: "invalid_token", message: "OAuth token has been revoked." };
  }
  if (now() >= Date.parse(token.expiresAt)) {
    return { ok: false, status: 401, error: "invalid_token", message: "OAuth access token expired." };
  }

  const client = await store.getOAuthClientById(token.clientId);
  if (!client || client.revokedAt !== null) {
    return { ok: false, status: 401, error: "invalid_token", message: "OAuth client has been revoked." };
  }

  const authorization = await store.getOAuthAuthorizationById(token.authorizationId);
  if (!authorization || authorization.revokedAt !== null) {
    return { ok: false, status: 401, error: "invalid_token", message: "OAuth authorization has been revoked." };
  }

  return {
    ok: true,
    token,
    client,
    authorization,
    scopes: authorization.scopes,
    vaultIds: authorization.vaultIds,
  };
}

function renderConsentHtml({
  client,
  redirectUri,
  state,
  codeChallenge,
  codeChallengeMethod,
  requestedScopes,
  vaults,
  csrfToken,
  errorMessage = "",
}) {
  const redirectOrigin = new URL(redirectUri).origin;
  const scopeRows = ALL_AI_SCOPES.map((scope) => {
    const def = AI_SCOPE_DEFINITIONS[scope];
    const requested = requestedScopes.includes(scope);
    const checked = !def.isWrite && requested ? "checked" : "";
    const badge = def.isWrite
      ? '<span class="badge badge-write">Write (requires opt-in)</span>'
      : '<span class="badge badge-read">Read-only</span>';
    return `<label class="check-row">
      <input type="checkbox" name="scopes" value="${escapeHtml(scope)}" ${checked}>
      <span><strong>${escapeHtml(scope)}</strong> ${badge}<small>${escapeHtml(def.label)}</small></span>
    </label>`;
  }).join("");

  const vaultRows = vaults.length
    ? vaults
        .map(
          (v, idx) => `<label class="check-row">
        <input type="checkbox" name="vaultIds" value="${escapeHtml(v.id)}" ${idx === 0 ? "checked" : ""}>
        <span><strong>${escapeHtml(v.name)}</strong> <small>${v.e2ee ? "E2EE Enabled (local executor only)" : "Standard Vault"}</small></span>
      </label>`,
        )
        .join("")
    : `<p class="muted">No vaults found yet. Create or pair a vault in Obsidian first.</p>`;

  const errorBanner = errorMessage
    ? `<div class="alert alert-error" role="alert">${escapeHtml(errorMessage)}</div>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize AI Connection — Synora</title>
  <style>
    :root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; padding: 24px 16px; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; }
    .card { width: 100%; max-width: 560px; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 24px; box-sizing: border-box; }
    h1 { margin: 0 0 8px; font-size: 1.35rem; }
    p { margin: 0 0 14px; color: #cbd5e1; line-height: 1.45; font-size: 0.94rem; }
    .meta { background: #0f172a; border: 1px solid #334155; border-radius: 10px; padding: 12px; margin-bottom: 16px; font-size: 0.9rem; }
    .meta div { margin: 4px 0; }
    .alert { border-radius: 10px; padding: 12px; margin-bottom: 16px; font-size: 0.9rem; line-height: 1.4; }
    .alert-warn { background: #422006; border: 1px solid #a16207; color: #fde68a; }
    .alert-error { background: #450a0a; border: 1px solid #b91c1c; color: #fecaca; }
    fieldset { border: 1px solid #334155; border-radius: 10px; padding: 12px 14px; margin: 0 0 16px; }
    legend { padding: 0 6px; font-weight: 600; font-size: 0.92rem; }
    .check-row { display: flex; gap: 10px; align-items: flex-start; padding: 6px 0; cursor: pointer; }
    .check-row small { display: block; color: #94a3b8; font-size: 0.82rem; margin-top: 2px; }
    .badge { display: inline-block; font-size: 0.72rem; padding: 1px 6px; border-radius: 999px; margin-left: 6px; }
    .badge-read { background: #0c4a6e; color: #bae6fd; }
    .badge-write { background: #7c2d12; color: #fed7aa; }
    label.field { display: block; margin-bottom: 12px; font-size: 0.9rem; }
    input[type="text"], input[type="password"] { width: 100%; box-sizing: border-box; margin-top: 6px; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 0.95rem; }
    .actions { display: flex; gap: 10px; margin-top: 18px; }
    button { flex: 1; padding: 11px 16px; border-radius: 8px; border: 0; font-weight: 600; cursor: pointer; font-size: 0.95rem; }
    .btn-primary { background: #38bdf8; color: #0f172a; }
    .btn-secondary { background: #334155; color: #e2e8f0; }
    .muted { color: #94a3b8; font-size: 0.86rem; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Authorize AI Connection</h1>
    <p><strong>${escapeHtml(client.name)}</strong> is requesting MCP access to your Synora Obsidian vaults.</p>
    <div class="meta">
      <div><strong>Client ID:</strong> <code>${escapeHtml(client.id)}</code></div>
      <div><strong>Provider:</strong> ${escapeHtml(client.provider)}</div>
      <div><strong>Redirect Origin:</strong> <code>${escapeHtml(redirectOrigin)}</code></div>
    </div>
    <div class="alert alert-warn">
      <strong>Privacy &amp; E2EE Notice:</strong> Synora keeps encryption keys on your Obsidian device and executes commands locally. However, once authorized, any note content you ask this AI assistant to read or write will be shared with that AI provider.
    </div>
    ${errorBanner}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrfToken" value="${escapeHtml(csrfToken)}">
      <input type="hidden" name="client_id" value="${escapeHtml(client.id)}">
      <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}">
      <input type="hidden" name="state" value="${escapeHtml(state)}">
      <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}">
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(codeChallengeMethod)}">
      <input type="hidden" name="response_type" value="code">

      <fieldset>
        <legend>1. Verify Owner Authorization</legend>
        <label class="field">
          AI Approval Code (generated in Obsidian &rarr; Synora &rarr; AI Connections)
          <input type="text" name="approvalCode" placeholder="AI-XXXX-YYYY-ZZZZ" autocomplete="one-time-code">
        </label>
        <label class="field">
          Or Server Setup Key (for headless/admin authorization)
          <input type="password" name="adminKey" placeholder="Optional if using an Approval Code" autocomplete="off">
        </label>
      </fieldset>

      <fieldset>
        <legend>2. Select Authorized Vault(s)</legend>
        <p class="muted">When using an Approval Code, access is strictly scoped to that code's vault.</p>
        ${vaultRows}
      </fieldset>

      <fieldset>
        <legend>3. Permissions (Read-only by default)</legend>
        ${scopeRows}
      </fieldset>

      <div class="actions">
        <button type="submit" name="decision" value="deny" class="btn-secondary">Deny</button>
        <button type="submit" name="decision" value="approve" class="btn-primary">Authorize Connection</button>
      </div>
    </form>
  </main>
</body>
</html>`;
}

/**
 * Register OAuth 2.1 endpoints, discovery metadata, and device-side AI client management routes.
 * @param {import("fastify").FastifyInstance} app
 * @param {{
 *   store: any,
 *   apiKey: string,
 *   now: () => number,
 *   publicUrl?: string,
 *   rateLimiter: any,
 *   requireDeviceAuth: (req: any, reply: any) => Promise<any>,
 *   recordAudit: (vaultId: string, eventType: string, meta?: any) => Promise<void>,
 * }} ctx
 */
export function registerOAuthRoutes(app, ctx) {
  const { store, apiKey, now, publicUrl, rateLimiter, requireDeviceAuth, recordAudit, commandRouter } = ctx;

  const csrfSecretSeed =
    typeof apiKey === "string" && apiKey.length > 0
      ? apiKey
      : crypto.randomBytes(32).toString("hex");
  const csrfHmacKey = crypto.createHmac("sha256", "synora-oauth-csrf-v1").update(csrfSecretSeed).digest();
  /** @type {Set<string>} */
  const spentCsrfNonces = new Set();

  function computeCsrfBindingHash({ clientId, redirectUri, state, codeChallenge }) {
    return sha256Hex(JSON.stringify([clientId, redirectUri, state, codeChallenge])).slice(0, 32);
  }

  function signCsrfPayload(payload) {
    return crypto.createHmac("sha256", csrfHmacKey).update(payload).digest("base64url");
  }

  function issueCsrfSession(binding) {
    const expMs = now() + CSRF_TTL_MS;
    const nonce = crypto.randomBytes(12).toString("base64url");
    const bindingHash = computeCsrfBindingHash(binding);
    const payload = `${expMs}.${nonce}.${bindingHash}`;
    const sig = signCsrfPayload(payload);
    return `v1.${payload}.${sig}`;
  }

  function verifyCsrfSession(token, binding) {
    if (typeof token !== "string" || !token) return { ok: false, nonce: null };
    const parts = token.split(".");
    if (parts.length !== 5 || parts[0] !== "v1") return { ok: false, nonce: null };
    const expMs = Number(parts[1]);
    const nonce = parts[2];
    const bindingHash = parts[3];
    const sig = parts[4];
    if (!Number.isFinite(expMs) || !nonce || !bindingHash || !sig) {
      return { ok: false, nonce: null };
    }
    const payload = `${parts[1]}.${nonce}.${bindingHash}`;
    const expectedSig = signCsrfPayload(payload);
    if (!constantTimeEqual(sig, expectedSig)) return { ok: false, nonce: null };
    if (now() >= expMs) return { ok: false, nonce: null };
    if (!constantTimeEqual(bindingHash, computeCsrfBindingHash(binding))) {
      return { ok: false, nonce: null };
    }
    if (spentCsrfNonces.has(nonce)) return { ok: false, nonce: null };
    return { ok: true, nonce };
  }

  function markCsrfNonceSpent(nonce) {
    if (!nonce) return;
    spentCsrfNonces.add(nonce);
    if (spentCsrfNonces.size > MAX_CSRF_SESSIONS) {
      const oldestKey = spentCsrfNonces.values().next().value;
      if (oldestKey) spentCsrfNonces.delete(oldestKey);
    }
  }

  async function sendConsentPage(reply, statusCode, params) {
    const vaults = await store.listVaults();
    const csrfToken = issueCsrfSession({
      clientId: params.client.id,
      redirectUri: params.redirectUri,
      state: params.state,
      codeChallenge: params.codeChallenge,
    });
    reply.code(statusCode);
    reply.header("Cache-Control", "no-store");
    reply.header("X-Frame-Options", "DENY");
    reply.header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
    reply.type("text/html; charset=utf-8");
    return renderConsentHtml({
      client: params.client,
      redirectUri: params.redirectUri,
      state: params.state,
      codeChallenge: params.codeChallenge,
      codeChallengeMethod: params.codeChallengeMethod,
      requestedScopes: params.requestedScopes,
      vaults,
      csrfToken,
      errorMessage: params.errorMessage || "",
    });
  }

  async function recordAiAudit(event) {
    await store.appendAiAuditEvent({
      id: generateId("aiaud"),
      vaultId: event.vaultId ?? null,
      clientId: event.clientId ?? null,
      eventType: event.eventType,
      actorDeviceId: event.actorDeviceId ?? null,
      commandId: event.commandId ?? null,
      detail: event.detail ?? null,
      createdAt: new Date(now()).toISOString(),
    });
  }

  function sendNoStoreJson(reply, statusCode, payload) {
    reply.header("Cache-Control", "no-store");
    reply.header("Pragma", "no-cache");
    return reply.code(statusCode).send(payload);
  }

  // --- OAuth 2.1 Discovery Metadata ---

  app.get("/.well-known/oauth-protected-resource", async (request, reply) => {
    const base = resolvePublicBaseUrl(request, publicUrl);
    if (!base.ok) {
      return reply.code(400).send({ error: "invalid_server_url", message: base.error });
    }
    return buildProtectedResourceMetadata(base.baseUrl);
  });

  app.get("/.well-known/oauth-protected-resource/mcp", async (request, reply) => {
    const base = resolvePublicBaseUrl(request, publicUrl);
    if (!base.ok) {
      return reply.code(400).send({ error: "invalid_server_url", message: base.error });
    }
    return buildProtectedResourceMetadata(base.baseUrl);
  });

  app.get("/.well-known/oauth-authorization-server", async (request, reply) => {
    const base = resolvePublicBaseUrl(request, publicUrl);
    if (!base.ok) {
      return reply.code(400).send({ error: "invalid_server_url", message: base.error });
    }
    return buildOAuthServerMetadata(base.baseUrl);
  });

  // --- Dynamic Client Registration (RFC 7591) ---

  app.post("/oauth/register", async (request, reply) => {
    const rateKey = `oauth_reg:${request.ip || "unknown"}`;
    if (!rateLimiter.isAllowed(rateKey)) {
      return reply.code(429).send({
        error: "too_many_requests",
        error_description: "Rate limit exceeded for client registration.",
      });
    }

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );

    const rawName = typeof body.client_name === "string" ? body.client_name.trim() : "";
    if (!rawName || rawName.length > 100) {
      rateLimiter.recordFailure(rateKey);
      return reply.code(400).send({
        error: "invalid_client_metadata",
        error_description: "client_name must be between 1 and 100 characters.",
      });
    }

    if (!Array.isArray(body.redirect_uris) || body.redirect_uris.length < 1 || body.redirect_uris.length > 10) {
      rateLimiter.recordFailure(rateKey);
      return reply.code(400).send({
        error: "invalid_redirect_uri",
        error_description: "redirect_uris must be a non-empty array of at most 10 URIs.",
      });
    }

    const redirectUris = [];
    for (const rawUri of body.redirect_uris) {
      const check = validateRedirectUri(rawUri);
      if (!check.ok) {
        rateLimiter.recordFailure(rateKey);
        return reply.code(400).send({
          error: "invalid_redirect_uri",
          error_description: check.error,
        });
      }
      if (!redirectUris.includes(check.uri)) {
        redirectUris.push(check.uri);
      }
    }

    const authMethod =
      typeof body.token_endpoint_auth_method === "string"
        ? body.token_endpoint_auth_method
        : "none";
    if (!VALID_AUTH_METHODS.has(authMethod)) {
      return reply.code(400).send({
        error: "invalid_client_metadata",
        error_description: "Unsupported token_endpoint_auth_method.",
      });
    }

    const provider = inferProvider(body.provider, rawName, redirectUris);
    const clientId = generateOAuthClientId();
    const clientSecret = authMethod === "none" ? null : generateOAuthClientSecret();
    const createdAt = new Date(now()).toISOString();

    await store.createOAuthClient({
      id: clientId,
      name: rawName,
      provider,
      redirectUris,
      tokenEndpointAuthMethod: authMethod,
      clientSecretHash: clientSecret ? hashOAuthSecret(clientSecret) : null,
      createdAt,
      revokedAt: null,
    });

    await recordAiAudit({
      clientId,
      eventType: "ai_oauth_client_registered",
      detail: `${rawName} (${provider})`,
    });

    const response = {
      client_id: clientId,
      client_name: rawName,
      provider,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: authMethod,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      client_id_issued_at: Math.floor(now() / 1000),
      ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
    };

    return sendNoStoreJson(reply, 201, response);
  });

  // --- Shared Authorization Request Validation ---

  async function validateAuthorizeParams(params) {
    const clientId = typeof params.client_id === "string" ? params.client_id.trim() : "";
    const redirectUri = typeof params.redirect_uri === "string" ? params.redirect_uri.trim() : "";
    const responseType = typeof params.response_type === "string" ? params.response_type : "";
    const state = typeof params.state === "string" ? params.state.trim() : "";
    const codeChallenge = typeof params.code_challenge === "string" ? params.code_challenge.trim() : "";
    const codeChallengeMethod =
      typeof params.code_challenge_method === "string" ? params.code_challenge_method : "";

    if (!clientId) {
      return { ok: false, error: "invalid_request", message: "client_id is required." };
    }
    const client = await store.getOAuthClientById(clientId);
    if (!client || client.revokedAt !== null) {
      return { ok: false, error: "invalid_client", message: "Unknown or revoked OAuth client." };
    }
    if (!redirectUri || !client.redirectUris.includes(redirectUri)) {
      return {
        ok: false,
        error: "invalid_redirect_uri",
        message: "redirect_uri does not exactly match any registered URI for this client.",
      };
    }
    if (responseType !== "code") {
      return { ok: false, error: "unsupported_response_type", message: "response_type must be code." };
    }
    if (!state || state.length > 512) {
      return { ok: false, error: "invalid_request", message: "state parameter is required for CSRF protection." };
    }
    const pkce = validatePkceChallenge(codeChallenge, codeChallengeMethod);
    if (!pkce.ok) {
      return { ok: false, error: "invalid_request", message: pkce.message };
    }
    const scopeCheck = parseRequestedScopes(params.scope);
    if (!scopeCheck.ok) {
      return { ok: false, error: "invalid_scope", message: scopeCheck.message };
    }

    return {
      ok: true,
      client,
      redirectUri,
      state,
      codeChallenge,
      codeChallengeMethod,
      requestedScopes: scopeCheck.scopes,
    };
  }

  // --- Authorization & Consent Endpoints ---

  app.get("/oauth/authorize", async (request, reply) => {
    const query = /** @type {Record<string, unknown>} */ (request.query ?? {});
    const validation = await validateAuthorizeParams(query);
    if (!validation.ok) {
      return reply.code(400).send({ error: validation.error, error_description: validation.message });
    }

    return sendConsentPage(reply, 200, {
      client: validation.client,
      redirectUri: validation.redirectUri,
      state: validation.state,
      codeChallenge: validation.codeChallenge,
      codeChallengeMethod: validation.codeChallengeMethod,
      requestedScopes: validation.requestedScopes,
    });
  });

  app.post("/oauth/authorize", async (request, reply) => {
    const rateKey = `oauth_authz:${request.ip || "unknown"}`;
    if (!rateLimiter.isAllowed(rateKey)) {
      return reply.code(429).send({
        error: "too_many_requests",
        error_description: "Too many authorization attempts. Please wait and try again.",
      });
    }

    const isForm = String(request.headers["content-type"] || "")
      .toLowerCase()
      .includes("application/x-www-form-urlencoded");
    const wantsJson =
      !isForm &&
      (String(request.headers.accept || "").includes("application/json") ||
        (request.body && typeof request.body === "object" && request.body.responseMode === "json"));

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );

    const validation = await validateAuthorizeParams(body);
    if (!validation.ok) {
      return reply.code(400).send({ error: validation.error, error_description: validation.message });
    }

    async function sendConsentError(statusCode, errorCode, errorDescription) {
      if (isForm && !wantsJson) {
        return sendConsentPage(reply, statusCode, {
          client: validation.client,
          redirectUri: validation.redirectUri,
          state: validation.state,
          codeChallenge: validation.codeChallenge,
          codeChallengeMethod: validation.codeChallengeMethod,
          requestedScopes: validation.requestedScopes,
          errorMessage: errorDescription,
        });
      }
      return reply.code(statusCode).send({
        error: errorCode,
        error_description: errorDescription,
      });
    }

    let csrfNonce = null;
    if (isForm || body.csrfToken !== undefined) {
      const csrfCheck = verifyCsrfSession(body.csrfToken, {
        clientId: validation.client.id,
        redirectUri: validation.redirectUri,
        state: validation.state,
        codeChallenge: validation.codeChallenge,
      });
      if (!csrfCheck.ok) {
        return sendConsentError(
          403,
          "invalid_csrf_token",
          "Authorization session expired or failed CSRF validation. Please review permissions and submit again.",
        );
      }
      csrfNonce = csrfCheck.nonce;
    }

    const decision = typeof body.decision === "string" ? body.decision : "approve";
    if (decision === "deny") {
      markCsrfNonceSpent(csrfNonce);
      const redirectUrl = new URL(validation.redirectUri);
      redirectUrl.searchParams.set("error", "access_denied");
      redirectUrl.searchParams.set("state", validation.state);
      if (wantsJson) {
        return sendNoStoreJson(reply, 200, { ok: false, redirectTo: redirectUrl.toString() });
      }
      return reply.redirect(redirectUrl.toString(), 302);
    }

    // Parse user-selected scopes (defaulting to read-only if omitted)
    const rawScopes = body.scopes !== undefined ? body.scopes : body.scope;
    const scopeCheck =
      rawScopes !== undefined
        ? parseRequestedScopes(rawScopes)
        : { ok: true, scopes: intersectScopes(validation.requestedScopes, [...READ_ONLY_AI_SCOPES]) };
    if (!scopeCheck.ok || scopeCheck.scopes.length === 0) {
      return sendConsentError(
        400,
        "invalid_scope",
        scopeCheck.ok ? "At least one valid scope must be selected." : scopeCheck.message,
      );
    }

    const approvalCode = typeof body.approvalCode === "string" ? body.approvalCode.trim() : "";
    const adminKey = typeof body.adminKey === "string" ? body.adminKey.trim() : "";

    let grantedVaultIds = [];
    let grantedScopes = scopeCheck.scopes;
    let grantedByDeviceId = null;

    if (approvalCode) {
      const normalized = normalizeApprovalCode(approvalCode);
      if (normalized.length < 8) {
        rateLimiter.recordFailure(rateKey);
        return sendConsentError(401, "invalid_approval_code", "Invalid AI approval code.");
      }
      const redeemed = await store.redeemOAuthApprovalSession({
        codeHash: sha256Hex(normalized),
        nowMs: now(),
      });
      if (!redeemed.ok) {
        rateLimiter.recordFailure(rateKey);
        return sendConsentError(
          401,
          "invalid_approval_code",
          `AI approval code ${redeemed.reason}. Generate a fresh code in Obsidian → Synora → AI Connections.`,
        );
      }
      grantedVaultIds = [redeemed.vault.id];
      grantedScopes = intersectScopes(scopeCheck.scopes, redeemed.session.allowedScopes);
      if (grantedScopes.length === 0) {
        grantedScopes = intersectScopes([...READ_ONLY_AI_SCOPES], redeemed.session.allowedScopes);
      }
      if (grantedScopes.length === 0) {
        return sendConsentError(
          400,
          "invalid_scope",
          "No requested scopes are permitted by this approval code.",
        );
      }
      grantedByDeviceId = redeemed.session.createdByDeviceId;
    } else if (adminKey) {
      if (!constantTimeEqual(adminKey, apiKey)) {
        rateLimiter.recordFailure(rateKey);
        return sendConsentError(401, "unauthorized", "Invalid server setup key.");
      }
      const rawVaultIds = Array.isArray(body.vaultIds)
        ? body.vaultIds
        : typeof body.vaultIds === "string" && body.vaultIds.trim()
          ? [body.vaultIds.trim()]
          : [];
      const uniqueVaultIds = [...new Set(rawVaultIds.filter((v) => typeof v === "string" && v.trim()))];
      if (uniqueVaultIds.length === 0) {
        return sendConsentError(400, "invalid_request", "At least one vaultId must be selected.");
      }
      for (const vid of uniqueVaultIds) {
        const vault = await store.getVaultById(vid);
        if (!vault) {
          return sendConsentError(404, "vault_not_found", `Vault ${vid} does not exist.`);
        }
      }
      grantedVaultIds = uniqueVaultIds;
    } else {
      rateLimiter.recordFailure(rateKey);
      return sendConsentError(401, "unauthorized", "Provide an AI Approval Code or Server Setup Key.");
    }

    markCsrfNonceSpent(csrfNonce);

    const currentMs = now();
    const createdAt = new Date(currentMs).toISOString();
    const authorizationId = generateOAuthAuthorizationId();
    await store.createOAuthAuthorization({
      id: authorizationId,
      clientId: validation.client.id,
      vaultIds: grantedVaultIds,
      scopes: grantedScopes,
      grantedByDeviceId,
      createdAt,
      updatedAt: createdAt,
      revokedAt: null,
    });

    const rawCode = generateAuthorizationCode();
    await store.createOAuthAuthCode({
      codeHash: sha256Hex(rawCode),
      clientId: validation.client.id,
      authorizationId,
      redirectUri: validation.redirectUri,
      codeChallenge: validation.codeChallenge,
      codeChallengeMethod: validation.codeChallengeMethod,
      scopes: grantedScopes,
      vaultIds: grantedVaultIds,
      createdAt,
      expiresAt: new Date(currentMs + AUTH_CODE_TTL_MS).toISOString(),
      usedAt: null,
    });

    for (const vid of grantedVaultIds) {
      await recordAudit(vid, "ai_oauth_authorized", {
        actorDeviceId: grantedByDeviceId,
        targetId: validation.client.id,
        detail: `${validation.client.name} (${grantedScopes.join(",")})`,
      });
      await recordAiAudit({
        vaultId: vid,
        clientId: validation.client.id,
        actorDeviceId: grantedByDeviceId,
        eventType: "ai_oauth_authorized",
        detail: `scopes=${grantedScopes.join(",")}`,
      });
    }

    const redirectUrl = new URL(validation.redirectUri);
    redirectUrl.searchParams.set("code", rawCode);
    redirectUrl.searchParams.set("state", validation.state);

    if (wantsJson) {
      return sendNoStoreJson(reply, 200, {
        ok: true,
        redirectTo: redirectUrl.toString(),
        code: rawCode,
        state: validation.state,
        authorizationId,
        vaultIds: grantedVaultIds,
        scopes: grantedScopes,
      });
    }
    return reply.redirect(redirectUrl.toString(), 302);
  });

  // --- Token Endpoint (Authorization Code + PKCE S256 & Refresh Rotation) ---

  async function authenticateOAuthClient(request, body) {
    const creds = extractClientAuth(request, body);
    if (creds.method === "invalid" || !creds.clientId) {
      return { ok: false, error: "invalid_client", message: "Client credentials missing or malformed." };
    }
    const client = await store.getOAuthClientById(creds.clientId);
    if (!client || client.revokedAt !== null) {
      return { ok: false, error: "invalid_client", message: "Unknown or revoked OAuth client." };
    }

    if (client.tokenEndpointAuthMethod === "none") {
      if (creds.clientSecret) {
        return { ok: false, error: "invalid_client", message: "Public clients must not send client_secret." };
      }
      return { ok: true, client };
    }

    if (creds.method !== client.tokenEndpointAuthMethod) {
      return { ok: false, error: "invalid_client", message: "Client authentication method mismatch." };
    }
    if (!creds.clientSecret || !client.clientSecretHash || !constantTimeEqual(hashOAuthSecret(creds.clientSecret), client.clientSecretHash)) {
      return { ok: false, error: "invalid_client", message: "Invalid client credentials." };
    }
    return { ok: true, client };
  }

  app.post("/oauth/token", async (request, reply) => {
    const rateKey = `oauth_token:${request.ip || "unknown"}`;
    if (!rateLimiter.isAllowed(rateKey)) {
      return sendNoStoreJson(reply, 429, {
        error: "too_many_requests",
        error_description: "Too many token requests.",
      });
    }

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );

    const clientAuth = await authenticateOAuthClient(request, body);
    if (!clientAuth.ok) {
      rateLimiter.recordFailure(rateKey);
      return sendNoStoreJson(reply, 401, {
        error: clientAuth.error,
        error_description: clientAuth.message,
      });
    }

    const grantType = typeof body.grant_type === "string" ? body.grant_type : "";

    if (grantType === "authorization_code") {
      const code = typeof body.code === "string" ? body.code.trim() : "";
      const redirectUri = typeof body.redirect_uri === "string" ? body.redirect_uri.trim() : "";
      const codeVerifier = typeof body.code_verifier === "string" ? body.code_verifier : "";

      if (!code || !redirectUri || !codeVerifier) {
        return sendNoStoreJson(reply, 400, {
          error: "invalid_request",
          error_description: "code, redirect_uri, and code_verifier are required.",
        });
      }

      const currentMs = now();
      const redeemed = await store.redeemOAuthAuthCode({
        codeHash: sha256Hex(code),
        clientId: clientAuth.client.id,
        redirectUri,
        nowMs: currentMs,
      });
      if (!redeemed.ok) {
        rateLimiter.recordFailure(rateKey);
        if (redeemed.reason === "used") {
          await recordAiAudit({
            clientId: clientAuth.client.id,
            eventType: "ai_auth_code_replay_detected",
            detail: `authorizationId=${redeemed.authorizationId}`,
          });
        }
        return sendNoStoreJson(reply, 400, {
          error: "invalid_grant",
          error_description: `Authorization code ${redeemed.reason}.`,
        });
      }

      if (!verifyPkceS256(codeVerifier, redeemed.code.codeChallenge)) {
        rateLimiter.recordFailure(rateKey);
        return sendNoStoreJson(reply, 400, {
          error: "invalid_grant",
          error_description: "PKCE code_verifier verification failed.",
        });
      }

      const authorization = await store.getOAuthAuthorizationById(redeemed.code.authorizationId);
      if (!authorization || authorization.revokedAt !== null) {
        return sendNoStoreJson(reply, 400, {
          error: "invalid_grant",
          error_description: "Authorization has been revoked.",
        });
      }

      const familyId = generateOAuthFamilyId();
      const pair = buildTokenPairRecords({
        familyId,
        clientId: clientAuth.client.id,
        authorizationId: authorization.id,
        scopes: authorization.scopes,
        vaultIds: authorization.vaultIds,
        nowMs: currentMs,
      });
      await store.createOAuthTokenPair({
        accessToken: pair.accessToken,
        refreshToken: pair.refreshToken,
      });

      await recordAiAudit({
        vaultId: authorization.vaultIds[0] ?? null,
        clientId: clientAuth.client.id,
        eventType: "ai_oauth_token_issued",
        detail: `familyId=${familyId}`,
      });

      return sendNoStoreJson(reply, 200, {
        access_token: pair.rawAccessToken,
        token_type: "Bearer",
        expires_in: Math.floor(ACCESS_TOKEN_TTL_MS / 1000),
        refresh_token: pair.rawRefreshToken,
        scope: authorization.scopes.join(" "),
      });
    }

    if (grantType === "refresh_token") {
      const rawRefresh = typeof body.refresh_token === "string" ? body.refresh_token.trim() : "";
      if (!rawRefresh) {
        return sendNoStoreJson(reply, 400, {
          error: "invalid_request",
          error_description: "refresh_token is required.",
        });
      }

      const refreshHash = sha256Hex(rawRefresh);
      const existingToken = await store.getOAuthTokenByHash(refreshHash);
      if (!existingToken || existingToken.clientId !== clientAuth.client.id) {
        rateLimiter.recordFailure(rateKey);
        return sendNoStoreJson(reply, 400, {
          error: "invalid_grant",
          error_description: "Invalid refresh token.",
        });
      }

      const currentMs = now();
      const existingAuthz = await store.getOAuthAuthorizationById(existingToken.authorizationId);
      const nextPair = buildTokenPairRecords({
        familyId: existingToken.familyId,
        clientId: clientAuth.client.id,
        authorizationId: existingToken.authorizationId,
        scopes: existingAuthz ? existingAuthz.scopes : existingToken.scopes,
        vaultIds: existingAuthz ? existingAuthz.vaultIds : existingToken.vaultIds,
        nowMs: currentMs,
      });

      const rotated = await store.rotateOAuthRefreshToken({
        refreshTokenHash: refreshHash,
        newAccessToken: nextPair.accessToken,
        newRefreshToken: nextPair.refreshToken,
        nowMs: currentMs,
      });

      if (!rotated.ok) {
        rateLimiter.recordFailure(rateKey);
        if (rotated.reason === "token_reuse_detected") {
          await recordAiAudit({
            vaultId: rotated.vaultIds?.[0] ?? null,
            clientId: rotated.clientId,
            eventType: "ai_token_reuse_detected",
            detail: `familyId=${rotated.familyId} authorizationId=${rotated.authorizationId}`,
          });
        }
        return sendNoStoreJson(reply, 400, {
          error: "invalid_grant",
          error_description:
            rotated.reason === "token_reuse_detected"
              ? "Refresh token reuse detected; authorization revoked."
              : `Refresh token ${rotated.reason}.`,
        });
      }

      await recordAiAudit({
        vaultId: rotated.authorization.vaultIds[0] ?? null,
        clientId: clientAuth.client.id,
        eventType: "ai_oauth_token_refreshed",
        detail: `familyId=${existingToken.familyId}`,
      });

      return sendNoStoreJson(reply, 200, {
        access_token: nextPair.rawAccessToken,
        token_type: "Bearer",
        expires_in: Math.floor(ACCESS_TOKEN_TTL_MS / 1000),
        refresh_token: nextPair.rawRefreshToken,
        scope: rotated.authorization.scopes.join(" "),
      });
    }

    return sendNoStoreJson(reply, 400, {
      error: "unsupported_grant_type",
      error_description: "Supported grant_types: authorization_code, refresh_token.",
    });
  });

  // --- Token Revocation (RFC 7009) ---

  app.post("/oauth/revoke", async (request, reply) => {
    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );

    const creds = extractClientAuth(request, body);
    let clientId = null;
    if (creds.clientId) {
      const clientAuth = await authenticateOAuthClient(request, body);
      if (!clientAuth.ok) {
        return sendNoStoreJson(reply, 401, {
          error: clientAuth.error,
          error_description: clientAuth.message,
        });
      }
      clientId = clientAuth.client.id;
    }

    const token = typeof body.token === "string" ? body.token.trim() : "";
    if (token) {
      const revoked = await store.revokeOAuthToken({
        tokenHash: sha256Hex(token),
        clientId,
        revokedAt: new Date(now()).toISOString(),
      });
      if (revoked) {
        await recordAiAudit({
          clientId,
          eventType: "ai_oauth_token_revoked",
          detail: "Revoked via /oauth/revoke",
        });
      }
    }
    return sendNoStoreJson(reply, 200, { revoked: true });
  });

  // --- Device-Authenticated AI Management Endpoints ---

  app.post("/api/ai/oauth/approval-codes", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );

    const provider =
      typeof body.provider === "string" && VALID_PROVIDERS.has(body.provider)
        ? body.provider
        : "mcp";

    const allowWrites = body.allowWrites === true;
    const requested =
      body.allowedScopes !== undefined
        ? parseRequestedScopes(body.allowedScopes)
        : { ok: true, scopes: [...READ_ONLY_AI_SCOPES] };

    if (!requested.ok) {
      return reply.code(400).send({ error: "invalid_scope", message: requested.message });
    }
    if (hasWriteScopes(requested.scopes) && !allowWrites) {
      return reply.code(400).send({
        error: "write_consent_required",
        message: "Write permissions require explicit allowWrites: true consent.",
      });
    }

    const currentMs = now();
    const approvalCode = generateApprovalCode();
    const session = {
      id: generateId("aia"),
      vaultId: auth.vault.id,
      createdByDeviceId: auth.device.id,
      codeHash: sha256Hex(normalizeApprovalCode(approvalCode)),
      provider,
      allowedScopes: requested.scopes,
      createdAt: new Date(currentMs).toISOString(),
      expiresAt: new Date(currentMs + APPROVAL_CODE_TTL_MS).toISOString(),
      usedAt: null,
      revokedAt: null,
    };

    await store.createOAuthApprovalSession(session);
    await recordAudit(auth.vault.id, "ai_approval_code_created", {
      actorDeviceId: auth.device.id,
      targetId: session.id,
      detail: `${provider}:${requested.scopes.join(",")}`,
    });
    await recordAiAudit({
      vaultId: auth.vault.id,
      actorDeviceId: auth.device.id,
      eventType: "ai_approval_code_created",
      detail: `provider=${provider} scopes=${requested.scopes.join(",")}`,
    });

    return reply.code(201).send({
      approvalId: session.id,
      approvalCode,
      provider,
      allowedScopes: session.allowedScopes,
      expiresAt: session.expiresAt,
      vault: { id: auth.vault.id, name: auth.vault.name },
    });
  });

  app.get("/api/ai/clients", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const authzs = await store.listOAuthAuthorizationsForVault(auth.vault.id);
    const clients = [];
    for (const authz of authzs) {
      const client = await store.getOAuthClientById(authz.clientId);
      if (!client) continue;
      clients.push({
        authorizationId: authz.id,
        clientId: client.id,
        clientName: client.name,
        provider: client.provider,
        vaultIds: authz.vaultIds,
        scopes: authz.scopes,
        createdAt: authz.createdAt,
        updatedAt: authz.updatedAt,
        revokedAt: authz.revokedAt ?? client.revokedAt,
      });
    }

    return {
      vaultId: auth.vault.id,
      clients,
    };
  });

  app.patch("/api/ai/clients/:authorizationId/permissions", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const { authorizationId } = /** @type {{ authorizationId: string }} */ (request.params);
    const existing = await store.getOAuthAuthorizationById(authorizationId);
    if (!existing || !existing.vaultIds.includes(auth.vault.id)) {
      return reply.code(404).send({
        error: "authorization_not_found",
        message: "AI authorization not found for this vault.",
      });
    }
    if (existing.revokedAt !== null) {
      return reply.code(409).send({
        error: "authorization_revoked",
        message: "Revoked authorizations cannot be modified.",
      });
    }

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    const parsed = parseRequestedScopes(body.scopes);
    if (!parsed.ok || parsed.scopes.length === 0) {
      return reply.code(400).send({
        error: "invalid_scope",
        message: parsed.ok ? "At least one valid scope is required." : parsed.message,
      });
    }
    if (hasWriteScopes(parsed.scopes) && body.allowWrites !== true) {
      return reply.code(400).send({
        error: "write_consent_required",
        message: "Granting write scopes requires explicit allowWrites: true.",
      });
    }

    const updated = await store.updateOAuthAuthorizationScopes(
      authorizationId,
      parsed.scopes,
      new Date(now()).toISOString(),
    );

    await recordAudit(auth.vault.id, "ai_permissions_updated", {
      actorDeviceId: auth.device.id,
      targetId: existing.clientId,
      detail: parsed.scopes.join(","),
    });
    await recordAiAudit({
      vaultId: auth.vault.id,
      clientId: existing.clientId,
      actorDeviceId: auth.device.id,
      eventType: "ai_permissions_updated",
      detail: `scopes=${parsed.scopes.join(",")}`,
    });

    return { authorization: updated };
  });

  app.post("/api/ai/clients/:clientId/revoke", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const { clientId } = /** @type {{ clientId: string }} */ (request.params);
    const authzs = await store.listOAuthAuthorizationsForVault(auth.vault.id);
    const matching = authzs.filter((a) => a.clientId === clientId);
    if (matching.length === 0) {
      return reply.code(404).send({
        error: "client_not_found",
        message: "AI client authorization not found for this vault.",
      });
    }

    const revokedAt = new Date(now()).toISOString();
    for (const authz of matching) {
      await store.revokeOAuthAuthorization(authz.id, revokedAt);
    }
    if (commandRouter) {
      await commandRouter.cancelClientCommands(clientId);
    }

    await recordAudit(auth.vault.id, "ai_client_revoked", {
      actorDeviceId: auth.device.id,
      targetId: clientId,
    });
    await recordAiAudit({
      vaultId: auth.vault.id,
      clientId,
      actorDeviceId: auth.device.id,
      eventType: "ai_client_revoked",
      detail: "Revoked by paired vault device",
    });

    return {
      ok: true,
      clientId,
      revokedAt,
    };
  });

  app.get("/api/ai/audit", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const query = /** @type {Record<string, unknown>} */ (request.query ?? {});
    const limit = query.limit !== undefined ? Number(query.limit) : 50;
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
      return reply.code(400).send({ error: "invalid_request", message: "limit must be between 1 and 200." });
    }

    const events = await store.listAiAuditEvents({ vaultId: auth.vault.id, limit });
    return {
      vaultId: auth.vault.id,
      events,
    };
  });
}

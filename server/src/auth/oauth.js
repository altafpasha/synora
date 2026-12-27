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
const CONSENT_SUBMIT_SCRIPT =
  "(function(){var f=document.querySelector('form');if(!f)return;window.addEventListener('pageshow',function(){delete f.dataset.submitting;f.querySelectorAll('input[data-dyn-decision]').forEach(function(n){n.remove();});document.querySelectorAll('.actions button').forEach(function(b){b.disabled=false;b.textContent=b.value==='deny'?'Deny':'Authorize Connection';});});f.addEventListener('submit',function(e){if(this.dataset.submitting){e.preventDefault();return;}this.dataset.submitting='1';var s=e.submitter;if(s&&s.name){var h=document.createElement('input');h.type='hidden';h.name=s.name;h.value=s.value;h.setAttribute('data-dyn-decision','1');this.appendChild(h);}document.querySelectorAll('.actions button').forEach(function(b){b.disabled=true;});if(s){s.textContent=s.value==='deny'?'Denying...':'Authorizing...';}});})();";
const CONSENT_SUBMIT_SCRIPT_HASH = crypto
  .createHash("sha256")
  .update(CONSENT_SUBMIT_SCRIPT, "utf8")
  .digest("base64");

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
  const providerLabel =
    client.provider === "chatgpt"
      ? "ChatGPT"
      : client.provider === "claude"
        ? "Claude"
        : client.provider === "mcp"
          ? "MCP Client"
          : client.provider || "OAuth Client";

  const scopeRows = ALL_AI_SCOPES.map((scope) => {
    const def = AI_SCOPE_DEFINITIONS[scope];
    const requested = requestedScopes.includes(scope);
    const checked = !def.isWrite && requested ? "checked" : "";
    const badge = def.isWrite
      ? '<span class="pill pill-write">Write &middot; Opt-in</span>'
      : '<span class="pill pill-read">Read-only</span>';
    return `<label class="check-row">
      <input type="checkbox" name="scopes" value="${escapeHtml(scope)}" ${checked}>
      <span class="check-copy">
        <span class="check-title"><code>${escapeHtml(scope)}</code> ${badge}</span>
        <small>${escapeHtml(def.label)}</small>
      </span>
    </label>`;
  }).join("");

  const vaultRows = vaults.length
    ? vaults
        .map(
          (v, idx) => `<label class="check-row">
        <input type="checkbox" name="vaultIds" value="${escapeHtml(v.id)}" ${idx === 0 ? "checked" : ""}>
        <span class="check-copy">
          <span class="check-title"><strong>${escapeHtml(v.name)}</strong> ${v.e2ee ? '<span class="pill pill-lime">E2EE</span>' : '<span class="pill">Standard</span>'}</span>
          <small>${v.e2ee ? "Zero-knowledge vault &middot; executes locally on Obsidian" : "Standard vault &middot; executes locally on Obsidian"}</small>
        </span>
      </label>`,
        )
        .join("")
    : `<p class="muted empty-note">No vaults found yet. Create or pair a vault in Obsidian first.</p>`;

  const errorBanner = errorMessage
    ? `<div class="alert alert-error" role="alert"><strong>Authorization Error:</strong> ${escapeHtml(errorMessage)}</div>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>Authorize AI Connection &mdash; Synora</title>
  <style>
    :root {
      color-scheme: dark;
      --bg-outer: #0d0d0d;
      --bg-glass: rgba(23, 23, 25, 0.74);
      --bg-panel: rgba(12, 12, 14, 0.62);
      --bg-input: rgba(10, 10, 12, 0.85);
      --lime: #b5ff00;
      --lime-hover: #c8ff3d;
      --lime-dim: rgba(181, 255, 0, 0.14);
      --lime-border: rgba(181, 255, 0, 0.45);
      --text: #f7f7f5;
      --text-secondary: #b8b8b2;
      --text-muted: #84847e;
      --text-dark: #121212;
      --border: rgba(255, 255, 255, 0.11);
      --border-soft: rgba(255, 255, 255, 0.07);
      --border-dotted: rgba(255, 255, 255, 0.2);
      --font-sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; min-height: 100%; overflow-x: hidden; }
    body {
      font-family: var(--font-sans);
      color: var(--text);
      background-color: var(--bg-outer);
      background-image:
        radial-gradient(640px circle at 12% 8%, rgba(181, 255, 0, 0.15), transparent 60%),
        radial-gradient(560px circle at 88% 92%, rgba(56, 189, 248, 0.10), transparent 62%),
        radial-gradient(rgba(255, 255, 255, 0.06) 1px, transparent 1px);
      background-size: auto, auto, 24px 24px;
      -webkit-font-smoothing: antialiased;
      display: flex;
      justify-content: center;
      align-items: flex-start;
      padding: max(20px, env(safe-area-inset-top)) max(14px, env(safe-area-inset-right)) max(28px, env(safe-area-inset-bottom)) max(14px, env(safe-area-inset-left));
    }
    .shell {
      width: 100%;
      max-width: 600px;
      margin: auto 0;
    }
    .glass-card {
      width: 100%;
      background: var(--bg-glass);
      backdrop-filter: blur(22px) saturate(145%);
      -webkit-backdrop-filter: blur(22px) saturate(145%);
      border: 1px solid var(--border);
      border-radius: 24px;
      padding: 26px;
      box-shadow:
        0 26px 64px rgba(0, 0, 0, 0.65),
        inset 0 1px 0 rgba(255, 255, 255, 0.09);
    }
    .brand-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding-bottom: 16px;
      margin-bottom: 18px;
      border-bottom: 1px dashed var(--border-dotted);
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      font-size: 1.05rem;
      letter-spacing: -0.02em;
    }
    .brand-logo {
      width: 30px;
      height: 30px;
      flex-shrink: 0;
      display: block;
    }
    .pill-row {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      align-items: center;
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 3px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: rgba(255, 255, 255, 0.04);
      font-family: var(--font-mono);
      font-size: 0.72rem;
      font-weight: 600;
      color: var(--text-secondary);
      line-height: 1.35;
      white-space: nowrap;
    }
    .pill-lime {
      border-color: var(--lime-border);
      background: var(--lime-dim);
      color: var(--lime);
    }
    .pill-read {
      border-color: rgba(56, 189, 248, 0.35);
      background: rgba(56, 189, 248, 0.10);
      color: #bae6fd;
    }
    .pill-write {
      border-color: rgba(251, 146, 60, 0.40);
      background: rgba(251, 146, 60, 0.12);
      color: #fed7aa;
    }
    h1 {
      margin: 0 0 8px;
      font-size: clamp(1.35rem, 4vw, 1.65rem);
      font-weight: 700;
      letter-spacing: -0.025em;
      line-height: 1.2;
    }
    .lead {
      margin: 0 0 18px;
      color: var(--text-secondary);
      font-size: 0.94rem;
      line-height: 1.5;
    }
    .lead strong { color: var(--text); }
    .meta {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px 14px;
      background: var(--bg-panel);
      border: 1px solid var(--border-soft);
      border-radius: 16px;
      padding: 14px;
      margin-bottom: 14px;
    }
    .meta-item { min-width: 0; }
    .meta-item--full { grid-column: 1 / -1; }
    .meta-label {
      display: block;
      font-family: var(--font-mono);
      font-size: 0.68rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-muted);
      margin-bottom: 2px;
    }
    .meta-value {
      font-size: 0.85rem;
      color: var(--text);
      font-family: var(--font-mono);
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .alert {
      border-radius: 14px;
      padding: 12px 14px;
      margin-bottom: 14px;
      font-size: 0.88rem;
      line-height: 1.48;
      border: 1px solid var(--border);
    }
    .alert-warn {
      background: rgba(181, 255, 0, 0.06);
      border-color: rgba(181, 255, 0, 0.25);
      color: #e4e4df;
    }
    .alert-warn strong { color: var(--lime); }
    .alert-error {
      background: rgba(239, 68, 68, 0.14);
      border-color: rgba(248, 113, 113, 0.45);
      color: #fecaca;
    }
    fieldset {
      border: 1px solid var(--border);
      background: var(--bg-panel);
      border-radius: 16px;
      padding: 14px 16px;
      margin: 0 0 14px;
      min-width: 0;
    }
    legend {
      padding: 2px 10px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.06);
      border: 1px solid var(--border);
      font-family: var(--font-mono);
      font-weight: 600;
      font-size: 0.76rem;
      letter-spacing: 0.02em;
      color: var(--text);
    }
    label.field {
      display: block;
      margin-top: 6px;
      font-size: 0.88rem;
      font-weight: 500;
      color: var(--text-secondary);
    }
    input[type="text"],
    input[type="password"] {
      width: 100%;
      box-sizing: border-box;
      margin-top: 8px;
      padding: 12px 14px;
      border-radius: 12px;
      border: 1px solid var(--border);
      background: var(--bg-input);
      color: var(--text);
      font-family: var(--font-mono);
      font-size: 16px;
      letter-spacing: 0.02em;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    input[type="text"]:focus,
    input[type="password"]:focus {
      outline: none;
      border-color: var(--lime);
      box-shadow: 0 0 0 3px rgba(181, 255, 0, 0.16);
    }
    input::placeholder { color: var(--text-muted); font-size: 0.9rem; }
    details.admin-fallback {
      margin-top: 12px;
      padding-top: 10px;
      border-top: 1px dashed var(--border-dotted);
    }
    details.admin-fallback summary {
      cursor: pointer;
      font-size: 0.82rem;
      color: var(--text-muted);
      list-style: none;
      user-select: none;
    }
    details.admin-fallback summary:hover { color: var(--text-secondary); }
    .check-list { display: grid; gap: 8px; margin-top: 6px; }
    .check-row {
      display: flex;
      gap: 12px;
      align-items: flex-start;
      padding: 10px 12px;
      min-height: 46px;
      border-radius: 12px;
      border: 1px solid var(--border-soft);
      background: rgba(255, 255, 255, 0.025);
      cursor: pointer;
      transition: border-color 0.15s ease, background-color 0.15s ease;
    }
    .check-row:hover {
      border-color: var(--border);
      background: rgba(255, 255, 255, 0.045);
    }
    .check-row:has(input:checked) {
      border-color: rgba(181, 255, 0, 0.38);
      background: rgba(181, 255, 0, 0.06);
    }
    .check-row input[type="checkbox"] {
      width: 18px;
      height: 18px;
      margin: 2px 0 0;
      flex-shrink: 0;
      accent-color: var(--lime);
      cursor: pointer;
    }
    .check-copy { min-width: 0; flex: 1; }
    .check-title {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      font-size: 0.88rem;
      color: var(--text);
    }
    .check-title code {
      font-family: var(--font-mono);
      font-size: 0.83rem;
      font-weight: 600;
    }
    .check-row small {
      display: block;
      color: var(--text-muted);
      font-size: 0.8rem;
      line-height: 1.4;
      margin-top: 3px;
    }
    .muted {
      margin: 4px 0 10px;
      color: var(--text-muted);
      font-size: 0.82rem;
      line-height: 1.45;
    }
    .empty-note { margin-bottom: 0; }
    .actions {
      display: flex;
      gap: 12px;
      margin-top: 18px;
    }
    button {
      flex: 1;
      min-height: 46px;
      padding: 12px 18px;
      border-radius: 999px;
      border: 1px solid transparent;
      font-family: var(--font-sans);
      font-weight: 600;
      font-size: 0.95rem;
      cursor: pointer;
      transition: transform 0.14s ease, background-color 0.14s ease, border-color 0.14s ease, box-shadow 0.14s ease;
    }
    button:active { transform: scale(0.99); }
    button:disabled { opacity: 0.72; cursor: wait; transform: none; }
    .btn-primary {
      background: var(--lime);
      color: var(--text-dark);
      font-weight: 700;
      box-shadow: 0 10px 26px rgba(181, 255, 0, 0.22);
    }
    .btn-primary:hover {
      background: var(--lime-hover);
      box-shadow: 0 12px 30px rgba(181, 255, 0, 0.30);
    }
    .btn-secondary {
      background: rgba(255, 255, 255, 0.04);
      border-color: var(--border);
      color: var(--text);
    }
    .btn-secondary:hover {
      background: rgba(255, 255, 255, 0.08);
      border-color: rgba(255, 255, 255, 0.24);
    }
    .footer-note {
      margin-top: 14px;
      text-align: center;
      font-family: var(--font-mono);
      font-size: 0.74rem;
      color: var(--text-muted);
    }
    @media (max-width: 560px) {
      .glass-card {
        padding: 18px 15px;
        border-radius: 20px;
      }
      .meta {
        grid-template-columns: 1fr;
        padding: 12px;
      }
      fieldset {
        padding: 12px;
        border-radius: 14px;
      }
      .actions {
        flex-direction: column-reverse;
        gap: 10px;
      }
      button { width: 100%; }
    }
  </style>
</head>
<body>
  <div class="shell">
    <main class="glass-card">
      <div class="brand-bar">
        <div class="brand">
          <svg class="brand-logo" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none" role="img" aria-label="Synora logo">
            <rect x="2" y="2" width="60" height="60" rx="16" fill="#111111" stroke="#2d2d2d" stroke-width="1.5"/>
            <circle cx="32" cy="32" r="21" stroke="#3a3a3a" stroke-width="1.2" stroke-dasharray="2.5 3.5"/>
            <circle cx="32" cy="32" r="14" stroke="#f5f5f3" stroke-width="1.4" stroke-opacity="0.72"/>
            <circle cx="32" cy="32" r="7.5" fill="#B5FF00"/>
            <circle cx="49" cy="21" r="2.6" fill="#B5FF00"/>
            <circle cx="15" cy="43" r="2.2" fill="#B5FF00"/>
          </svg>
          <span>Synora</span>
        </div>
        <div class="pill-row">
          <span class="pill pill-lime">AI Connect</span>
          <span class="pill">OAuth 2.1 &middot; PKCE S256</span>
        </div>
      </div>

      <h1>Authorize AI Connection</h1>
      <p class="lead"><strong>${escapeHtml(client.name)}</strong> is requesting MCP access to search, read, or edit notes through your local Obsidian executor.</p>

      <div class="meta">
        <div class="meta-item">
          <span class="meta-label">Provider</span>
          <span class="meta-value">${escapeHtml(providerLabel)}</span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Client ID</span>
          <span class="meta-value">${escapeHtml(client.id)}</span>
        </div>
        <div class="meta-item meta-item--full">
          <span class="meta-label">Redirect Origin</span>
          <span class="meta-value">${escapeHtml(redirectOrigin)}</span>
        </div>
      </div>

      <div class="alert alert-warn">
        <strong>Privacy &amp; E2EE Notice:</strong> Synora keeps encryption keys on your Obsidian device and executes commands locally. However, once authorized, any note content you ask this AI assistant to process will be shared with that AI provider.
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
            AI Approval Code (Obsidian &rarr; Synora &rarr; AI Connections)
            <input type="text" name="approvalCode" placeholder="AI-XXXX-YYYY-ZZZZ" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false">
          </label>
          <details class="admin-fallback">
            <summary>Advanced: Use Server Setup Key instead</summary>
            <label class="field">
              Server Setup Key (for headless/admin authorization)
              <input type="password" name="adminKey" placeholder="Optional if using an Approval Code" autocomplete="off">
            </label>
          </details>
        </fieldset>

        <fieldset>
          <legend>2. Authorized Vault(s)</legend>
          <p class="muted">When using an Approval Code, access stays strictly scoped to that code&rsquo;s vault.</p>
          <div class="check-list">${vaultRows}</div>
        </fieldset>

        <fieldset>
          <legend>3. Permissions (Read-only default)</legend>
          <div class="check-list">${scopeRows}</div>
        </fieldset>

        <div class="actions">
          <button type="submit" name="decision" value="deny" class="btn-secondary">Deny</button>
          <button type="submit" name="decision" value="approve" class="btn-primary">Authorize Connection</button>
        </div>
      </form>
      <p class="footer-note">Zero-knowledge sync &amp; local MCP execution &middot; You can revoke access anytime in Synora settings.</p>
    </main>
  </div>
  <script>${CONSENT_SUBMIT_SCRIPT}</script>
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
  /** @type {Map<string, Promise<any>>} */
  const inFlightCsrfRequests = new Map();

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
    const rawRedirectOrigin = new URL(params.redirectUri).origin;
    const safeRedirectOrigin = /^https?:\/\/[A-Za-z0-9.\-:[\]]+$/.test(rawRedirectOrigin)
      ? rawRedirectOrigin
      : "";
    const formActionDirective = safeRedirectOrigin
      ? `form-action 'self' ${safeRedirectOrigin}`
      : "form-action 'self'";
    reply.code(statusCode);
    reply.header("Cache-Control", "no-store");
    reply.header("X-Frame-Options", "DENY");
    reply.header(
      "Content-Security-Policy",
      `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${CONSENT_SUBMIT_SCRIPT_HASH}'; ${formActionDirective}`,
    );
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

    async function respondWithOutcome(outcome) {
      if (outcome.kind === "error") {
        return sendConsentError(outcome.statusCode, outcome.errorCode, outcome.errorDescription);
      }
      if (wantsJson) {
        return sendNoStoreJson(reply, 200, outcome.jsonPayload);
      }
      return reply.redirect(outcome.redirectTo, 302);
    }

    if (csrfNonce && inFlightCsrfRequests.has(csrfNonce)) {
      const sharedOutcome = await inFlightCsrfRequests.get(csrfNonce);
      return respondWithOutcome(sharedOutcome);
    }

    async function executeAuthorizeSubmission() {
      const decision = typeof body.decision === "string" ? body.decision : "approve";
      if (decision === "deny") {
        markCsrfNonceSpent(csrfNonce);
        const redirectUrl = new URL(validation.redirectUri);
        redirectUrl.searchParams.set("error", "access_denied");
        redirectUrl.searchParams.set("state", validation.state);
        const redirectTo = redirectUrl.toString();
        return {
          kind: "redirect",
          redirectTo,
          jsonPayload: { ok: false, redirectTo },
        };
      }

      // Parse user-selected scopes (defaulting to read-only if omitted)
      const rawScopes = body.scopes !== undefined ? body.scopes : body.scope;
      const scopeCheck =
        rawScopes !== undefined
          ? parseRequestedScopes(rawScopes)
          : { ok: true, scopes: intersectScopes(validation.requestedScopes, [...READ_ONLY_AI_SCOPES]) };
      if (!scopeCheck.ok || scopeCheck.scopes.length === 0) {
        return {
          kind: "error",
          statusCode: 400,
          errorCode: "invalid_scope",
          errorDescription: scopeCheck.ok ? "At least one valid scope must be selected." : scopeCheck.message,
        };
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
          return {
            kind: "error",
            statusCode: 401,
            errorCode: "invalid_approval_code",
            errorDescription: "Invalid AI approval code.",
          };
        }
        const redeemed = await store.redeemOAuthApprovalSession({
          codeHash: sha256Hex(normalized),
          nowMs: now(),
        });
        if (!redeemed.ok) {
          rateLimiter.recordFailure(rateKey);
          const errorDescription =
            redeemed.reason === "used"
              ? "This single-use AI approval code was already used. Open Obsidian → Synora → AI Connections to generate a new code, paste it below, and click Authorize Connection once."
              : `AI approval code ${redeemed.reason}. Generate a fresh code in Obsidian → Synora → AI Connections.`;
          return {
            kind: "error",
            statusCode: 401,
            errorCode: "invalid_approval_code",
            errorDescription,
          };
        }
        grantedVaultIds = [redeemed.vault.id];
        grantedScopes = intersectScopes(scopeCheck.scopes, redeemed.session.allowedScopes);
        if (grantedScopes.length === 0) {
          grantedScopes = intersectScopes([...READ_ONLY_AI_SCOPES], redeemed.session.allowedScopes);
        }
        if (grantedScopes.length === 0) {
          return {
            kind: "error",
            statusCode: 400,
            errorCode: "invalid_scope",
            errorDescription: "No requested scopes are permitted by this approval code.",
          };
        }
        grantedByDeviceId = redeemed.session.createdByDeviceId;
      } else if (adminKey) {
        if (!constantTimeEqual(adminKey, apiKey)) {
          rateLimiter.recordFailure(rateKey);
          return {
            kind: "error",
            statusCode: 401,
            errorCode: "unauthorized",
            errorDescription: "Invalid server setup key.",
          };
        }
        const rawVaultIds = Array.isArray(body.vaultIds)
          ? body.vaultIds
          : typeof body.vaultIds === "string" && body.vaultIds.trim()
            ? [body.vaultIds.trim()]
            : [];
        const uniqueVaultIds = [...new Set(rawVaultIds.filter((v) => typeof v === "string" && v.trim()))];
        if (uniqueVaultIds.length === 0) {
          return {
            kind: "error",
            statusCode: 400,
            errorCode: "invalid_request",
            errorDescription: "At least one vaultId must be selected.",
          };
        }
        for (const vid of uniqueVaultIds) {
          const vault = await store.getVaultById(vid);
          if (!vault) {
            return {
              kind: "error",
              statusCode: 404,
              errorCode: "vault_not_found",
              errorDescription: `Vault ${vid} does not exist.`,
            };
          }
        }
        grantedVaultIds = uniqueVaultIds;
      } else {
        rateLimiter.recordFailure(rateKey);
        return {
          kind: "error",
          statusCode: 401,
          errorCode: "unauthorized",
          errorDescription: "Provide an AI Approval Code or Server Setup Key.",
        };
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
      const redirectTo = redirectUrl.toString();

      return {
        kind: "redirect",
        redirectTo,
        jsonPayload: {
          ok: true,
          redirectTo,
          code: rawCode,
          state: validation.state,
          authorizationId,
          vaultIds: grantedVaultIds,
          scopes: grantedScopes,
        },
      };
    }

    const submissionPromise = executeAuthorizeSubmission();
    if (csrfNonce) {
      inFlightCsrfRequests.set(csrfNonce, submissionPromise);
    }
    try {
      const outcome = await submissionPromise;
      return respondWithOutcome(outcome);
    } finally {
      if (csrfNonce && inFlightCsrfRequests.get(csrfNonce) === submissionPromise) {
        inFlightCsrfRequests.delete(csrfNonce);
      }
    }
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
      if (creds.method === "client_secret_basic" && body.client_id && body.client_id !== creds.clientId) {
        return { ok: false, error: "invalid_client", message: "Conflicting client_id values." };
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

  app.get("/api/ai/commands/pending", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const commands = commandRouter
      ? await commandRouter.listPendingCommandsForDevice(auth.vault.id, auth.device.id)
      : [];
    return {
      vaultId: auth.vault.id,
      commands,
    };
  });

  app.post("/api/ai/commands/:commandId/result", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    if (!commandRouter) {
      return reply.code(503).send({
        error: "ai_router_unavailable",
        message: "AI command router is unavailable.",
      });
    }

    const { commandId } = /** @type {{ commandId: string }} */ (request.params);
    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    const status = typeof body.status === "string" ? body.status : "";

    if (status === "started") {
      await commandRouter.handleStarted(auth.vault.id, auth.device.id, commandId);
      return { ok: true };
    }
    if (status === "completed") {
      await commandRouter.handleCompleted(
        auth.vault.id,
        auth.device.id,
        commandId,
        body.result && typeof body.result === "object" ? body.result : {},
      );
      return { ok: true };
    }
    if (status === "failed") {
      await commandRouter.handleFailed(
        auth.vault.id,
        auth.device.id,
        commandId,
        typeof body.errorCode === "string" ? body.errorCode : "execution_failed",
        typeof body.errorMessage === "string"
          ? body.errorMessage
          : "Local executor failed to run the AI command.",
      );
      return { ok: true };
    }

    return reply.code(400).send({
      error: "invalid_request",
      message: "status must be 'started', 'completed', or 'failed'.",
    });
  });
}

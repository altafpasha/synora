import { ALL_AI_SCOPES } from "./scopes.js";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/**
 * Validate and normalize a public Synora server base URL.
 * Enforces HTTPS for remote endpoints; allows HTTP only for local loopback development.
 * Rejects embedded credentials, query parameters, and fragments.
 * @param {string} raw
 * @returns {{ ok: true, url: string } | { ok: false, error: string }}
 */
export function normalizeAndValidatePublicUrl(raw) {
  if (typeof raw !== "string") {
    return { ok: false, error: "Server URL must be a string." };
  }
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) {
    return { ok: false, error: "Server URL is required." };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Server URL is not a valid URL." };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: "Server URL must not include embedded credentials." };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, error: "Server URL must not include query parameters or fragments." };
  }

  const isLoopback = LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    return { ok: false, error: "Remote Synora servers must use HTTPS." };
  }

  if (parsed.pathname && parsed.pathname !== "/") {
    return { ok: false, error: "Server URL must be a root origin without a subpath." };
  }

  return { ok: true, url: parsed.origin };
}

/**
 * Validate an OAuth 2.1 redirect URI.
 * Remote redirect URIs must use HTTPS. Loopback HTTP (localhost / 127.0.0.1 / [::1])
 * is permitted per RFC 8252 for local MCP clients. Fragments and wildcards are rejected.
 * @param {unknown} raw
 * @returns {{ ok: true, uri: string } | { ok: false, error: string }}
 */
export function validateRedirectUri(raw) {
  if (typeof raw !== "string") {
    return { ok: false, error: "redirect_uri must be a string." };
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { ok: false, error: "redirect_uri is empty or exceeds 2048 characters." };
  }
  if (trimmed.includes("*")) {
    return { ok: false, error: "Wildcard redirect URIs are forbidden." };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "redirect_uri is not a valid URL." };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: "redirect_uri must not contain embedded credentials." };
  }
  if (parsed.hash) {
    return { ok: false, error: "redirect_uri must not contain fragments." };
  }

  const isLoopback = LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (parsed.protocol === "https:") {
    return { ok: true, uri: parsed.toString() };
  }
  if (parsed.protocol === "http:" && isLoopback) {
    return { ok: true, uri: parsed.toString() };
  }
  return {
    ok: false,
    error: "redirect_uri must use HTTPS (or HTTP loopback for local MCP clients).",
  };
}

/**
 * Derive the public base URL from explicit config or validated forwarded headers.
 * Keeps OAuth & MCP endpoints completely independent of Cloudflare-specific logic.
 * @param {import("fastify").FastifyRequest} request
 * @param {string | undefined} configuredPublicUrl
 * @returns {{ ok: true, baseUrl: string } | { ok: false, error: string }}
 */
export function resolvePublicBaseUrl(request, configuredPublicUrl) {
  if (configuredPublicUrl && configuredPublicUrl.trim()) {
    const check = normalizeAndValidatePublicUrl(configuredPublicUrl);
    if (!check.ok) return check;
    return { ok: true, baseUrl: check.url };
  }

  const rawProto = Array.isArray(request.headers["x-forwarded-proto"])
    ? request.headers["x-forwarded-proto"][0]
    : request.headers["x-forwarded-proto"] || request.protocol || "http";
  const proto = String(rawProto).split(",")[0].trim().toLowerCase();

  const rawHost = Array.isArray(request.headers["x-forwarded-host"])
    ? request.headers["x-forwarded-host"][0]
    : request.headers["x-forwarded-host"] || request.headers.host || "";
  const host = String(rawHost).split(",")[0].trim();

  if (!host) {
    return { ok: false, error: "Unable to determine public server host." };
  }

  const check = normalizeAndValidatePublicUrl(`${proto}://${host}`);
  if (!check.ok) return check;
  return { ok: true, baseUrl: check.url };
}

/**
 * Construct the MCP Streamable HTTP endpoint from the configured public base URL.
 * @param {string} baseUrl
 * @returns {string}
 */
export function buildMcpEndpointUrl(baseUrl) {
  return `${baseUrl.replace(/\/+$/, "")}/mcp`;
}

/**
 * Build RFC 8414 OAuth 2.1 Authorization Server Metadata.
 * @param {string} baseUrl
 */
export function buildOAuthServerMetadata(baseUrl) {
  const issuer = baseUrl.replace(/\/+$/, "");
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    registration_endpoint: `${issuer}/oauth/register`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    scopes_supported: [...ALL_AI_SCOPES],
    service_documentation: "https://synora.codesec.me/docs/",
  };
}

/**
 * Build RFC 9728 OAuth Protected Resource Metadata for `/mcp`.
 * @param {string} baseUrl
 */
export function buildProtectedResourceMetadata(baseUrl) {
  const issuer = baseUrl.replace(/\/+$/, "");
  return {
    resource: buildMcpEndpointUrl(issuer),
    authorization_servers: [issuer],
    scopes_supported: [...ALL_AI_SCOPES],
    bearer_methods_supported: ["header"],
  };
}

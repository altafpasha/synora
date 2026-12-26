import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { authenticateOAuthBearer } from "../auth/oauth.js";
import { resolvePublicBaseUrl } from "../auth/url.js";
import { createScopedMcpServer } from "./index.js";

/**
 * Register the authenticated Streamable HTTP MCP gateway at `/mcp`.
 * Uses stateless JSON responses per request so Quick Tunnels, Named Tunnels,
 * Caddy, and server restarts never break sticky session state.
 * @param {import("fastify").FastifyInstance} app
 * @param {{
 *   serverVersion: string,
 *   store: any,
 *   deviceRegistry: any,
 *   commandRouter: any,
 *   now: () => number,
 *   publicUrl?: string,
 *   rateLimiter: any,
 *   commandTimeoutMs?: number,
 * }} ctx
 */
export function registerMcpGateway(app, ctx) {
  const { serverVersion, store, deviceRegistry, commandRouter, now, publicUrl, rateLimiter, commandTimeoutMs } = ctx;

  function sendUnauthorized(request, reply, error, message) {
    const base = resolvePublicBaseUrl(request, publicUrl);
    if (base.ok) {
      reply.header(
        "WWW-Authenticate",
        `Bearer resource_metadata="${base.baseUrl}/.well-known/oauth-protected-resource"`,
      );
    } else {
      reply.header("WWW-Authenticate", "Bearer");
    }
    return reply.code(401).send({ error, error_description: message });
  }

  app.post("/mcp", async (request, reply) => {
    const oauthAuth = await authenticateOAuthBearer(request, store, now);
    if (!oauthAuth.ok) {
      return sendUnauthorized(request, reply, oauthAuth.error, oauthAuth.message);
    }

    const rateKey = `mcp:${oauthAuth.client.id}`;
    if (!rateLimiter.isAllowed(rateKey)) {
      return reply.code(429).send({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Rate limit exceeded for MCP requests." },
        id: null,
      });
    }
    rateLimiter.recordFailure(rateKey);

    const base = resolvePublicBaseUrl(request, publicUrl);
    const urlStr = base.ok ? `${base.baseUrl}${request.url}` : `http://localhost${request.url}`;

    const headers = new Headers();
    for (const [key, value] of Object.entries(request.headers)) {
      if (typeof value === "string") {
        headers.set(key, value);
      } else if (Array.isArray(value)) {
        headers.set(key, value.join(", "));
      }
    }

    const webRequest = new Request(urlStr, {
      method: "POST",
      headers,
      body: JSON.stringify(request.body ?? {}),
    });

    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    const mcpServer = createScopedMcpServer({
      serverVersion,
      oauthAuth,
      store,
      deviceRegistry,
      commandRouter,
      now,
      commandTimeoutMs,
    });

    try {
      await mcpServer.connect(transport);
      const webResponse = await transport.handleRequest(webRequest, {
        parsedBody: request.body,
        authInfo: {
          token: "redacted",
          clientId: oauthAuth.client.id,
          scopes: oauthAuth.scopes,
          extra: {
            authorizationId: oauthAuth.authorization.id,
            vaultIds: oauthAuth.vaultIds,
          },
        },
      });

      reply.code(webResponse.status);
      webResponse.headers.forEach((value, key) => {
        if (key.toLowerCase() !== "content-length") {
          reply.header(key, value);
        }
      });
      const bodyText = await webResponse.text();
      if (!bodyText) {
        return reply.send();
      }
      let parsedPayload;
      try {
        parsedPayload = JSON.parse(bodyText);
      } catch {
        return reply.code(502).type("application/json; charset=utf-8").send({
          jsonrpc: "2.0",
          error: { code: -32000, message: "Invalid JSON response from MCP transport." },
          id: null,
        });
      }
      return reply.type("application/json; charset=utf-8").send(parsedPayload);
    } finally {
      await transport.close().catch(() => undefined);
      await mcpServer.close().catch(() => undefined);
    }
  });

  // Stateless Streamable HTTP does not offer a standalone GET SSE stream or stateful DELETE.
  app.get("/mcp", async (request, reply) => {
    const oauthAuth = await authenticateOAuthBearer(request, store, now);
    if (!oauthAuth.ok) {
      return sendUnauthorized(request, reply, oauthAuth.error, oauthAuth.message);
    }
    reply.header("Allow", "POST");
    return reply.code(405).send({
      jsonrpc: "2.0",
      error: { code: -32000, message: "Method not allowed; use POST /mcp." },
      id: null,
    });
  });

  app.delete("/mcp", async (request, reply) => {
    const oauthAuth = await authenticateOAuthBearer(request, store, now);
    if (!oauthAuth.ok) {
      return sendUnauthorized(request, reply, oauthAuth.error, oauthAuth.message);
    }
    reply.header("Allow", "POST");
    return reply.code(405).send({
      jsonrpc: "2.0",
      error: { code: -32000, message: "Method not allowed; stateless MCP endpoint." },
      id: null,
    });
  });
}

import fastifyWebsocket from "@fastify/websocket";
import { sha256Hex } from "./crypto.js";

const AUTH_TIMEOUT_MS = 5000;

/**
 * Register authenticated WebSocket support (/ws) for real-time vault events and M5 readiness.
 * Never accepts tokens via URL query string to avoid leaking credentials in proxy/tunnel logs.
 * @param {import("fastify").FastifyInstance} app
 * @param {{ store: any, now: () => number }} ctx
 */
export async function registerWebsocket(app, ctx) {
  await app.register(fastifyWebsocket);

  /** @type {Map<string, Set<{ socket: any, deviceId: string }>>} */
  const vaultSockets = new Map();
  let aiHandlers = null;

  function addClient(vaultId, deviceId, socket) {
    let set = vaultSockets.get(vaultId);
    if (!set) {
      set = new Set();
      vaultSockets.set(vaultId, set);
    }
    const entry = { socket, deviceId };
    set.add(entry);
    socket.on("close", () => {
      set?.delete(entry);
      if (set && set.size === 0) {
        vaultSockets.delete(vaultId);
      }
      const hasOtherSocket = Array.from(set ?? []).some((e) => e.deviceId === deviceId);
      if (!hasOtherSocket && aiHandlers?.onDeviceOffline) {
        void Promise.resolve(aiHandlers.onDeviceOffline(vaultId, deviceId)).catch(() => undefined);
      }
    });
  }

  async function authenticateToken(token) {
    if (typeof token !== "string" || !token.trim()) {
      return { ok: false, reason: "unauthorized" };
    }
    const device = await ctx.store.getDeviceByTokenHash(sha256Hex(token.trim()));
    if (!device) {
      return { ok: false, reason: "unauthorized" };
    }
    if (device.revokedAt !== null) {
      return { ok: false, reason: "device_revoked" };
    }
    const vault = await ctx.store.getVaultById(device.vaultId);
    if (!vault) {
      return { ok: false, reason: "unauthorized" };
    }
    return { ok: true, device, vault };
  }

  app.get("/ws", { websocket: true }, async (socket, request) => {
    let authenticated = null;

    const sendJson = (payload) => {
      if (socket.readyState === 1) {
        socket.send(JSON.stringify(payload));
      }
    };

    const activateSession = (auth) => {
      authenticated = auth;
      addClient(auth.vault.id, auth.device.id, socket);
      sendJson({
        type: "welcome",
        service: "Synora",
        milestone: "M7",
        syncEnabled: true,
        vaultId: auth.vault.id,
        deviceId: auth.device.id,
      });
    };

    const headerAuth = request.headers.authorization;
    if (typeof headerAuth === "string" && headerAuth.startsWith("Bearer ")) {
      const result = await authenticateToken(headerAuth.slice(7));
      if (!result.ok) {
        sendJson({ type: "error", error: result.reason });
        socket.close(4001, result.reason);
        return;
      }
      activateSession(result);
    }

    const authTimer = authenticated
      ? null
      : setTimeout(() => {
          if (!authenticated && socket.readyState === 1) {
            sendJson({ type: "error", error: "auth_timeout" });
            socket.close(4001, "auth_timeout");
          }
        }, AUTH_TIMEOUT_MS);

    socket.on("close", () => {
      if (authTimer) clearTimeout(authTimer);
    });

    socket.on("message", async (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString("utf8"));
      } catch {
        sendJson({ type: "error", error: "invalid_json" });
        return;
      }

      if (!authenticated) {
        if (msg && msg.type === "auth" && typeof msg.token === "string") {
          if (authTimer) clearTimeout(authTimer);
          const result = await authenticateToken(msg.token);
          if (!result.ok) {
            sendJson({ type: "error", error: result.reason });
            socket.close(4001, result.reason);
            return;
          }
          activateSession(result);
          return;
        }
        sendJson({ type: "error", error: "unauthorized" });
        socket.close(4001, "unauthorized");
        return;
      }

      if (msg && msg.type === "ping") {
        sendJson({ type: "pong", timestamp: new Date(ctx.now()).toISOString() });
        return;
      }

      if (msg && typeof msg.type === "string" && msg.type.startsWith("ai_") && aiHandlers) {
        const vaultId = authenticated.vault.id;
        const deviceId = authenticated.device.id;
        if (msg.type === "ai_device_status" && aiHandlers.onDeviceStatus) {
          void Promise.resolve(
            aiHandlers.onDeviceStatus(vaultId, deviceId, {
              ...msg,
              platform: msg.platform ?? authenticated.device.platform,
            }),
          ).catch(() => undefined);
          return;
        }
        if (msg.type === "ai_command_ack" && aiHandlers.onCommandAck) {
          void Promise.resolve(aiHandlers.onCommandAck(vaultId, deviceId, msg.commandId)).catch(
            () => undefined,
          );
          return;
        }
        if (msg.type === "ai_command_started" && aiHandlers.onCommandStarted) {
          void Promise.resolve(
            aiHandlers.onCommandStarted(vaultId, deviceId, msg.commandId),
          ).catch(() => undefined);
          return;
        }
        if (msg.type === "ai_command_completed" && aiHandlers.onCommandCompleted) {
          void Promise.resolve(
            aiHandlers.onCommandCompleted(vaultId, deviceId, msg.commandId, msg.result),
          ).catch(() => undefined);
          return;
        }
        if (msg.type === "ai_command_failed" && aiHandlers.onCommandFailed) {
          void Promise.resolve(
            aiHandlers.onCommandFailed(
              vaultId,
              deviceId,
              msg.commandId,
              msg.errorCode,
              msg.errorMessage,
            ),
          ).catch(() => undefined);
        }
      }
    });
  });

  return {
    setAiHandlers(handlers) {
      aiHandlers = handlers;
    },
    sendToDevice(vaultId, deviceId, payload) {
      const set = vaultSockets.get(vaultId);
      if (!set) return false;
      const serialized = JSON.stringify(payload);
      let delivered = false;
      for (const entry of set) {
        if (entry.deviceId === deviceId && entry.socket.readyState === 1) {
          entry.socket.send(serialized);
          delivered = true;
        }
      }
      return delivered;
    },
    broadcastToVault(vaultId, payload) {
      const set = vaultSockets.get(vaultId);
      if (!set) return;
      const serialized = JSON.stringify(payload);
      for (const entry of set) {
        if (entry.socket.readyState === 1) {
          entry.socket.send(serialized);
        }
      }
    },
    disconnectDevice(vaultId, deviceId, reason = "device_revoked") {
      const set = vaultSockets.get(vaultId);
      if (!set) return;
      for (const entry of set) {
        if (entry.deviceId === deviceId && entry.socket.readyState === 1) {
          entry.socket.send(JSON.stringify({ type: "error", error: reason }));
          entry.socket.close(4001, reason);
        }
      }
    },
  };
}

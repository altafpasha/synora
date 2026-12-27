import { AiLocalExecutionError, AiLocalExecutor } from "./executor.ts";
import {
  checkLocalExecutorPermission,
  isAiWriteOperation,
  type AiExecutorPolicy,
} from "./permissions.ts";
import {
  sendAiCommandAck,
  sendAiCommandFailure,
  sendAiCommandStarted,
  sendAiCommandSuccess,
} from "./result-handler.ts";

export interface IncomingAiCommand {
  id: string;
  vaultId: string;
  operation: string;
  payload: Record<string, unknown>;
  idempotencyKey?: string;
  createdAt?: string;
  expiresAt?: string;
}

export interface AiCommandHandlerOptions {
  executor: AiLocalExecutor;
  getVaultId: () => string;
  getPolicy: () => AiExecutorPolicy;
  isE2eeLocked: () => boolean;
  sendWs: (payload: Record<string, unknown>) => boolean;
  reportResultHttp?: (commandId: string, body: Record<string, unknown>) => Promise<void>;
  confirmWrite?: (req: {
    operation: string;
    path: string;
    contentLength: number;
    expiresAt?: string;
    signal?: AbortSignal;
  }) => Promise<boolean>;
  now?: () => number;
  onActivity?: () => void;
}

const MAX_RECENT_KEYS = 200;

/**
 * Handles inbound `ai_command_available` & `ai_command_cancelled` WS events,
 * enforces local permissions, deduplicates, and reports results back to Synora server.
 */
export class AiCommandHandler {
  private readonly options: AiCommandHandlerOptions;
  private readonly seenCommandIds = new Set<string>();
  private readonly cancelledCommandIds = new Set<string>();
  private readonly inFlightCommandIds = new Set<string>();
  private readonly activeApprovalControllers = new Map<string, AbortController>();

  constructor(options: AiCommandHandlerOptions) {
    this.options = options;
  }

  getPendingCount(): number {
    return this.inFlightCommandIds.size;
  }

  handleCancel(commandId: string): void {
    if (!commandId) return;
    this.cancelledCommandIds.add(commandId);
    this.inFlightCommandIds.delete(commandId);
    const controller = this.activeApprovalControllers.get(commandId);
    if (controller) {
      controller.abort();
      this.activeApprovalControllers.delete(commandId);
    }
    this.options.onActivity?.();
  }

  private async emitResult(
    wsSent: boolean,
    commandId: string,
    httpBody: Record<string, unknown>,
  ): Promise<void> {
    if (wsSent || !this.options.reportResultHttp) return;
    try {
      await this.options.reportResultHttp(commandId, httpBody);
    } catch {
      // Ignore fallback transport errors; server enforces command expiration.
    }
  }

  async handleCommand(command: IncomingAiCommand): Promise<void> {
    if (!command || typeof command.id !== "string" || !command.id) return;
    const nowMs = (this.options.now ?? (() => Date.now()))();

    if (command.vaultId !== this.options.getVaultId()) {
      const sent = sendAiCommandFailure(
        this.options.sendWs,
        command.id,
        "vault_mismatch",
        "Command vaultId does not match the active local vault.",
      );
      await this.emitResult(sent, command.id, {
        status: "failed",
        errorCode: "vault_mismatch",
        errorMessage: "Command vaultId does not match the active local vault.",
      });
      return;
    }

    if (command.expiresAt && nowMs >= Date.parse(command.expiresAt)) {
      const sent = sendAiCommandFailure(
        this.options.sendWs,
        command.id,
        "expired",
        "AI command expired before local execution.",
      );
      await this.emitResult(sent, command.id, {
        status: "failed",
        errorCode: "expired",
        errorMessage: "AI command expired before local execution.",
      });
      return;
    }

    if (this.seenCommandIds.has(command.id)) {
      return;
    }
    this.rememberCommandId(command.id);

    sendAiCommandAck(this.options.sendWs, command.id);

    const perm = checkLocalExecutorPermission(
      command.operation,
      this.options.getPolicy(),
      this.options.isE2eeLocked(),
    );
    if (!perm.ok) {
      const sent = sendAiCommandFailure(this.options.sendWs, command.id, perm.code, perm.message);
      await this.emitResult(sent, command.id, {
        status: "failed",
        errorCode: perm.code,
        errorMessage: perm.message,
      });
      return;
    }

    if (this.cancelledCommandIds.has(command.id)) {
      return;
    }

    this.inFlightCommandIds.add(command.id);
    this.options.onActivity?.();
    const startedSent = sendAiCommandStarted(this.options.sendWs, command.id);
    await this.emitResult(startedSent, command.id, { status: "started" });

    try {
      if (
        isAiWriteOperation(command.operation) &&
        this.options.getPolicy().aiRequireWriteApprovalModal &&
        this.options.confirmWrite
      ) {
        const targetPath = typeof command.payload?.path === "string" ? command.payload.path : "";
        const contentLen =
          typeof command.payload?.content === "string" ? command.payload.content.length : 0;
        const controller = new AbortController();
        this.activeApprovalControllers.set(command.id, controller);
        let approved = false;
        try {
          approved = await this.options.confirmWrite({
            operation: command.operation,
            path: targetPath,
            contentLength: contentLen,
            expiresAt: command.expiresAt,
            signal: controller.signal,
          });
        } finally {
          this.activeApprovalControllers.delete(command.id);
        }
        const postApprovalNow = (this.options.now ?? (() => Date.now()))();
        if (command.expiresAt && postApprovalNow >= Date.parse(command.expiresAt)) {
          const msg = "AI write command expired before approval was completed.";
          const sent = sendAiCommandFailure(this.options.sendWs, command.id, "expired", msg);
          await this.emitResult(sent, command.id, {
            status: "failed",
            errorCode: "expired",
            errorMessage: msg,
          });
          return;
        }
        if (!approved || this.cancelledCommandIds.has(command.id)) {
          const msg = "Write command was rejected or cancelled on the Obsidian device.";
          const sent = sendAiCommandFailure(this.options.sendWs, command.id, "user_rejected", msg);
          await this.emitResult(sent, command.id, {
            status: "failed",
            errorCode: "user_rejected",
            errorMessage: msg,
          });
          return;
        }
      }

      if (this.cancelledCommandIds.has(command.id)) {
        return;
      }

      const result = await this.options.executor.execute(
        command.operation,
        command.payload ?? {},
      );
      if (this.cancelledCommandIds.has(command.id)) {
        return;
      }
      const sent = sendAiCommandSuccess(this.options.sendWs, command.id, result);
      await this.emitResult(sent, command.id, { status: "completed", result });
    } catch (error) {
      if (this.cancelledCommandIds.has(command.id)) {
        return;
      }
      if (error instanceof AiLocalExecutionError) {
        const sent = sendAiCommandFailure(
          this.options.sendWs,
          command.id,
          error.code,
          error.message,
        );
        await this.emitResult(sent, command.id, {
          status: "failed",
          errorCode: error.code,
          errorMessage: error.message,
        });
      } else {
        const message =
          error instanceof Error ? error.message : "Local vault execution failed.";
        const sent = sendAiCommandFailure(
          this.options.sendWs,
          command.id,
          "execution_failed",
          message,
        );
        await this.emitResult(sent, command.id, {
          status: "failed",
          errorCode: "execution_failed",
          errorMessage: message,
        });
      }
    } finally {
      this.inFlightCommandIds.delete(command.id);
      this.options.onActivity?.();
    }
  }

  private rememberCommandId(id: string): void {
    this.seenCommandIds.add(id);
    if (this.seenCommandIds.size > MAX_RECENT_KEYS) {
      const oldest = this.seenCommandIds.values().next().value;
      if (oldest) this.seenCommandIds.delete(oldest);
    }
  }
}

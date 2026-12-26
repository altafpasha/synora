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
  confirmWrite?: (req: { operation: string; path: string; contentLength: number }) => Promise<boolean>;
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
    this.options.onActivity?.();
  }

  async handleCommand(command: IncomingAiCommand): Promise<void> {
    if (!command || typeof command.id !== "string" || !command.id) return;
    const nowMs = (this.options.now ?? (() => Date.now()))();

    if (command.vaultId !== this.options.getVaultId()) {
      sendAiCommandFailure(
        this.options.sendWs,
        command.id,
        "vault_mismatch",
        "Command vaultId does not match the active local vault.",
      );
      return;
    }

    if (command.expiresAt && nowMs >= Date.parse(command.expiresAt)) {
      sendAiCommandFailure(
        this.options.sendWs,
        command.id,
        "expired",
        "AI command expired before local execution.",
      );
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
      sendAiCommandFailure(this.options.sendWs, command.id, perm.code, perm.message);
      return;
    }

    if (
      isAiWriteOperation(command.operation) &&
      this.options.getPolicy().aiRequireWriteApprovalModal &&
      this.options.confirmWrite
    ) {
      const targetPath = typeof command.payload?.path === "string" ? command.payload.path : "";
      const contentLen =
        typeof command.payload?.content === "string" ? command.payload.content.length : 0;
      const approved = await this.options.confirmWrite({
        operation: command.operation,
        path: targetPath,
        contentLength: contentLen,
      });
      if (!approved || this.cancelledCommandIds.has(command.id)) {
        sendAiCommandFailure(
          this.options.sendWs,
          command.id,
          "user_rejected",
          "Write command was rejected or cancelled on the Obsidian device.",
        );
        return;
      }
    }

    if (this.cancelledCommandIds.has(command.id)) {
      return;
    }

    this.inFlightCommandIds.add(command.id);
    this.options.onActivity?.();
    sendAiCommandStarted(this.options.sendWs, command.id);

    try {
      const result = await this.options.executor.execute(
        command.operation,
        command.payload ?? {},
      );
      if (this.cancelledCommandIds.has(command.id)) {
        return;
      }
      sendAiCommandSuccess(this.options.sendWs, command.id, result);
    } catch (error) {
      if (this.cancelledCommandIds.has(command.id)) {
        return;
      }
      if (error instanceof AiLocalExecutionError) {
        sendAiCommandFailure(this.options.sendWs, command.id, error.code, error.message);
      } else {
        const message =
          error instanceof Error ? error.message : "Local vault execution failed.";
        sendAiCommandFailure(this.options.sendWs, command.id, "execution_failed", message);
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

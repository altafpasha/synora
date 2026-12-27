import { App, ButtonComponent, Modal, Notice } from "obsidian";

export interface WriteApprovalRequest {
  operation: string;
  path: string;
  contentLength: number;
  expiresAt?: string;
  signal?: AbortSignal;
  onAlwaysAllow?: () => Promise<void> | void;
}

/**
 * Interactive confirmation modal shown when the user enables explicit local
 * write-command confirmation before allowing an AI write to touch the vault.
 */
export class AiWriteApprovalModal extends Modal {
  private readonly request: WriteApprovalRequest;
  private readonly resolveDecision: (approved: boolean) => void;
  private resolved = false;

  constructor(
    app: App,
    request: WriteApprovalRequest,
    resolveDecision: (approved: boolean) => void,
  ) {
    super(app);
    this.request = request;
    this.resolveDecision = resolveDecision;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("h2", { text: "Approve AI Note Modification" });
    contentEl.createEl("p", {
      text: "An authorized AI assistant is requesting to modify a note in your local Obsidian vault.",
    });

    const box = contentEl.createDiv({ cls: "synora-modal-box" });
    box.createDiv({ text: `Operation: ${this.request.operation}` });
    box.createDiv({ text: `Target path: ${this.request.path}` });
    box.createDiv({ text: `Payload size: ${this.request.contentLength} characters` });
    contentEl.createEl("p", {
      text: "Tip: Disable 'Confirm AI note writes with prompt' in Synora → AI Connections for hands-free multi-note writes.",
      cls: "synora-setting-note",
    });

    const actions = contentEl.createDiv({ cls: "synora-modal-actions" });
    new ButtonComponent(actions)
      .setButtonText("Reject")
      .onClick(() => {
        this.finish(false);
      });
    new ButtonComponent(actions)
      .setButtonText("Approve write")
      .setCta()
      .onClick(() => {
        this.finish(true);
      });
    if (this.request.onAlwaysAllow) {
      const alwaysBtn = new ButtonComponent(actions).setButtonText("Always allow");
      alwaysBtn.onClick(async () => {
        alwaysBtn.setDisabled(true);
        alwaysBtn.setButtonText("Saving...");
        try {
          await this.request.onAlwaysAllow?.();
          new Notice("AI note writes set to Always allow (re-enable prompts in Synora → AI Connections).");
        } catch {
          // Proceed with current approval even if persisting preference fails.
        }
        this.finish(true);
      });
    }
  }

  private finish(approved: boolean): void {
    if (this.resolved) return;
    this.resolved = true;
    this.resolveDecision(approved);
    this.close();
  }

  onClose(): void {
    if (!this.resolved) {
      this.resolved = true;
      this.resolveDecision(false);
    }
    this.contentEl.empty();
  }
}

export function promptAiWriteApproval(
  app: App,
  request: WriteApprovalRequest,
): Promise<boolean> {
  if (request.signal?.aborted) {
    return Promise.resolve(false);
  }
  return new Promise((resolve) => {
    let settled = false;
    let expiryTimer: number | null = null;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      if (expiryTimer !== null) window.clearTimeout(expiryTimer);
      modal.close();
      resolve(false);
    };
    const modal = new AiWriteApprovalModal(app, request, (approved) => {
      if (settled) return;
      settled = true;
      if (expiryTimer !== null) window.clearTimeout(expiryTimer);
      request.signal?.removeEventListener("abort", onAbort);
      resolve(approved);
    });
    if (request.signal) {
      request.signal.addEventListener("abort", onAbort, { once: true });
    }
    if (request.expiresAt) {
      const remainingMs = Date.parse(request.expiresAt) - Date.now();
      if (remainingMs <= 0) {
        onAbort();
        return;
      }
      expiryTimer = window.setTimeout(onAbort, remainingMs);
    }
    modal.open();
  });
}

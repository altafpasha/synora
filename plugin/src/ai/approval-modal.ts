import { App, ButtonComponent, Modal } from "obsidian";

export interface WriteApprovalRequest {
  operation: string;
  path: string;
  contentLength: number;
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
  return new Promise((resolve) => {
    new AiWriteApprovalModal(app, request, resolve).open();
  });
}

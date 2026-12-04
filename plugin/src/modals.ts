import { App, Modal, Notice, Setting, TFile } from "obsidian";
import type SynoraPlugin from "./main";
import { isPairingExpired, normalizeAndValidateServerUrl } from "./pairing";
import { renderPairingCard } from "./pairing-view";

export interface ConfirmActionOptions {
  title: string;
  message: string;
  confirmText: string;
  isDanger?: boolean;
  onConfirm: () => Promise<void> | void;
}

/**
 * Simple confirmation modal for destructive actions (e.g., revoking a device).
 */
export class ConfirmActionModal extends Modal {
  private readonly options: ConfirmActionOptions;

  constructor(app: App, options: ConfirmActionOptions) {
    super(app);
    this.options = options;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: this.options.title });
    contentEl.createEl("p", { text: this.options.message });

    new Setting(contentEl)
      .addButton((btn) => btn.setButtonText("Cancel").onClick(() => this.close()))
      .addButton((btn) => {
        btn.setButtonText(this.options.confirmText);
        if (this.options.isDanger) {
          btn.setWarning();
        } else {
          btn.setCta();
        }
        btn.onClick(async () => {
          btn.setDisabled(true);
          try {
            await this.options.onConfirm();
            this.close();
          } finally {
            btn.setDisabled(false);
          }
        });
      });
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

/**
 * Modal opened from the command palette to quickly show a pairing QR code.
 */
export class PairDeviceModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private cleanupTimer: (() => void) | null = null;

  constructor(app: App, plugin: SynoraPlugin) {
    super(app);
    this.plugin = plugin;
  }

  async onOpen(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: "Pair another device" });

    if (!this.plugin.isConnected()) {
      contentEl.createEl("p", {
        text: "Connect this vault to a Synora server in Settings → Synora first.",
      });
      return;
    }

    const statusEl = contentEl.createEl("p", {
      text: "Generating a short-lived pairing code...",
      cls: "synora-setting-note",
    });
    const qrContainer = contentEl.createDiv();

    try {
      const pairing = await this.plugin.startPairingSession();
      statusEl.remove();
      this.cleanupTimer = renderPairingCard(qrContainer, this.plugin.settings.serverUrl, pairing);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Could not generate pairing code.";
      statusEl.setText(message);
      statusEl.addClass("synora-text-error");
    }
  }

  onClose(): void {
    this.cleanupTimer?.();
    this.cleanupTimer = null;
    this.contentEl.empty();
  }
}

export interface IncomingPairingPrompt {
  serverUrl: string;
  pairingCode: string;
  expiresAt?: string;
  vaultName?: string;
}

/**
 * Confirmation modal shown when an `obsidian://synora-pair` QR URI opens Obsidian.
 */
export class PairingConfirmModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private readonly incoming: IncomingPairingPrompt;

  constructor(app: App, plugin: SynoraPlugin, incoming: IncomingPairingPrompt) {
    super(app);
    this.plugin = plugin;
    this.incoming = incoming;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: "Pair with Synora vault" });

    const urlCheck = normalizeAndValidateServerUrl(this.incoming.serverUrl);
    if (!urlCheck.ok) {
      contentEl.createEl("p", { text: urlCheck.error, cls: "synora-text-error" });
      new Setting(contentEl).addButton((btn) =>
        btn.setButtonText("Close").onClick(() => this.close()),
      );
      return;
    }

    if (isPairingExpired(this.incoming.expiresAt)) {
      contentEl.createEl("p", {
        text: "This QR pairing code has already expired. Generate a fresh code on your other device.",
        cls: "synora-text-error",
      });
      new Setting(contentEl).addButton((btn) =>
        btn.setButtonText("Close").onClick(() => this.close()),
      );
      return;
    }

    const vaultLabel = this.incoming.vaultName || "Synora vault";
    contentEl.createEl("p", {
      text: `Connect this Obsidian device to "${vaultLabel}" at ${urlCheck.url}?`,
    });

    if (this.plugin.isConnected()) {
      contentEl.createEl("p", {
        text: `Warning: This device is currently connected to "${this.plugin.settings.vaultName}". Pairing will replace this local connection.`,
        cls: "synora-text-warning",
      });
    }

    let deviceName = this.plugin.getDefaultDeviceName();

    new Setting(contentEl)
      .setName("This device name")
      .addText((text) =>
        text.setValue(deviceName).onChange((value) => {
          deviceName = value.trim();
        }),
      );

    new Setting(contentEl)
      .addButton((btn) => btn.setButtonText("Cancel").onClick(() => this.close()))
      .addButton((btn) =>
        btn
          .setButtonText("Pair this device")
          .setCta()
          .onClick(async () => {
            if (!deviceName) {
              new Notice("Enter a device name.");
              return;
            }
            btn.setButtonText("Pairing...");
            btn.setDisabled(true);
            try {
              await this.plugin.completePairingFlow({
                serverUrl: urlCheck.url,
                pairingCode: this.incoming.pairingCode,
                deviceName,
              });
              this.close();
            } finally {
              btn.setButtonText("Pair this device");
              btn.setDisabled(false);
            }
          }),
      );
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

/**
 * Modal for entering the Vault Encryption Passphrase on a newly paired device.
 */
export class PassphraseUnlockModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private readonly onUnlocked?: () => void;

  constructor(app: App, plugin: SynoraPlugin, onUnlocked?: () => void) {
    super(app);
    this.plugin = plugin;
    this.onUnlocked = onUnlocked;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: "Unlock end-to-end encryption" });
    contentEl.createEl("p", {
      text: `Vault "${this.plugin.settings.vaultName}" uses end-to-end encryption. Enter your vault passphrase to unlock syncing on this device.`,
      cls: "synora-setting-note",
    });

    let passphrase = "";

    new Setting(contentEl)
      .setName("Vault passphrase")
      .addText((text) => {
        text.inputEl.type = "password";
        text.setPlaceholder("Enter vault passphrase").onChange((value) => {
          passphrase = value;
        });
      });

    new Setting(contentEl)
      .addButton((btn) => btn.setButtonText("Later").onClick(() => this.close()))
      .addButton((btn) =>
        btn
          .setButtonText("Unlock")
          .setCta()
          .onClick(async () => {
            if (!passphrase) {
              new Notice("Enter your vault passphrase.");
              return;
            }
            btn.setButtonText("Unlocking...");
            btn.setDisabled(true);
            try {
              const ok = await this.plugin.unlockE2ee(passphrase);
              if (ok) {
                passphrase = "";
                this.onUnlocked?.();
                this.close();
              }
            } finally {
              btn.setButtonText("Unlock");
              btn.setDisabled(false);
            }
          }),
      );
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

/**
 * Modal allowing users to review, open, restore, or discard conflict copies safely.
 */
export class ConflictRecoveryModal extends Modal {
  private readonly plugin: SynoraPlugin;

  constructor(app: App, plugin: SynoraPlugin) {
    super(app);
    this.plugin = plugin;
  }

  onOpen(): void {
    this.render();
  }

  private render(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: "Sync conflict recovery" });

    const conflicts = this.plugin.findConflictFiles();
    if (conflicts.length === 0) {
      contentEl.createEl("p", {
        text: "No conflict copies found in this vault.",
        cls: "synora-setting-note",
      });
      new Setting(contentEl).addButton((btn) =>
        btn.setButtonText("Close").onClick(() => this.close()),
      );
      return;
    }

    contentEl.createEl("p", {
      text: "Synora saved these conflict copies instead of overwriting your notes. Review them, restore a copy as the main note, or discard duplicates.",
      cls: "synora-setting-note",
    });

    for (const conflictFile of conflicts) {
      const originalPath = inferOriginalPath(conflictFile.path);
      const setting = new Setting(contentEl)
        .setName(conflictFile.path)
        .setDesc(originalPath ? `Original note: ${originalPath}` : "Conflict copy");

      setting.addButton((btn) =>
        btn.setButtonText("Open").onClick(async () => {
          const leaf = this.app.workspace.getLeaf(false);
          await leaf.openFile(conflictFile);
          this.close();
        }),
      );

      if (originalPath) {
        setting.addButton((btn) =>
          btn
            .setButtonText("Use this copy")
            .setCta()
            .onClick(async () => {
              await this.promoteConflictCopy(conflictFile, originalPath);
              this.render();
            }),
        );
      }

      setting.addButton((btn) =>
        btn
          .setButtonText("Discard")
          .setWarning()
          .onClick(async () => {
            await this.app.fileManager.trashFile(conflictFile);
            new Notice(`Moved ${conflictFile.name} to trash.`);
            this.render();
          }),
      );
    }
  }

  private async promoteConflictCopy(conflictFile: TFile, originalPath: string): Promise<void> {
    const bytes = await this.app.vault.readBinary(conflictFile);
    const existingOriginal = this.app.vault.getAbstractFileByPath(originalPath);
    if (existingOriginal instanceof TFile) {
      await this.app.vault.modifyBinary(existingOriginal, bytes);
    } else {
      await this.app.vault.createBinary(originalPath, bytes);
    }
    await this.app.fileManager.trashFile(conflictFile);
    new Notice(`Restored ${originalPath} from conflict copy.`);
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

function inferOriginalPath(conflictPath: string): string | null {
  const match = conflictPath.match(/^(.*)\.conflict-\d{8}-\d{6}-[a-z0-9-]+(?:-\d+)?(\.[^./]+)?$/);
  if (!match) return null;
  return `${match[1]}${match[2] ?? ""}`;
}

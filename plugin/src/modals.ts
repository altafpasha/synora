import { App, ButtonComponent, Modal, Notice, Setting, TFile, TextComponent } from "obsidian";
import type SynoraPlugin from "./main";
import { isPairingExpired, normalizeAndValidateServerUrl, parsePairingInput } from "./pairing";
import { renderPairingCard } from "./pairing-view";
import { formatFingerprintCode } from "./sync/crypto";
import { decodeQrFromImageFile, decodeQrFromVideoFrame } from "./qr-scanner";

/**
 * Create a password input paired with an accessible Show / Hide toggle button.
 */
export function createPasswordInputWithToggle(
  container: HTMLElement,
  options: {
    id?: string;
    placeholder?: string;
    ariaDescribedBy?: string;
    onChange: (value: string) => void;
    onSubmit?: () => void;
  },
): { inputEl: HTMLInputElement; toggleBtn: ButtonComponent; setDisabled: (disabled: boolean) => void } {
  const row = container.createDiv({ cls: "synora-password-row" });
  const inputWrap = row.createDiv({ cls: "synora-input-wrap synora-input-wrap--grow" });
  const field = new TextComponent(inputWrap);
  field.inputEl.type = "password";
  field.inputEl.autocomplete = "off";
  field.inputEl.spellcheck = false;
  field.inputEl.addClass("synora-input");
  if (options.id) field.inputEl.id = options.id;
  if (options.ariaDescribedBy) field.inputEl.setAttr("aria-describedby", options.ariaDescribedBy);
  if (options.placeholder) field.setPlaceholder(options.placeholder);
  field.onChange(options.onChange);

  if (options.onSubmit) {
    field.inputEl.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key === "Enter") {
        event.preventDefault();
        options.onSubmit?.();
      }
    });
  }

  let visible = false;
  const toggleWrap = row.createDiv({ cls: "synora-password-toggle-wrap" });
  const toggleBtn = new ButtonComponent(toggleWrap)
    .setButtonText("Show")
    .setTooltip("Show or hide passphrase")
    .onClick(() => {
      visible = !visible;
      field.inputEl.type = visible ? "text" : "password";
      toggleBtn.setButtonText(visible ? "Hide" : "Show");
      toggleBtn.buttonEl.setAttr("aria-pressed", visible ? "true" : "false");
    });
  toggleBtn.buttonEl.type = "button";
  toggleBtn.buttonEl.addClass("synora-password-toggle-btn");
  toggleBtn.buttonEl.setAttr("aria-pressed", "false");

  return {
    inputEl: field.inputEl,
    toggleBtn,
    setDisabled: (disabled: boolean) => {
      field.setDisabled(disabled);
      toggleBtn.setDisabled(disabled);
    },
  };
}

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
 * Modal opened from the command palette to display and regenerate a pairing QR code.
 */
export class PairDeviceModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private cleanupTimer: (() => void) | null = null;

  constructor(app: App, plugin: SynoraPlugin) {
    super(app);
    this.plugin = plugin;
  }

  async onOpen(): Promise<void> {
    await this.renderPairing();
  }

  private async renderPairing(): Promise<void> {
    this.cleanupTimer?.();
    this.cleanupTimer = null;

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
      text: "Generating a short-lived 5-minute pairing QR code...",
      cls: "synora-setting-note",
    });
    const qrContainer = contentEl.createDiv();

    try {
      const pairing = await this.plugin.startPairingSession();
      statusEl.remove();
      this.cleanupTimer = renderPairingCard(qrContainer, {
        serverUrl: this.plugin.settings.serverUrl,
        pairing,
        deviceName: this.plugin.settings.deviceName || this.plugin.getDefaultDeviceName(),
        onRegenerate: () => this.plugin.startPairingSession(),
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : "Could not generate pairing code.";
      statusEl.setText(message);
      statusEl.addClass("synora-text-error");
      new Notice(message);
      new Setting(contentEl).addButton((btn) =>
        btn
          .setButtonText("Try again")
          .setCta()
          .onClick(() => void this.renderPairing()),
      );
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
 * Confirmation modal shown when an `obsidian://synora-pair` QR URI opens Obsidian
 * or when scanning via the command palette. Validates E2EE state and unlocks locally
 * before completing pairing.
 */
export class PairingConfirmModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private readonly incoming: IncomingPairingPrompt;
  private readonly onComplete?: () => void;

  constructor(
    app: App,
    plugin: SynoraPlugin,
    incoming: IncomingPairingPrompt,
    onComplete?: () => void,
  ) {
    super(app);
    this.plugin = plugin;
    this.incoming = incoming;
    this.onComplete = onComplete;
  }

  async onOpen(): Promise<void> {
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

    const loadingEl = contentEl.createEl("p", {
      text: "Checking pairing code with server...",
      cls: "synora-setting-note",
    });

    let vaultName = this.incoming.vaultName || "Synora vault";
    let e2eeEnabled = false;
    let e2eeVersion = 0;

    try {
      const check = await this.plugin.inspectPairingSession(urlCheck.url, this.incoming.pairingCode);
      vaultName = check.vault.name || vaultName;
      e2eeEnabled = Boolean(check.vault.e2ee?.enabled);
      e2eeVersion = check.vault.e2ee?.version ?? 1;
      loadingEl.remove();
    } catch (error) {
      const message = error instanceof Error ? error.message : "Could not validate pairing code.";
      loadingEl.setText(message);
      loadingEl.addClass("synora-text-error");
      new Setting(contentEl).addButton((btn) =>
        btn.setButtonText("Close").onClick(() => this.close()),
      );
      return;
    }

    contentEl.createEl("p", {
      text: `Connect this Obsidian device to "${vaultName}" at ${urlCheck.url}?`,
    });

    if (this.plugin.isConnected()) {
      contentEl.createEl("p", {
        text: `Warning: This device is currently connected to "${this.plugin.settings.vaultName}". Pairing will replace this local connection.`,
        cls: "synora-text-warning",
      });
    }

    let deviceName = this.plugin.getDefaultDeviceName();
    let passphrase = "";

    new Setting(contentEl)
      .setName("This device name")
      .addText((text) =>
        text.setValue(deviceName).onChange((value) => {
          deviceName = value.trim();
        }),
      );

    const errorEl = contentEl.createDiv({ cls: "synora-inline-error" });
    errorEl.setAttr("role", "alert");
    errorEl.hidden = true;

    let passphraseControl: ReturnType<typeof createPasswordInputWithToggle> | null = null;

    if (e2eeEnabled) {
      const e2eeBox = contentEl.createDiv({ cls: "synora-e2ee-unlock-panel" });
      e2eeBox.createDiv({
        text:
          e2eeVersion === 2
            ? "End-to-end encryption enabled (Quantum-Safe v2)"
            : "End-to-end encryption enabled (v1)",
        cls: "synora-e2ee-badge",
      });
      e2eeBox.createEl("p", {
        text: "Enter the same vault encryption passphrase (or SYNR-... recovery key) configured when this vault was created. Your passphrase is verified locally and never sent to the server.",
        cls: "synora-field-desc",
      });

      const label = e2eeBox.createEl("label", {
        text: "Vault encryption passphrase",
        cls: "synora-field-label",
      });
      label.setAttr("for", "synora-modal-passphrase");
      passphraseControl = createPasswordInputWithToggle(e2eeBox, {
        id: "synora-modal-passphrase",
        placeholder: e2eeVersion === 2 ? "Vault passphrase or SYNR-... recovery key" : "Enter vault passphrase",
        onChange: (value) => {
          passphrase = value;
          errorEl.hidden = true;
        },
        onSubmit: () => {
          void submit(false);
        },
      });
    }

    const actions = new Setting(contentEl);
    actions.addButton((btn) => btn.setButtonText("Cancel").onClick(() => this.close()));

    const submit = async (allowTrustedApprovalPending: boolean) => {
      errorEl.hidden = true;
      if (!deviceName) {
        errorEl.setText("Enter a device name.");
        errorEl.hidden = false;
        return;
      }
      if (e2eeEnabled && !allowTrustedApprovalPending && !passphrase.trim()) {
        errorEl.setText("Enter your vault encryption passphrase.");
        errorEl.hidden = false;
        passphraseControl?.inputEl.focus();
        return;
      }

      pairBtn.setButtonText("Pairing...");
      pairBtn.setDisabled(true);
      passphraseControl?.setDisabled(true);
      try {
        const outcome = await this.plugin.completePairingFlow({
          serverUrl: urlCheck.url,
          pairingCode: this.incoming.pairingCode,
          deviceName,
          passphrase: allowTrustedApprovalPending ? undefined : passphrase || undefined,
          allowTrustedApprovalPending,
        });
        if (outcome.status === "connected") {
          passphrase = "";
          this.onComplete?.();
          this.close();
          return;
        }
        if (outcome.status === "pending_approval") {
          this.onComplete?.();
          this.close();
          new PqcDeviceUnlockModal(this.app, this.plugin, this.onComplete).open();
          return;
        }
        if (outcome.status === "invalid_passphrase" || outcome.status === "failed") {
          errorEl.setText(outcome.error);
          errorEl.hidden = false;
        }
      } finally {
        pairBtn.setButtonText("Pair this device");
        pairBtn.setDisabled(false);
        passphraseControl?.setDisabled(false);
      }
    };

    if (e2eeEnabled && e2eeVersion === 2) {
      actions.addButton((btn) =>
        btn
          .setButtonText("Approve from trusted device")
          .onClick(() => void submit(true)),
      );
    }

    let pairBtn!: ButtonComponent;
    actions.addButton((btn) => {
      pairBtn = btn;
      btn
        .setButtonText("Pair this device")
        .setCta()
        .onClick(() => void submit(false));
    });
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
      text: `Vault "${this.plugin.settings.vaultName}" uses end-to-end encryption. Enter the same vault passphrase used on your first device to unlock syncing. Your passphrase never leaves this device.`,
      cls: "synora-setting-note",
    });

    let passphrase = "";
    const errorEl = contentEl.createDiv({ cls: "synora-inline-error" });
    errorEl.setAttr("role", "alert");
    errorEl.hidden = true;

    const fieldGroup = contentEl.createDiv({ cls: "synora-field-group" });
    const label = fieldGroup.createEl("label", {
      text: "Vault encryption passphrase",
      cls: "synora-field-label",
    });
    label.setAttr("for", "synora-unlock-passphrase");

    const doUnlock = async (btn?: ButtonComponent) => {
      errorEl.hidden = true;
      if (!passphrase) {
        errorEl.setText("Enter your vault passphrase.");
        errorEl.hidden = false;
        return;
      }
      btn?.setButtonText("Unlocking...");
      btn?.setDisabled(true);
      passControl.setDisabled(true);
      try {
        const ok = await this.plugin.unlockE2ee(passphrase);
        if (ok) {
          passphrase = "";
          this.onUnlocked?.();
          this.close();
        } else {
          errorEl.setText("Incorrect vault encryption passphrase. Please try again.");
          errorEl.hidden = false;
        }
      } finally {
        btn?.setButtonText("Unlock");
        btn?.setDisabled(false);
        passControl.setDisabled(false);
      }
    };

    const passControl = createPasswordInputWithToggle(fieldGroup, {
      id: "synora-unlock-passphrase",
      placeholder: "Enter vault passphrase",
      onChange: (value) => {
        passphrase = value;
        errorEl.hidden = true;
      },
      onSubmit: () => void doUnlock(unlockBtn),
    });

    let unlockBtn!: ButtonComponent;
    new Setting(contentEl)
      .addButton((btn) => btn.setButtonText("Later").onClick(() => this.close()))
      .addButton((btn) => {
        unlockBtn = btn;
        btn
          .setButtonText("Unlock")
          .setCta()
          .onClick(() => void doUnlock(btn));
      });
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

/**
 * In-app QR scanner modal supporting live camera video (getUserMedia),
 * photo/screenshot upload (<input type="file" capture="environment">),
 * and manual pairing link/code fallback.
 */
export class QrScanModal extends Modal {
  private readonly onScanned: (rawPayload: string) => void;
  private stream: MediaStream | null = null;
  private scanTimer: number | null = null;
  private closed = false;

  constructor(app: App, onScanned: (rawPayload: string) => void) {
    super(app);
    this.onScanned = onScanned;
  }

  async onOpen(): Promise<void> {
    this.closed = false;
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: "Scan Synora pairing QR code" });

    const statusEl = contentEl.createEl("p", {
      text: "Starting camera...",
      cls: "synora-setting-note",
    });

    const videoEl = contentEl.createEl("video", { cls: "synora-qr-video" });
    videoEl.setAttribute("playsinline", "true");
    videoEl.muted = true;

    const canvas = createEl("canvas");

    const handleSelectedFile = async (input: HTMLInputElement) => {
      const file = input.files?.[0];
      input.value = "";
      if (!file) return;
      statusEl.setText("Decoding QR code from image...");
      statusEl.removeClass("synora-text-error");
      try {
        const decoded = await decodeQrFromImageFile(file);
        if (!decoded) {
          const msg = "No QR code detected in that image. Try cropping closer or pasting the pairing link.";
          statusEl.setText(msg);
          statusEl.addClass("synora-text-error");
          new Notice(msg);
          return;
        }
        const parsed = parsePairingInput(decoded);
        if (!parsed) {
          const msg = "Scanned QR code is not a valid Synora pairing payload.";
          statusEl.setText(msg);
          statusEl.addClass("synora-text-error");
          new Notice(msg);
          return;
        }
        this.stopCamera();
        this.onScanned(decoded);
        this.close();
      } catch {
        const msg = "Could not read QR code from that image.";
        statusEl.setText(msg);
        statusEl.addClass("synora-text-error");
        new Notice(msg);
      }
    };

    const uploadCard = contentEl.createDiv({ cls: "synora-summary-card" });
    uploadCard.createDiv({
      text: "Upload QR image / screenshot or use camera",
      cls: "synora-summary-title",
    });
    uploadCard.createEl("p", {
      text: "If Obsidian Mobile blocks live camera access, choose a QR screenshot/image from your device, take a photo with your camera app, or scan the QR with your phone's Camera app / Google Lens.",
      cls: "synora-field-desc",
    });

    const uploadActions = uploadCard.createDiv({ cls: "synora-pairing-actions" });

    // Direct user-tapped <label> + transparent <input type="file"> (no display:none, no programmatic .click())
    const chooseLabel = uploadActions.createEl("label", {
      cls: "mod-cta synora-file-picker-btn",
    });
    chooseLabel.createSpan({ text: "Choose QR image / screenshot" });
    const galleryInput = chooseLabel.createEl("input", {
      type: "file",
      cls: "synora-file-picker-input",
      attr: {
        accept: "image/*,.png,.jpg,.jpeg,.webp",
      },
    });
    galleryInput.addEventListener("change", () => {
      void handleSelectedFile(galleryInput);
    });

    const photoLabel = uploadActions.createEl("label", {
      cls: "synora-file-picker-btn synora-file-picker-btn--secondary",
    });
    photoLabel.createSpan({ text: "Take photo" });
    const cameraInput = photoLabel.createEl("input", {
      type: "file",
      cls: "synora-file-picker-input",
      attr: {
        accept: "image/*",
        capture: "environment",
      },
    });
    cameraInput.addEventListener("change", () => {
      void handleSelectedFile(cameraInput);
    });

    let manualPayload = "";
    new Setting(contentEl)
      .setName("Or paste pairing link / code")
      .addText((text) =>
        text
          .setPlaceholder("obsidian://synora-pair?... or XXXX-XXXX-XXXX")
          .onChange((value) => {
            manualPayload = value.trim();
          }),
      )
      .addButton((btn) =>
        btn.setButtonText("Use").onClick(() => {
          const parsed = parsePairingInput(manualPayload);
          if (!parsed) {
            new Notice("Enter a valid pairing code or obsidian://synora-pair link.");
            return;
          }
          this.stopCamera();
          this.onScanned(manualPayload);
          this.close();
        }),
      );

    new Setting(contentEl).addButton((btn) =>
      btn.setButtonText("Cancel").onClick(() => this.close()),
    );

    if (!navigator.mediaDevices?.getUserMedia) {
      videoEl.addClass("synora-hidden");
      statusEl.setText("Live camera preview is unavailable in Obsidian Mobile. Use 'Choose QR image / screenshot', scan with your phone's Camera app, or paste the link below.");
      return;
    }

    try {
      try {
        this.stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" } },
          audio: false,
        });
      } catch {
        this.stream = await navigator.mediaDevices.getUserMedia({
          video: true,
          audio: false,
        });
      }
      if (this.closed) {
        this.stopCamera();
        return;
      }

      videoEl.srcObject = this.stream;
      await videoEl.play();
      statusEl.setText("Point your camera at the Synora pairing QR code.");

      this.scanTimer = window.setInterval(() => {
        if (this.closed || videoEl.readyState < 2 || !videoEl.videoWidth || !videoEl.videoHeight) {
          return;
        }
        const decoded = decodeQrFromVideoFrame(videoEl, canvas);
        if (!decoded) return;

        const parsed = parsePairingInput(decoded);
        if (!parsed) return;

        this.stopCamera();
        this.onScanned(decoded);
        this.close();
      }, 160);
    } catch {
      videoEl.addClass("synora-hidden");
      statusEl.setText("Live camera access is blocked by the app or denied. Use 'Choose QR image / screenshot', scan with your phone's Camera app, or paste the pairing link below.");
    }
  }

  private stopCamera(): void {
    if (this.scanTimer !== null) {
      window.clearInterval(this.scanTimer);
      this.scanTimer = null;
    }
    if (this.stream) {
      for (const track of this.stream.getTracks()) {
        track.stop();
      }
      this.stream = null;
    }
  }

  onClose(): void {
    this.closed = true;
    this.stopCamera();
    this.contentEl.empty();
  }
}

/**
 * Displays a newly generated or rotated Recovery Key once for safekeeping.
 */
export class RecoveryKeyDisplayModal extends Modal {
  private readonly titleText: string;
  private readonly recoveryKey: string;
  private readonly noteText: string;

  constructor(app: App, titleText: string, recoveryKey: string, noteText?: string) {
    super(app);
    this.titleText = titleText;
    this.recoveryKey = recoveryKey;
    this.noteText =
      noteText ??
      "Save this recovery key in a password manager. It is derived locally with Argon2id and never transmitted to the server. Without it, a lost vault cannot be recovered if no other trusted device is online.";
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: this.titleText });
    contentEl.createEl("p", {
      text: this.noteText,
      cls: "synora-setting-note",
    });

    const box = contentEl.createDiv({ cls: "synora-summary-card" });
    box.createEl("code", {
      text: this.recoveryKey,
      cls: "synora-pairing-code",
    });

    new Setting(contentEl)
      .addButton((btn) =>
        btn
          .setButtonText("Copy recovery key")
          .setCta()
          .onClick(async () => {
            try {
              await navigator.clipboard.writeText(this.recoveryKey);
              new Notice("Recovery key copied to clipboard.");
            } catch {
              new Notice("Could not copy recovery key automatically. Please select and copy it manually.");
            }
          }),
      )
      .addButton((btn) =>
        btn.setButtonText("I have saved it").onClick(() => this.close()),
      );
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

/**
 * Unlock modal for Quantum-Safe Hybrid v2 vaults:
 * supports both trusted-device ML-KEM-768 + X25519 key provisioning and
 * independent Argon2id vault passphrase / recovery key unlocking.
 */
export class PqcDeviceUnlockModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private readonly onUnlocked?: () => void;
  private unsubscribeUi: (() => void) | null = null;

  constructor(app: App, plugin: SynoraPlugin, onUnlocked?: () => void) {
    super(app);
    this.plugin = plugin;
    this.onUnlocked = onUnlocked;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: "Unlock vault encryption" });
    contentEl.createEl("p", {
      text: `Vault "${this.plugin.settings.vaultName}" has end-to-end encryption enabled. Enter your vault passphrase (or SYNR-... recovery key), or approve this device from an already-connected device.`,
      cls: "synora-setting-note",
    });

    this.unsubscribeUi?.();
    this.unsubscribeUi = this.plugin.onUiStateChange(() => {
      if (!this.plugin.isE2eeLocked()) {
        this.onUnlocked?.();
        this.close();
      }
    });

    const fp = this.plugin.settings.deviceKeyPair?.publicKeys.fingerprint;
    if (fp) {
      const card = contentEl.createDiv({ cls: "synora-summary-card" });
      card.createDiv({ text: "This device verification code", cls: "synora-summary-title" });
      card.createEl("code", { text: formatFingerprintCode(fp), cls: "synora-pairing-code" });
      card.createDiv({
        text: "Confirm this code matches on your trusted device before clicking Approve & Send Key.",
        cls: "synora-setting-note",
      });
    }

    let recoverySecret = "";
    const errorEl = contentEl.createDiv({ cls: "synora-inline-error" });
    errorEl.setAttr("role", "alert");
    errorEl.hidden = true;

    const passGroup = contentEl.createDiv({ cls: "synora-field-group" });
    const passLabel = passGroup.createEl("label", {
      text: "Vault encryption passphrase or recovery key",
      cls: "synora-field-label",
    });
    passLabel.setAttr("for", "synora-pqc-unlock-passphrase");
    passGroup.createDiv({
      text: "Verified locally with Argon2id. Never transmitted to the server.",
      cls: "synora-field-desc",
    });

    const doPassphraseUnlock = async (btn?: ButtonComponent) => {
      errorEl.hidden = true;
      if (!recoverySecret.trim()) {
        errorEl.setText("Enter your vault passphrase or recovery key.");
        errorEl.hidden = false;
        return;
      }
      btn?.setButtonText("Unlocking...");
      btn?.setDisabled(true);
      passControl.setDisabled(true);
      try {
        const ok = await this.plugin.unlockPqcWithRecovery(recoverySecret);
        if (ok) {
          recoverySecret = "";
          this.onUnlocked?.();
          this.close();
        } else {
          errorEl.setText("Incorrect vault passphrase or recovery key. Please try again.");
          errorEl.hidden = false;
        }
      } finally {
        btn?.setButtonText("Unlock");
        btn?.setDisabled(false);
        passControl.setDisabled(false);
      }
    };

    const passControl = createPasswordInputWithToggle(passGroup, {
      id: "synora-pqc-unlock-passphrase",
      placeholder: "Vault passphrase or SYNR-XXXX-...",
      onChange: (val) => {
        recoverySecret = val;
        errorEl.hidden = true;
      },
      onSubmit: () => void doPassphraseUnlock(unlockBtn),
    });

    let unlockBtn!: ButtonComponent;
    new Setting(contentEl)
      .setName("Trusted device approval (ML-KEM-768 + X25519)")
      .setDesc("Fetch the sealed key envelope provisioned by an existing verified device.")
      .addButton((btn) =>
        btn
          .setButtonText("Check for key envelope")
          .onClick(async () => {
            btn.setButtonText("Checking...");
            btn.setDisabled(true);
            try {
              const ok = await this.plugin.tryUnlockFromEnvelopes(true);
              if (ok) {
                this.onUnlocked?.();
                this.close();
              }
            } finally {
              btn.setButtonText("Check for key envelope");
              btn.setDisabled(false);
            }
          }),
      );

    new Setting(contentEl)
      .addButton((btn) => btn.setButtonText("Later").onClick(() => this.close()))
      .addButton((btn) => {
        unlockBtn = btn;
        btn
          .setButtonText("Unlock with passphrase")
          .setCta()
          .onClick(() => void doPassphraseUnlock(btn));
      });
  }

  onClose(): void {
    this.unsubscribeUi?.();
    this.unsubscribeUi = null;
    this.contentEl.empty();
  }
}

/**
 * Modal for rotating Quantum-Safe vault keys (epoch + 1) or updating recovery wrapping.
 */
export class RotateVaultKeysModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private readonly onDone?: () => void;

  constructor(app: App, plugin: SynoraPlugin, onDone?: () => void) {
    super(app);
    this.plugin = plugin;
    this.onDone = onDone;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: "Rotate vault encryption keys" });
    contentEl.createEl("p", {
      text: "Generates a new epoch AES-256-GCM key, re-encapsulates the keyring for all active verified devices via ML-KEM-768 + X25519, and updates the Argon2id recovery wrap. Revoked devices will not receive the new key.",
      cls: "synora-setting-note",
    });

    let customRecovery = "";
    let usePqc = this.plugin.settings.pqcEnabled;

    new Setting(contentEl)
      .setName("Enable hybrid post-quantum key exchange")
      .setDesc("Combine ML-KEM-768 (FIPS 203) with X25519 for device key wrapping.")
      .addToggle((toggle) =>
        toggle.setValue(usePqc).onChange((v) => {
          usePqc = v;
        }),
      );

    const recGroup = contentEl.createDiv({ cls: "synora-field-group" });
    const recLabel = recGroup.createEl("label", {
      text: "New vault passphrase / recovery key (optional)",
      cls: "synora-field-label",
    });
    recLabel.setAttr("for", "synora-rotate-passphrase");
    recGroup.createDiv({
      text: "Leave blank to generate a new 140-bit SYNR-... recovery key, or enter a passphrase (8+ chars).",
      cls: "synora-field-desc",
    });

    createPasswordInputWithToggle(recGroup, {
      id: "synora-rotate-passphrase",
      placeholder: "Auto-generate new recovery key",
      onChange: (v) => {
        customRecovery = v;
      },
    });

    new Setting(contentEl)
      .addButton((btn) => btn.setButtonText("Cancel").onClick(() => this.close()))
      .addButton((btn) =>
        btn
          .setButtonText("Rotate keys now")
          .setCta()
          .onClick(async () => {
            if (customRecovery.trim() && customRecovery.trim().length < 8) {
              new Notice("Recovery passphrase must be at least 8 characters.");
              return;
            }
            btn.setButtonText("Rotating...");
            btn.setDisabled(true);
            try {
              const generated = await this.plugin.rotateVaultKeys({
                recoverySecret: customRecovery.trim() || undefined,
                pqcEnabled: usePqc,
              });
              if (generated) {
                this.onDone?.();
                this.close();
                new RecoveryKeyDisplayModal(
                  this.app,
                  "Keys rotated — save your recovery key",
                  generated,
                ).open();
              }
            } finally {
              btn.setButtonText("Rotate keys now");
              btn.setDisabled(false);
            }
          }),
      );
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

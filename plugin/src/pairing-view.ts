import { ButtonComponent, Notice } from "obsidian";
import type { PairingStartResponse } from "./api";
import { buildPairingUri, formatRemainingTime, isPairingExpired } from "./pairing";
import { downloadQrCodeImage, renderQrCodeSvg } from "./qr";

export interface RenderPairingCardOptions {
  serverUrl: string;
  pairing: PairingStartResponse;
  deviceName?: string;
  onRegenerate?: () => Promise<PairingStartResponse | null>;
}

/**
 * Render an active short-lived pairing QR code, vault/device context, countdown timer,
 * copy/download controls, and regeneration action.
 * Returns a cleanup callback to clear the countdown interval when the container unmounts.
 */
export function renderPairingCard(
  container: HTMLElement,
  options: RenderPairingCardOptions,
): () => void {
  let activeTimerId: number | null = null;

  const stopTimer = () => {
    if (activeTimerId !== null) {
      window.clearInterval(activeTimerId);
      activeTimerId = null;
    }
  };

  const renderState = (pairing: PairingStartResponse) => {
    stopTimer();
    container.empty();

    const card = container.createDiv({ cls: "synora-pairing-card" });
    const qrPayload = buildPairingUri({
      serverUrl: options.serverUrl,
      pairingCode: pairing.pairingCode,
      expiresAt: pairing.expiresAt,
      vaultName: pairing.vault.name,
    });

    // Dedicated, centered, high-contrast square QR container
    const qrFrame = card.createDiv({ cls: "synora-qr-frame" });
    const qrBox = qrFrame.createDiv({ cls: "synora-qr-box" });
    renderQrCodeSvg(qrBox, qrPayload, 248);

    const expiredOverlay = qrFrame.createDiv({ cls: "synora-qr-expired-badge" });
    expiredOverlay.setText("Expired — regenerate QR code");
    expiredOverlay.hidden = !isPairingExpired(pairing.expiresAt);

    // Metadata & action column
    const info = card.createDiv({ cls: "synora-pairing-info" });
    info.createDiv({
      text: `Vault: ${pairing.vault.name}`,
      cls: "synora-pairing-title",
    });

    if (options.deviceName) {
      info.createDiv({
        text: `Generated from device: ${options.deviceName}`,
        cls: "synora-setting-note",
      });
    }

    const codeWrap = info.createDiv({ cls: "synora-pairing-code-wrap" });
    codeWrap.createDiv({
      text: "Manual pairing code",
      cls: "synora-field-desc",
    });
    const codeEl = codeWrap.createEl("code", {
      text: pairing.pairingCode,
      cls: "synora-pairing-code",
    });
    codeEl.setAttribute("aria-label", "Pairing code");

    const expiryBox = info.createDiv({ cls: "synora-pairing-expiry" });
    const countdownEl = expiryBox.createDiv({
      cls: "synora-pairing-countdown",
    });
    countdownEl.setAttr("aria-live", "polite");

    const expiresAtDate = new Date(pairing.expiresAt);
    const expiresAtFormatted = Number.isNaN(expiresAtDate.getTime())
      ? pairing.expiresAt
      : expiresAtDate.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    expiryBox.createDiv({
      text: `Expires at ${expiresAtFormatted} (single-use, 5-minute lifetime)`,
      cls: "synora-field-desc",
    });

    info.createEl("p", {
      text: "Security: This QR code never includes permanent device tokens, setup keys, or private encryption keys.",
      cls: "synora-field-desc",
    });

    const statusBanner = info.createDiv({ cls: "synora-field-hint" });
    statusBanner.setAttr("aria-live", "polite");
    statusBanner.hidden = true;

    const actions = info.createDiv({ cls: "synora-pairing-actions" });

    new ButtonComponent(actions)
      .setButtonText("Copy code")
      .onClick(async () => {
        await copyToClipboard(pairing.pairingCode, "Pairing code copied.");
      });

    new ButtonComponent(actions)
      .setButtonText("Copy pairing link")
      .onClick(async () => {
        await copyToClipboard(qrPayload, "Pairing link copied.");
      });

    new ButtonComponent(actions)
      .setButtonText("Download QR")
      .onClick(async () => {
        const result = await downloadQrCodeImage(qrPayload, `synora-pair-${sanitizeFilePart(pairing.vault.name)}`);
        if (result === "png" || result === "svg") {
          new Notice(`QR code downloaded (${result.toUpperCase()}).`);
        } else {
          new Notice("QR image download is not supported in this view. Use Copy pairing link instead.");
        }
      });

    if (options.onRegenerate) {
      const regenBtn = new ButtonComponent(actions)
        .setButtonText("Regenerate QR")
        .setCta();
      regenBtn.onClick(async () => {
        regenBtn.setDisabled(true);
        regenBtn.setButtonText("Regenerating...");
        statusBanner.hidden = true;
        statusBanner.removeClass("synora-text-error");
        try {
          const next = await options.onRegenerate?.();
          if (next) {
            new Notice("Generated a fresh 5-minute pairing QR code.");
            renderState(next);
            return;
          }
        } catch (error) {
          const msg = error instanceof Error ? error.message : "Could not regenerate QR code.";
          statusBanner.setText(msg);
          statusBanner.addClass("synora-text-error");
          statusBanner.hidden = false;
          new Notice(msg);
        } finally {
          regenBtn.setDisabled(false);
          regenBtn.setButtonText("Regenerate QR");
        }
      });
    }

    const updateCountdown = () => {
      if (isPairingExpired(pairing.expiresAt)) {
        countdownEl.setText("Expired — regenerate QR code to pair another device.");
        countdownEl.addClass("synora-text-error");
        qrFrame.addClass("synora-qr-frame--expired");
        expiredOverlay.hidden = false;
        stopTimer();
        return;
      }
      countdownEl.removeClass("synora-text-error");
      qrFrame.removeClass("synora-qr-frame--expired");
      expiredOverlay.hidden = true;
      countdownEl.setText(`Expires in ${formatRemainingTime(pairing.expiresAt)}`);
    };

    updateCountdown();
    if (!isPairingExpired(pairing.expiresAt)) {
      activeTimerId = window.setInterval(updateCountdown, 1000);
    }
  };

  renderState(options.pairing);
  return stopTimer;
}

function sanitizeFilePart(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "vault";
}

async function copyToClipboard(value: string, successMessage: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
    new Notice(successMessage);
  } catch {
    new Notice("Could not copy automatically. Select and copy the code manually.");
  }
}

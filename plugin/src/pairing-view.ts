import { Notice, Setting } from "obsidian";
import type { PairingStartResponse } from "./api";
import { buildPairingUri, formatRemainingTime, isPairingExpired } from "./pairing";
import { renderQrCodeSvg } from "./qr";

/**
 * Render an active short-lived pairing QR code, human-readable code, and countdown timer.
 * Returns a cleanup callback to clear the countdown interval when the container unmounts.
 */
export function renderPairingCard(
  container: HTMLElement,
  serverUrl: string,
  pairing: PairingStartResponse,
): () => void {
  container.empty();
  const card = container.createDiv({ cls: "synora-pairing-card" });
  const qrPayload = buildPairingUri({
    serverUrl,
    pairingCode: pairing.pairingCode,
    expiresAt: pairing.expiresAt,
    vaultName: pairing.vault.name,
  });

  const qrBox = card.createDiv({ cls: "synora-qr-box" });
  renderQrCodeSvg(qrBox, qrPayload, 200);

  const info = card.createDiv({ cls: "synora-pairing-info" });
  info.createEl("div", {
    text: `Pairing code for "${pairing.vault.name}"`,
    cls: "synora-pairing-title",
  });

  const codeEl = info.createEl("code", {
    text: pairing.pairingCode,
    cls: "synora-pairing-code",
  });
  codeEl.setAttribute("aria-label", "Pairing code");

  const countdownEl = info.createEl("p", {
    text: `Expires in ${formatRemainingTime(pairing.expiresAt)}`,
    cls: "synora-setting-note",
  });

  info.createEl("p", {
    text: "Single-use and short-lived. This QR code contains no permanent credentials.",
    cls: "synora-setting-note",
  });

  new Setting(info)
    .addButton((btn) =>
      btn.setButtonText("Copy code").onClick(async () => {
        await copyToClipboard(pairing.pairingCode, "Pairing code copied.");
      }),
    )
    .addButton((btn) =>
      btn.setButtonText("Copy pairing link").onClick(async () => {
        await copyToClipboard(qrPayload, "Pairing link copied.");
      }),
    );

  const timerId = window.setInterval(() => {
    if (isPairingExpired(pairing.expiresAt)) {
      countdownEl.setText("Expired — generate a new pairing code to continue.");
      countdownEl.addClass("synora-text-error");
      window.clearInterval(timerId);
      return;
    }
    countdownEl.setText(`Expires in ${formatRemainingTime(pairing.expiresAt)}`);
  }, 1000);

  return () => window.clearInterval(timerId);
}

async function copyToClipboard(value: string, successMessage: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
    new Notice(successMessage);
  } catch {
    new Notice("Could not copy automatically. Select and copy the code manually.");
  }
}

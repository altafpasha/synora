import { TFile, normalizePath, type App } from "obsidian";
import type { VaultAdapter, VaultFileStat } from "./types";

/**
 * Obsidian Vault adapter using only cross-platform Obsidian APIs (no Node/Electron APIs).
 */
export class ObsidianVaultAdapter implements VaultAdapter {
  private readonly app: App;

  constructor(app: App) {
    this.app = app;
  }

  async listFiles(): Promise<VaultFileStat[]> {
    return this.app.vault.getFiles().map((file) => ({
      path: file.path,
      size: file.stat.size,
      mtimeMs: file.stat.mtime,
    }));
  }

  async exists(filePath: string): Promise<boolean> {
    return Boolean(this.app.vault.getAbstractFileByPath(normalizePath(filePath)));
  }

  async readFile(
    filePath: string,
  ): Promise<{ bytes: ArrayBuffer; size: number; mtimeMs: number } | null> {
    const file = this.app.vault.getAbstractFileByPath(normalizePath(filePath));
    if (!(file instanceof TFile)) return null;
    const bytes = await this.app.vault.readBinary(file);
    return {
      bytes,
      size: file.stat.size,
      mtimeMs: file.stat.mtime,
    };
  }

  async writeFile(
    filePath: string,
    bytes: ArrayBuffer,
  ): Promise<{ size: number; mtimeMs: number }> {
    const normalized = normalizePath(filePath);
    await this.ensureParentFolders(normalized);

    const existing = this.app.vault.getAbstractFileByPath(normalized);
    if (existing instanceof TFile) {
      await this.app.vault.modifyBinary(existing, bytes);
      return { size: existing.stat.size, mtimeMs: existing.stat.mtime };
    }

    const created = await this.app.vault.createBinary(normalized, bytes);
    return { size: created.stat.size, mtimeMs: created.stat.mtime };
  }

  async deleteFile(filePath: string): Promise<void> {
    const existing = this.app.vault.getAbstractFileByPath(normalizePath(filePath));
    if (existing instanceof TFile) {
      await this.app.fileManager.trashFile(existing);
    }
  }

  private async ensureParentFolders(filePath: string): Promise<void> {
    const parts = filePath.split("/");
    parts.pop();
    if (parts.length === 0) return;

    let current = "";
    for (const part of parts) {
      current = current ? `${current}/${part}` : part;
      if (!this.app.vault.getAbstractFileByPath(current)) {
        try {
          await this.app.vault.createFolder(current);
        } catch {
          // Ignore folder-already-exists races.
        }
      }
    }
  }
}

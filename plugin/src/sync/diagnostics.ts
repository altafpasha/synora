export type DiagnosticCategory =
  | "event"
  | "filter"
  | "queue"
  | "upload"
  | "response"
  | "download"
  | "persist"
  | "retry";

export interface DiagnosticEntry {
  timestamp: string;
  category: DiagnosticCategory;
  message: string;
  meta?: Record<string, string | number | boolean | null>;
}

const MAX_DIAGNOSTIC_ENTRIES = 250;

/**
 * In-memory ring buffer for structured sync diagnostic logs.
 * Never stores tokens, API keys, passphrases, or note contents.
 */
export class DiagnosticLogger {
  private entries: DiagnosticEntry[] = [];
  private readonly maxEntries: number;

  constructor(maxEntries = MAX_DIAGNOSTIC_ENTRIES) {
    this.maxEntries = maxEntries;
  }

  log(
    category: DiagnosticCategory,
    message: string,
    meta?: Record<string, string | number | boolean | null>,
  ): void {
    this.entries.push({
      timestamp: new Date().toISOString(),
      category,
      message,
      meta,
    });
    if (this.entries.length > this.maxEntries) {
      this.entries.splice(0, this.entries.length - this.maxEntries);
    }
  }

  getEntries(): DiagnosticEntry[] {
    return [...this.entries];
  }

  clear(): void {
    this.entries = [];
  }

  formatText(): string {
    return this.entries
      .map((entry) => {
        const metaStr = entry.meta ? ` ${JSON.stringify(entry.meta)}` : "";
        return `[${entry.timestamp}] [${entry.category}] ${entry.message}${metaStr}`;
      })
      .join("\n");
  }
}

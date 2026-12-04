/**
 * Lightweight in-memory sliding-window rate limiter to protect pairing redemption
 * against online guessing attempts.
 */
export class PairingRateLimiter {
  /**
   * @param {{ maxAttempts?: number, windowMs?: number, now?: () => number }} [options]
   */
  constructor(options = {}) {
    this.maxAttempts = options.maxAttempts ?? 15;
    this.windowMs = options.windowMs ?? 60_000;
    this.now = options.now ?? (() => Date.now());
    this.attemptsByKey = new Map();
  }

  /**
   * Check whether a key is currently allowed to attempt pairing.
   * @param {string} key
   * @returns {boolean}
   */
  isAllowed(key) {
    this.pruneKey(key);
    const entries = this.attemptsByKey.get(key);
    return !entries || entries.length < this.maxAttempts;
  }

  /**
   * Record a failed pairing attempt for rate limiting.
   * @param {string} key
   */
  recordFailure(key) {
    this.pruneKey(key);
    const entries = this.attemptsByKey.get(key) ?? [];
    entries.push(this.now());
    this.attemptsByKey.set(key, entries);
  }

  /**
   * @param {string} key
   */
  pruneKey(key) {
    const entries = this.attemptsByKey.get(key);
    if (!entries) return;
    const cutoff = this.now() - this.windowMs;
    const active = entries.filter((ts) => ts > cutoff);
    if (active.length === 0) {
      this.attemptsByKey.delete(key);
    } else {
      this.attemptsByKey.set(key, active);
    }
  }
}

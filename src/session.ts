/**
 * Set whose entries expire. Eviction is safe for replay protection because the
 * verifier independently rejects proofs and grants older than their own window,
 * so a forgotten key can never be replayed successfully.
 */
export class ExpiringSet {
  readonly #entries = new Map<string, number>();

  add(key: string, expiresAtMs: number): void {
    this.#prune(Date.now());
    this.#entries.set(key, expiresAtMs);
  }

  has(key: string, nowMs: number = Date.now()): boolean {
    const expiresAt = this.#entries.get(key);
    if (expiresAt === undefined) return false;
    if (expiresAt <= nowMs) {
      this.#entries.delete(key);
      return false;
    }
    return true;
  }

  get size(): number {
    return this.#entries.size;
  }

  #prune(nowMs: number): void {
    for (const [key, expiresAt] of this.#entries) {
      if (expiresAt <= nowMs) this.#entries.delete(key);
    }
  }
}

/**
 * Per-session state the Micro-Verifier needs but cannot derive from a single PCA.
 *
 * Budget is reserved at authorization and only settled once the executor reports
 * the effect, so an authorized-but-never-executed action does not permanently
 * consume the agent's allowance.
 */
export class SessionLedger {
  readonly #usedNonces = new ExpiringSet();
  readonly #reservations = new Map<string, number>();
  #spentCents = 0;
  #authorizedActions = 0;

  get spentCents(): number {
    return this.#spentCents;
  }

  get reservedCents(): number {
    let total = 0;
    for (const amount of this.#reservations.values()) total += amount;
    return total;
  }

  get committedCents(): number {
    return this.#spentCents + this.reservedCents;
  }

  get authorizedActions(): number {
    return this.#authorizedActions;
  }

  isNonceUsed(nonce: string, now: Date = new Date()): boolean {
    return this.#usedNonces.has(nonce, now.getTime());
  }

  /** Burns the nonce and holds the cost until the executor settles or releases it. */
  reserve(nonce: string, grantId: string, costCents: number, nonceExpiresAtMs: number): void {
    this.#usedNonces.add(nonce, nonceExpiresAtMs);
    this.#reservations.set(grantId, costCents);
    this.#authorizedActions += 1;
  }

  settle(grantId: string): void {
    const reserved = this.#reservations.get(grantId);
    if (reserved === undefined) return;
    this.#reservations.delete(grantId);
    this.#spentCents += reserved;
  }

  release(grantId: string): void {
    this.#reservations.delete(grantId);
  }
}

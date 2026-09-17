import { sha256 } from "./canonical.js";

export interface ReceiptInput {
  agent_id: string;
  action_type: string;
  action_hash: string;
  decision: "ALLOW" | "DENY";
  reason: string;
  cost_cents: number;
  authorization_id: string | null;
  execution: "NOT_AUTHORIZED" | "EXECUTED" | "BLOCKED";
}

export interface Receipt extends ReceiptInput {
  seq: number;
  timestamp: string;
  prev_hash: string;
  hash: string;
}

const GENESIS = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/** Append-only log where each receipt commits to the previous one, so entries cannot be rewritten. */
export class AuditLog {
  readonly #entries: Receipt[] = [];

  get entries(): readonly Receipt[] {
    return this.#entries;
  }

  append(input: ReceiptInput, now: Date = new Date()): Receipt {
    const prev_hash = this.#entries.at(-1)?.hash ?? GENESIS;
    const body = {
      ...input,
      seq: this.#entries.length,
      timestamp: now.toISOString(),
      prev_hash,
    };
    const receipt: Receipt = { ...body, hash: sha256(body) };
    this.#entries.push(receipt);
    return receipt;
  }

  /** Recomputes the whole chain; returns the index of the first tampered entry, or -1. */
  findTampering(): number {
    let prev_hash = GENESIS;
    for (const [index, entry] of this.#entries.entries()) {
      const { hash, ...body } = entry;
      if (body.prev_hash !== prev_hash || sha256(body) !== hash) return index;
      prev_hash = hash;
    }
    return -1;
  }
}

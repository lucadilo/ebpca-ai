import { randomUUID } from "node:crypto";
import { sha256 } from "./canonical.js";
import type { SignedCBC } from "./cbc.js";
import { evaluate, type EBLAction, type EBLCheck } from "./ebl.js";

/**
 * Proof attached to a Proof-Carrying Action.
 *
 * The checks are only a *claim* by the agent. What makes the proof meaningful is
 * the binding material: `action_hash` ties it to one exact action, `cbc_hash` to
 * one exact contract, and `nonce` makes it single-use. The Micro-Verifier
 * recomputes the checks and never trusts the claimed booleans.
 */
export interface PCAProof {
  cbc_hash: string;
  action_hash: string;
  nonce: string;
  issued_at: string; // ISO 8601
  checks: EBLCheck[];
}

/** A proposed action bundled with its proof. */
export interface PCA {
  action: EBLAction;
  proof: PCAProof;
}

/** Digest of the action, used to bind a proof to exactly one action. */
export function hashAction(action: EBLAction): string {
  return sha256(action);
}

export function generatePCA(
  action: EBLAction,
  signedCbc: SignedCBC,
  options: { now?: Date | undefined; nonce?: string | undefined } = {}
): PCA {
  const now = options.now ?? new Date();
  return {
    action,
    proof: {
      cbc_hash: signedCbc.cbc_hash,
      action_hash: hashAction(action),
      nonce: options.nonce ?? randomUUID(),
      issued_at: now.toISOString(),
      checks: evaluate(action, signedCbc.cbc),
    },
  };
}
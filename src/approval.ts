import {
  createPublicKey,
  generateKeyPairSync,
  sign as edSign,
  verify as edVerify,
  type KeyObject,
} from "node:crypto";
import { digestEquals, sha256 } from "./canonical.js";

/**
 * Dual control for high-impact operations.
 *
 * Boundary checks answer "is this action technically permitted". They cannot
 * answer "was this irreversible action actually wanted". Operations flagged in
 * the contract therefore additionally require a human approval token bound to
 * the exact action digest.
 */

export interface ApprovalClaims {
  action_hash: string;
  cbc_hash: string;
  approver_id: string;
  issued_at: string;
}

export interface ApprovalToken {
  claims: ApprovalClaims;
  /** Ed25519 signature over the digest of `claims`, base64-encoded. */
  signature: string;
}

const APPROVAL_MAX_AGE_MS = 600_000;

function loadApprover(spkiBase64: string): KeyObject | null {
  try {
    return createPublicKey({
      key: Buffer.from(spkiBase64, "base64"),
      format: "der",
      type: "spki",
    });
  } catch {
    return null;
  }
}

export function encodePublicKey(key: KeyObject): string {
  return key.export({ format: "der", type: "spki" }).toString("base64");
}

export interface ApprovalCheck {
  approved: boolean;
  reason: string;
}

export function verifyApproval(
  tokens: readonly ApprovalToken[],
  actionHash: string,
  cbcHash: string,
  approvers: readonly string[],
  now: Date
): ApprovalCheck {
  if (approvers.length === 0) {
    return { approved: false, reason: "the contract lists no approver key" };
  }

  const keys = approvers.map(loadApprover).filter((key): key is KeyObject => key !== null);
  if (keys.length === 0) {
    return { approved: false, reason: "no approver key in the contract could be decoded" };
  }

  for (const token of tokens) {
    const claims = token?.claims;
    if (
      typeof token?.signature !== "string" ||
      typeof claims?.action_hash !== "string" ||
      typeof claims.cbc_hash !== "string" ||
      typeof claims.issued_at !== "string" ||
      typeof claims.approver_id !== "string"
    ) {
      continue;
    }
    if (!digestEquals(token.claims.action_hash, actionHash)) continue;
    if (!digestEquals(token.claims.cbc_hash, cbcHash)) continue;

    const issuedAt = Date.parse(token.claims.issued_at);
    if (Number.isNaN(issuedAt)) continue;
    if (issuedAt > now.getTime() + 60_000) continue;
    if (issuedAt < now.getTime() - APPROVAL_MAX_AGE_MS) continue;

    const digest = Buffer.from(sha256(token.claims), "utf8");
    const signature = Buffer.from(token.signature, "base64");
    for (const key of keys) {
      try {
        if (edVerify(null, digest, key, signature)) {
          return { approved: true, reason: `approved by ${token.claims.approver_id}` };
        }
      } catch {
        continue; // fail closed on malformed key material
      }
    }
  }

  return { approved: false, reason: "no valid human approval token is bound to this action" };
}

/** Demo approver identity; a real deployment holds this key on an operator device. */
const demoApprover = generateKeyPairSync("ed25519");

export const demoApproverPublicKey: string = encodePublicKey(demoApprover.publicKey);

export function signApproval(
  actionHash: string,
  cbcHash: string,
  approverId: string,
  now: Date = new Date(),
  privateKey: KeyObject = demoApprover.privateKey
): ApprovalToken {
  const claims: ApprovalClaims = {
    action_hash: actionHash,
    cbc_hash: cbcHash,
    approver_id: approverId,
    issued_at: now.toISOString(),
  };
  return {
    claims,
    signature: edSign(null, Buffer.from(sha256(claims), "utf8"), privateKey).toString("base64"),
  };
}

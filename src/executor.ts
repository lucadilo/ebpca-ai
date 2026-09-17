import { verify as edVerify, type KeyObject } from "node:crypto";
import { digestEquals, sha256 } from "./canonical.js";
import { authorityPublicKey, verifyCBCSignature, type SignedCBC } from "./cbc.js";
import { evaluate, resolveCapabilityPath, type EBLAction } from "./ebl.js";
import { executionAuthorityPublicKey, type ExecutionGrant } from "./mv.js";
import { hashAction } from "./pca.js";
import { ExpiringSet } from "./session.js";

export interface ExecutionOutcome {
  executed: boolean;
  reason: string;
  description?: string | undefined;
}

export interface ExecutorKeys {
  /** Key that signs execution grants; must match the Micro-Verifier configuration. */
  grantPublicKey?: KeyObject | undefined;
  /** Key of the contract-issuing authority. */
  contractPublicKey?: KeyObject | undefined;
}

/** Retention slightly exceeds the 30s grant lifetime so expiry, not eviction, ends replay. */
const GRANT_RETENTION_MS = 120_000;

export class CapabilityExecutor {
  readonly #consumedGrants = new ExpiringSet();
  readonly #consumedProofNonces = new ExpiringSet();
  readonly #grantPublicKey: KeyObject;
  readonly #contractPublicKey: KeyObject;

  constructor(keys: ExecutorKeys = {}) {
    this.#grantPublicKey = keys.grantPublicKey ?? executionAuthorityPublicKey;
    this.#contractPublicKey = keys.contractPublicKey ?? authorityPublicKey;
  }

  execute(
    signedCbc: SignedCBC,
    action: EBLAction,
    grant: ExecutionGrant,
    now: Date = new Date()
  ): ExecutionOutcome {
    if (!verifyCBCSignature(signedCbc, this.#contractPublicKey)) {
      return { executed: false, reason: "CBC signature is invalid" };
    }

    let signatureValid = false;
    try {
      signatureValid = edVerify(
        null,
        Buffer.from(sha256(grant.claims), "utf8"),
        this.#grantPublicKey,
        Buffer.from(grant.signature, "base64")
      );
    } catch {
      return { executed: false, reason: "Execution grant is malformed" };
    }
    if (!signatureValid) return { executed: false, reason: "Execution grant signature is invalid" };

    if (!digestEquals(grant.claims.cbc_hash, signedCbc.cbc_hash)) {
      return { executed: false, reason: "Execution grant belongs to a different CBC" };
    }
    if (!digestEquals(grant.claims.action_hash, hashAction(action))) {
      return { executed: false, reason: "Execution grant belongs to a different action" };
    }
    const expiresAt = Date.parse(grant.claims.expires_at);
    if (Number.isNaN(expiresAt)) {
      return { executed: false, reason: "Execution grant expiry is malformed" };
    }
    if (expiresAt < now.getTime()) {
      return { executed: false, reason: "Execution grant has expired" };
    }
    if (this.#consumedGrants.has(grant.claims.grant_id, now.getTime())) {
      return { executed: false, reason: "Execution grant has already been consumed" };
    }
    if (this.#consumedProofNonces.has(grant.claims.proof_nonce, now.getTime())) {
      return { executed: false, reason: "Another grant for the same proof was already executed" };
    }

    if (evaluate(action, signedCbc.cbc).some((check) => !check.ok)) {
      return { executed: false, reason: "Action no longer satisfies the execution boundary" };
    }

    const retentionUntil = now.getTime() + GRANT_RETENTION_MS;
    this.#consumedGrants.add(grant.claims.grant_id, retentionUntil);
    this.#consumedProofNonces.add(grant.claims.proof_nonce, retentionUntil);

    if (action.type === "RunCommand") {
      const executable = signedCbc.cbc.constraints.executables.find(
        (capability) => capability.id === action.executable_capability
      );
      const directory = signedCbc.cbc.constraints.directories.find(
        (capability) => capability.id === action.working_directory_capability
      );
      if (!executable || !directory) {
        return { executed: false, reason: "A required capability disappeared" };
      }
      return {
        executed: true,
        reason: "Authorized invocation simulated",
        description: `${executable.path} ${JSON.stringify(action.args)} in ${directory.root}; expected binary digest ${executable.sha256}`,
      };
    }

    const directory = signedCbc.cbc.constraints.directories.find(
      (capability) => capability.id === action.directory_capability
    );
    const target = directory ? resolveCapabilityPath(directory, action.relative_path) : null;
    if (!directory || !target) {
      return { executed: false, reason: "The target capability could not be resolved" };
    }
    return {
      executed: true,
      reason: "Authorized write simulated",
      description: `${action.content.length} bytes to ${target}`,
    };
  }
}
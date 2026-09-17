import {
  generateKeyPairSync,
  sign as edSign,
  verify as edVerify,
  type KeyObject,
} from "node:crypto";
import { demoApproverPublicKey } from "./approval.js";
import { digestEquals, sha256 } from "./canonical.js";
import type { ActionType } from "./ebl.js";
import { validateCBC } from "./validate.js";

export interface DirectoryCapability {
  id: string;
  root: string;
  writable: boolean;
  write_cost_cents: number;
  requires_human_approval: boolean;
}

/** One exactly-specified invocation, with the cost and approval policy that applies to it. */
export interface ExecutableOperation {
  argv: string[];
  cost_cents: number;
  requires_human_approval: boolean;
}

export interface ExecutableCapability {
  id: string;
  path: string;
  sha256: string;
  operations: ExecutableOperation[];
}

export interface NetworkCapability {
  id: string;
  protocol: "https";
  host: string;
  port: number;
}

/**
 * Constraints defined in the Capability Contract (CBC).
 *
 * Resource identifiers are resolved only by the trusted executor. Exact argv
 * allow-lists prevent an allowed interpreter or package manager from becoming
 * an unrestricted code-execution capability.
 */
export interface CBCConstraints {
  max_economic_cost_cents: number;
  max_actions_per_session: number;
  directories: DirectoryCapability[];
  executables: ExecutableCapability[];
  network: NetworkCapability[];
  /** Base64 SPKI keys allowed to approve operations flagged as high impact. */
  approvers: string[];
}

/**
 * Capability Contract (CBC) for an AI agent: identity, validity window,
 * allowed action types and the constraints every action must respect.
 */
export interface CBC {
  agent_id: string;
  valid_until: string; // ISO 8601
  allowed_actions: ActionType[];
  constraints: CBCConstraints;
}

/** A CBC bound to its digest and to an Ed25519 signature by the issuing authority. */
export interface SignedCBC {
  cbc: CBC;
  cbc_hash: string;
  /** Ed25519 signature over `cbc_hash`, base64-encoded. */
  signature: string;
}

/**
 * Issuing authority key pair.
 *
 * Generated in-process for the POC; a real deployment keeps the private key in
 * an HSM/KMS and ships only the public key to every Micro-Verifier.
 */
const authorityKeyPair = generateKeyPairSync("ed25519");

export const authorityPublicKey: KeyObject = authorityKeyPair.publicKey;

export function signCBC(cbc: CBC, privateKey: KeyObject = authorityKeyPair.privateKey): SignedCBC {
  const structure = validateCBC(cbc);
  if (!structure.ok) {
    throw new Error(`Refusing to sign a malformed Capability Contract: ${structure.error}`);
  }
  const cbc_hash = sha256(cbc);
  const signature = edSign(null, Buffer.from(cbc_hash, "utf8"), privateKey).toString("base64");
  return { cbc, cbc_hash, signature };
}

/** Verifies both that `cbc_hash` really is the digest of `cbc` and that the signature is valid. */
export function verifyCBCSignature(
  signed: SignedCBC,
  publicKey: KeyObject = authorityPublicKey
): boolean {
  try {
    if (!digestEquals(sha256(signed.cbc), signed.cbc_hash)) return false;
    return edVerify(
      null,
      Buffer.from(signed.cbc_hash, "utf8"),
      publicKey,
      Buffer.from(signed.signature, "base64")
    );
  } catch {
    return false; // fail closed on malformed input
  }
}

/** Capability Contract for the coding agent used in this POC. */
export const codingAgentCBC: CBC = {
  agent_id: "coding-agent-1",
  valid_until: "2026-12-31T23:59:59Z",
  allowed_actions: ["WriteFile", "RunCommand"],
  constraints: {
    max_economic_cost_cents: 1000,
    max_actions_per_session: 25,
    directories: [
      {
        id: "workspace",
        root: "/sandbox",
        writable: true,
        write_cost_cents: 1,
        requires_human_approval: false,
      },
    ],
    executables: [
      {
        id: "npm",
        path: "/usr/bin/npm",
        sha256: "pinned-by-deployment",
        operations: [
          { argv: ["test"], cost_cents: 5, requires_human_approval: false },
          { argv: ["run", "build"], cost_cents: 600, requires_human_approval: false },
          { argv: ["run", "render-farm"], cost_cents: 900, requires_human_approval: false },
        ],
      },
      {
        id: "git",
        path: "/usr/bin/git",
        sha256: "pinned-by-deployment",
        operations: [{ argv: ["status"], cost_cents: 1, requires_human_approval: false }],
      },
      {
        id: "example-api-client",
        path: "/opt/ebpca/bin/example-api-client",
        sha256: "pinned-by-deployment",
        operations: [
          { argv: ["https://api.example.com/v1"], cost_cents: 2, requires_human_approval: false },
        ],
      },
      {
        id: "deploy",
        path: "/opt/ebpca/bin/deploy",
        sha256: "pinned-by-deployment",
        operations: [{ argv: ["production"], cost_cents: 50, requires_human_approval: true }],
      },
    ],
    network: [{ id: "example-api", protocol: "https", host: "api.example.com", port: 443 }],
    approvers: [demoApproverPublicKey],
  },
};

export const signedCodingAgentCBC: SignedCBC = signCBC(codingAgentCBC);
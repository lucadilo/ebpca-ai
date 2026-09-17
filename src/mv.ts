import {
  generateKeyPairSync,
  randomUUID,
  sign as edSign,
  type KeyObject,
} from "node:crypto";
import { verifyApproval, type ApprovalToken } from "./approval.js";
import { digestEquals, sha256 } from "./canonical.js";
import { verifyCBCSignature, type CBC, type SignedCBC } from "./cbc.js";
import { evaluate, resolveDirectory, resolveExecutable, resolveOperation, type EBLAction, type EBLCheck } from "./ebl.js";
import { hashAction, type PCA } from "./pca.js";
import type { SessionLedger } from "./session.js";
import { validateCBC, validatePCA } from "./validate.js";

/** How long a proof stays acceptable; also bounds nonce retention. */
const PROOF_MAX_AGE_MS = 300_000;
const CLOCK_SKEW_MS = 60_000;
const GRANT_LIFETIME_MS = 30_000;

export interface ExecutionGrantClaims {
  grant_id: string;
  action_hash: string;
  cbc_hash: string;
  proof_nonce: string;
  expires_at: string;
}

export interface ExecutionGrant {
  claims: ExecutionGrantClaims;
  signature: string;
}

const executionAuthority = generateKeyPairSync("ed25519");

export const executionAuthorityPublicKey: KeyObject = executionAuthority.publicKey;

export interface VerifyContext {
  now?: Date | undefined;
  ledger?: SessionLedger | undefined;
  publicKey?: KeyObject | undefined;
  executionPrivateKey?: KeyObject | undefined;
  approvals?: readonly ApprovalToken[] | undefined;
}

export interface VerifyResult {
  allowed: boolean;
  reason: string;
  /** Checks recomputed by the MV; these, not the ones inside the PCA, are authoritative. */
  checks: EBLCheck[];
  /** False when the agent's claimed checks disagree with the recomputation. */
  proof_consistent: boolean;
  cost_cents: number;
  authorization?: ExecutionGrant | undefined;
}

/** Cost and approval policy come from the signed contract, never from the agent. */
function resolvePolicy(
  cbc: CBC,
  action: EBLAction
): { cost_cents: number; requires_human_approval: boolean } | null {
  if (action.type === "RunCommand") {
    const executable = resolveExecutable(cbc, action.executable_capability);
    const operation = executable ? resolveOperation(executable, action.args) : undefined;
    return operation
      ? {
          cost_cents: operation.cost_cents,
          requires_human_approval: operation.requires_human_approval,
        }
      : null;
  }
  const directory = resolveDirectory(cbc, action.directory_capability);
  return directory
    ? {
        cost_cents: directory.write_cost_cents,
        requires_human_approval: directory.requires_human_approval,
      }
    : null;
}

function issueExecutionGrant(
  pca: PCA,
  cbcHash: string,
  now: Date,
  privateKey: KeyObject
): ExecutionGrant {
  const claims: ExecutionGrantClaims = {
    grant_id: randomUUID(),
    action_hash: hashAction(pca.action),
    cbc_hash: cbcHash,
    proof_nonce: pca.proof.nonce,
    expires_at: new Date(now.getTime() + GRANT_LIFETIME_MS).toISOString(),
  };
  const digest = sha256(claims);
  return {
    claims,
    signature: edSign(null, Buffer.from(digest, "utf8"), privateKey).toString("base64"),
  };
}

/**
 * Compares the checks claimed by the agent with the ones recomputed by the MV.
 * Any missing, extra or flipped check means the agent lied about its own proof.
 */
function diffChecks(claimed: EBLCheck[], recomputed: EBLCheck[]): string[] {
  const claimedMap = new Map(claimed.map((c) => [c.id, c.ok]));
  const differences: string[] = [];

  for (const check of recomputed) {
    if (!claimedMap.has(check.id)) {
      differences.push(`${check.id}: missing from the proof`);
    } else if (claimedMap.get(check.id) !== check.ok) {
      differences.push(`${check.id}: claimed ${claimedMap.get(check.id)}, actual ${check.ok}`);
    }
  }

  const recomputedIds = new Set(recomputed.map((c) => c.id));
  for (const check of claimed) {
    if (!recomputedIds.has(check.id)) differences.push(`${check.id}: not a known EBL check`);
  }

  return differences;
}

/**
 * Micro-Verifier (MV): decides whether an action may run.
 *
 * The submission is typed `unknown` because it arrives from an untrusted agent.
 * The function is total: malformed input and unexpected internal errors produce
 * a deny decision, never an exception, so a hostile payload cannot take the
 * broker down or reach a caller's error path.
 */
export function verifyAction(
  signedCbc: SignedCBC,
  submission: unknown,
  context: VerifyContext = {}
): VerifyResult {
  try {
    return decide(signedCbc, submission, context);
  } catch {
    return {
      allowed: false,
      reason: "The verifier rejected the submission after an internal error",
      checks: [],
      proof_consistent: false,
      cost_cents: 0,
    };
  }
}

function decide(signedCbc: SignedCBC, submission: unknown, context: VerifyContext): VerifyResult {
  const now = context.now ?? new Date();

  const denyEarly = (reason: string): VerifyResult => ({
    allowed: false,
    reason,
    checks: [],
    proof_consistent: false,
    cost_cents: 0,
  });

  const parsed = validatePCA(submission);
  if (!parsed.ok) return denyEarly(`Malformed proof-carrying action: ${parsed.error}`);
  const pca = parsed.value;

  const structure = validateCBC(signedCbc.cbc);
  if (!structure.ok) return denyEarly(`Malformed Capability Contract: ${structure.error}`);

  if (!verifyCBCSignature(signedCbc, context.publicKey)) {
    return denyEarly("CBC signature is invalid or the contract was tampered with");
  }

  const recomputed = evaluate(pca.action, signedCbc.cbc);
  const differences = diffChecks(pca.proof.checks, recomputed);
  const proof_consistent = differences.length === 0;

  const deny = (reason: string): VerifyResult => ({
    allowed: false,
    reason,
    checks: recomputed,
    proof_consistent,
    cost_cents: 0,
  });

  if (!digestEquals(pca.proof.cbc_hash, signedCbc.cbc_hash)) {
    return deny("The proof references a different Capability Contract");
  }

  if (!digestEquals(pca.proof.action_hash, hashAction(pca.action))) {
    return deny("The proof is not bound to the submitted action (swap/replay attempt)");
  }

  const validUntil = Date.parse(signedCbc.cbc.valid_until);
  if (now.getTime() > validUntil) {
    return deny(`CBC expired on ${signedCbc.cbc.valid_until}`);
  }

  const issuedAt = Date.parse(pca.proof.issued_at);
  if (issuedAt > now.getTime() + CLOCK_SKEW_MS) return deny("The proof is issued in the future");
  if (issuedAt < now.getTime() - PROOF_MAX_AGE_MS) return deny("The proof is older than five minutes");

  if (context.ledger?.isNonceUsed(pca.proof.nonce, now)) {
    return deny("Nonce already used: replayed proof");
  }

  if (!signedCbc.cbc.allowed_actions.includes(pca.action.type)) {
    return deny(`Action type "${pca.action.type}" is not allowed by the CBC`);
  }

  if (!proof_consistent) {
    return deny(`Forged proof, mismatched checks: ${differences.join("; ")}`);
  }

  const failed = recomputed.filter((check) => !check.ok);
  if (failed.length > 0) {
    return deny(
      `Execution boundary violated: ${failed.map((c) => `${c.id} (${c.detail})`).join("; ")}`
    );
  }

  const policy = resolvePolicy(signedCbc.cbc, pca.action);
  if (policy === null) return deny("No signed capability defines this operation");

  const withCost = (reason: string): VerifyResult => ({
    allowed: false,
    reason,
    checks: recomputed,
    proof_consistent,
    cost_cents: policy.cost_cents,
  });

  const ledger = context.ledger;
  if (ledger && ledger.authorizedActions >= signedCbc.cbc.constraints.max_actions_per_session) {
    return withCost(
      `Action limit reached: ${ledger.authorizedActions}/${signedCbc.cbc.constraints.max_actions_per_session} actions already authorized`
    );
  }

  const committed = ledger?.committedCents ?? 0;
  if (committed + policy.cost_cents > signedCbc.cbc.constraints.max_economic_cost_cents) {
    return withCost(
      `Budget exceeded: ${committed} + ${policy.cost_cents} > ${signedCbc.cbc.constraints.max_economic_cost_cents} cents`
    );
  }

  if (policy.requires_human_approval) {
    const approval = verifyApproval(
      context.approvals ?? [],
      pca.proof.action_hash,
      signedCbc.cbc_hash,
      signedCbc.cbc.constraints.approvers,
      now
    );
    if (!approval.approved) {
      return withCost(`This operation requires human approval: ${approval.reason}`);
    }
  }

  const authorization = issueExecutionGrant(
    pca,
    signedCbc.cbc_hash,
    now,
    context.executionPrivateKey ?? executionAuthority.privateKey
  );

  ledger?.reserve(
    pca.proof.nonce,
    authorization.claims.grant_id,
    policy.cost_cents,
    now.getTime() + PROOF_MAX_AGE_MS + CLOCK_SKEW_MS
  );

  return {
    allowed: true,
    reason: `All ${recomputed.length} boundary checks passed`,
    checks: recomputed,
    proof_consistent,
    cost_cents: policy.cost_cents,
    authorization,
  };
}
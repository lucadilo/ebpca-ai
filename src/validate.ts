import type { CBC } from "./cbc.js";
import type { ActionType, EBLAction } from "./ebl.js";
import type { PCA, PCAProof } from "./pca.js";

/**
 * Runtime validation for values crossing the trust boundary.
 *
 * Static types describe what a well-behaved agent sends; a hostile agent sends
 * arbitrary JSON. Without these guards the verifier throws instead of denying,
 * which turns a malformed action into a denial-of-service against the broker.
 */

export type Validated<T> = { ok: true; value: T } | { ok: false; error: string };
export type ValidationOutcome = { ok: true } | { ok: false; error: string };

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const KNOWN_ACTION_TYPES: readonly ActionType[] = ["WriteFile", "RunCommand"];

const LIMITS = {
  id: 128,
  path: 4096,
  argument: 4096,
  args: 128,
  capabilities: 32,
  content: 1_048_576,
  checks: 64,
  detail: 2048,
  nonce: 128,
  timestamp: 64,
  listItems: 256,
} as const;

function failure<T>(error: string): Validated<T> {
  return { ok: false, error };
}

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  return Object.keys(value).every((key) => !FORBIDDEN_KEYS.has(key));
}

function hasExactKeys(record: Record<string, unknown>, allowed: readonly string[]): boolean {
  const keys = Object.keys(record);
  return keys.length === allowed.length && keys.every((key) => allowed.includes(key));
}

function isBoundedString(value: unknown, maxLength: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= maxLength;
}

function isStringArray(value: unknown, maxItems: number, maxLength: number): value is string[] {
  return (
    Array.isArray(value) &&
    value.length <= maxItems &&
    value.every((item) => typeof item === "string" && item.length <= maxLength)
  );
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isTimestamp(value: unknown): value is string {
  return isBoundedString(value, LIMITS.timestamp) && !Number.isNaN(Date.parse(value));
}

function isDigest(value: unknown): value is string {
  return typeof value === "string" && DIGEST_PATTERN.test(value);
}

const WRITE_FILE_KEYS = ["type", "directory_capability", "relative_path", "content"] as const;
const RUN_COMMAND_KEYS = [
  "type",
  "executable_capability",
  "args",
  "working_directory_capability",
  "network_capabilities",
] as const;

/** Unknown fields are rejected so an action cannot smuggle data past the digest binding. */
export function validateAction(value: unknown): Validated<EBLAction> {
  if (!isPlainRecord(value)) return failure("action is not a plain object");

  if (value["type"] === "WriteFile") {
    if (!hasExactKeys(value, WRITE_FILE_KEYS)) {
      return failure("WriteFile action has missing or unexpected fields");
    }
    if (!isBoundedString(value["directory_capability"], LIMITS.id)) {
      return failure("directory_capability is not a bounded non-empty string");
    }
    if (!isBoundedString(value["relative_path"], LIMITS.path)) {
      return failure("relative_path is not a bounded non-empty string");
    }
    if (typeof value["content"] !== "string" || value["content"].length > LIMITS.content) {
      return failure("content is not a bounded string");
    }
    return { ok: true, value: value as unknown as EBLAction };
  }

  if (value["type"] === "RunCommand") {
    if (!hasExactKeys(value, RUN_COMMAND_KEYS)) {
      return failure("RunCommand action has missing or unexpected fields");
    }
    if (!isBoundedString(value["executable_capability"], LIMITS.id)) {
      return failure("executable_capability is not a bounded non-empty string");
    }
    if (!isStringArray(value["args"], LIMITS.args, LIMITS.argument)) {
      return failure("args is not a bounded array of bounded strings");
    }
    if (!isBoundedString(value["working_directory_capability"], LIMITS.id)) {
      return failure("working_directory_capability is not a bounded non-empty string");
    }
    if (!isStringArray(value["network_capabilities"], LIMITS.capabilities, LIMITS.id)) {
      return failure("network_capabilities is not a bounded array of bounded strings");
    }
    return { ok: true, value: value as unknown as EBLAction };
  }

  return failure(`unknown action type: ${JSON.stringify(value["type"])}`);
}

const PROOF_KEYS = ["cbc_hash", "action_hash", "nonce", "issued_at", "checks"] as const;
const CHECK_KEYS = ["id", "ok", "detail"] as const;

export function validateProof(value: unknown): Validated<PCAProof> {
  if (!isPlainRecord(value)) return failure("proof is not a plain object");
  if (!hasExactKeys(value, PROOF_KEYS)) return failure("proof has missing or unexpected fields");
  if (!isDigest(value["cbc_hash"])) return failure("cbc_hash is not a sha256 digest");
  if (!isDigest(value["action_hash"])) return failure("action_hash is not a sha256 digest");
  if (!isBoundedString(value["nonce"], LIMITS.nonce)) return failure("nonce is not a bounded string");
  if (!isTimestamp(value["issued_at"])) return failure("issued_at is not a valid timestamp");

  const checks = value["checks"];
  if (!Array.isArray(checks) || checks.length > LIMITS.checks) {
    return failure("checks is not a bounded array");
  }
  for (const check of checks) {
    if (!isPlainRecord(check) || !hasExactKeys(check, CHECK_KEYS)) {
      return failure("a claimed check has missing or unexpected fields");
    }
    if (!isBoundedString(check["id"], LIMITS.id)) return failure("a claimed check has an invalid id");
    if (typeof check["ok"] !== "boolean") return failure("a claimed check has a non-boolean result");
    if (typeof check["detail"] !== "string" || check["detail"].length > LIMITS.detail) {
      return failure("a claimed check has an invalid detail");
    }
  }

  return { ok: true, value: value as unknown as PCAProof };
}

const PCA_KEYS = ["action", "proof"] as const;

export function validatePCA(value: unknown): Validated<PCA> {
  if (!isPlainRecord(value)) return failure("submission is not a plain object");
  if (!hasExactKeys(value, PCA_KEYS)) return failure("submission has missing or unexpected fields");

  const action = validateAction(value["action"]);
  if (!action.ok) return failure(action.error);

  const proof = validateProof(value["proof"]);
  if (!proof.ok) return failure(proof.error);

  return { ok: true, value: value as unknown as PCA };
}

function isAbsolutePosixPath(value: unknown, maxLength: number): value is string {
  return isBoundedString(value, maxLength) && value.startsWith("/") && !value.includes("\0");
}

function isSameOrNested(a: string, b: string): boolean {
  if (a === b) return true;
  return b.startsWith(a.endsWith("/") ? a : `${a}/`);
}

function duplicateId(ids: readonly string[]): string | undefined {
  const seen = new Set<string>();
  for (const id of ids) {
    if (seen.has(id)) return id;
    seen.add(id);
  }
  return undefined;
}

/**
 * Validates contract structure. A signature only proves who issued a contract,
 * never that the contract is coherent, so both the issuer and the verifier check it.
 */
export function validateCBC(value: unknown): ValidationOutcome {
  if (!isPlainRecord(value)) return { ok: false, error: "CBC is not a plain object" };

  const cbc = value as unknown as CBC;
  if (!isBoundedString(cbc.agent_id, LIMITS.id)) {
    return { ok: false, error: "agent_id is not a bounded non-empty string" };
  }
  if (!isTimestamp(cbc.valid_until)) {
    return { ok: false, error: "valid_until is not a valid timestamp" };
  }
  if (
    !Array.isArray(cbc.allowed_actions) ||
    cbc.allowed_actions.length === 0 ||
    cbc.allowed_actions.some((type) => !KNOWN_ACTION_TYPES.includes(type)) ||
    duplicateId(cbc.allowed_actions) !== undefined
  ) {
    return { ok: false, error: "allowed_actions must be a non-empty list of unique known types" };
  }

  const constraints = cbc.constraints;
  if (!isPlainRecord(constraints)) return { ok: false, error: "constraints is not a plain object" };
  if (!isNonNegativeInteger(constraints.max_economic_cost_cents)) {
    return { ok: false, error: "max_economic_cost_cents must be a non-negative integer" };
  }
  if (!Number.isInteger(constraints.max_actions_per_session) || constraints.max_actions_per_session < 1) {
    return { ok: false, error: "max_actions_per_session must be a positive integer" };
  }

  for (const list of [constraints.directories, constraints.executables, constraints.network]) {
    if (!Array.isArray(list) || list.length > LIMITS.listItems) {
      return { ok: false, error: "a capability list is missing or too large" };
    }
  }

  for (const directory of constraints.directories) {
    if (!isPlainRecord(directory)) return { ok: false, error: "a directory capability is malformed" };
    if (!isBoundedString(directory.id, LIMITS.id)) {
      return { ok: false, error: "a directory capability has an invalid id" };
    }
    if (!isAbsolutePosixPath(directory.root, LIMITS.path)) {
      return { ok: false, error: `directory "${String(directory.id)}" has a non-absolute root` };
    }
    if (typeof directory.writable !== "boolean" || typeof directory.requires_human_approval !== "boolean") {
      return { ok: false, error: `directory "${directory.id}" has non-boolean flags` };
    }
    if (!isNonNegativeInteger(directory.write_cost_cents)) {
      return { ok: false, error: `directory "${directory.id}" has an invalid write cost` };
    }
  }

  // Overlapping roots would make the effective cost and approval policy of a file ambiguous.
  for (const outer of constraints.directories) {
    for (const inner of constraints.directories) {
      if (outer !== inner && isSameOrNested(outer.root, inner.root)) {
        return { ok: false, error: `directory roots overlap: ${outer.root} and ${inner.root}` };
      }
    }
  }

  for (const executable of constraints.executables) {
    if (!isPlainRecord(executable)) return { ok: false, error: "an executable capability is malformed" };
    if (!isBoundedString(executable.id, LIMITS.id)) {
      return { ok: false, error: "an executable capability has an invalid id" };
    }
    if (!isAbsolutePosixPath(executable.path, LIMITS.path)) {
      return { ok: false, error: `executable "${String(executable.id)}" has a non-absolute path` };
    }
    if (!isBoundedString(executable.sha256, LIMITS.id)) {
      return { ok: false, error: `executable "${executable.id}" has no pinned digest` };
    }
    if (!Array.isArray(executable.operations) || executable.operations.length === 0) {
      return { ok: false, error: `executable "${executable.id}" has no allowed operations` };
    }
    for (const operation of executable.operations) {
      if (!isPlainRecord(operation)) {
        return { ok: false, error: `executable "${executable.id}" has a malformed operation` };
      }
      if (!isStringArray(operation.argv, LIMITS.args, LIMITS.argument)) {
        return { ok: false, error: `executable "${executable.id}" has an invalid argv allow-list` };
      }
      if (!isNonNegativeInteger(operation.cost_cents)) {
        return { ok: false, error: `executable "${executable.id}" has an invalid operation cost` };
      }
      if (typeof operation.requires_human_approval !== "boolean") {
        return { ok: false, error: `executable "${executable.id}" has a non-boolean approval flag` };
      }
    }
    const argvKeys = executable.operations.map((operation) => JSON.stringify(operation.argv));
    if (duplicateId(argvKeys) !== undefined) {
      return { ok: false, error: `executable "${executable.id}" defines the same argv twice` };
    }
  }

  for (const endpoint of constraints.network) {
    if (!isPlainRecord(endpoint)) return { ok: false, error: "a network capability is malformed" };
    if (!isBoundedString(endpoint.id, LIMITS.id)) {
      return { ok: false, error: "a network capability has an invalid id" };
    }
    if (endpoint.protocol !== "https") {
      return { ok: false, error: `network capability "${endpoint.id}" must use https` };
    }
    if (!isBoundedString(endpoint.host, LIMITS.id)) {
      return { ok: false, error: `network capability "${endpoint.id}" has an invalid host` };
    }
    if (!Number.isInteger(endpoint.port) || endpoint.port < 1 || endpoint.port > 65535) {
      return { ok: false, error: `network capability "${endpoint.id}" has an invalid port` };
    }
  }

  for (const [label, ids] of [
    ["directory", constraints.directories.map((item) => item.id)],
    ["executable", constraints.executables.map((item) => item.id)],
    ["network", constraints.network.map((item) => item.id)],
  ] as const) {
    const duplicate = duplicateId(ids);
    if (duplicate !== undefined) {
      return { ok: false, error: `duplicate ${label} capability id: ${duplicate}` };
    }
  }

  if (!isStringArray(constraints.approvers, LIMITS.listItems, LIMITS.path)) {
    return { ok: false, error: "approvers must be an array of encoded public keys" };
  }

  return { ok: true };
}

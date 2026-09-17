import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { generateKeyPairSync } from "node:crypto";
import { demoApproverPublicKey, signApproval } from "../src/approval.js";
import { sha256 } from "../src/canonical.js";
import { signCBC, signedCodingAgentCBC, type CBC } from "../src/cbc.js";
import type { EBLAction } from "../src/ebl.js";
import { generatePCA } from "../src/pca.js";
import { verifyAction } from "../src/mv.js";
import { ExpiringSet, SessionLedger } from "../src/session.js";
import { validateCBC } from "../src/validate.js";

const cbc = signedCodingAgentCBC;

const run = (executable_capability: string, args: string[]): EBLAction => ({
  type: "RunCommand",
  executable_capability,
  args,
  working_directory_capability: "workspace",
  network_capabilities: [],
});

function relaxedContract(mutate: (draft: CBC) => CBC): CBC {
  return mutate(structuredClone(cbc.cbc));
}

describe("untrusted input validation", () => {
  const proof = {
    cbc_hash: sha256("a"),
    action_hash: sha256("b"),
    nonce: "n",
    issued_at: new Date().toISOString(),
    checks: [],
  };

  const malformed: Array<[string, unknown]> = [
    ["null submission", null],
    ["array submission", []],
    ["missing proof", { action: run("npm", ["test"]) }],
    ["missing args", { action: { type: "RunCommand", executable_capability: "npm", working_directory_capability: "workspace", network_capabilities: [] }, proof }],
    ["args not an array", { action: { ...run("npm", ["test"]), args: "test" }, proof }],
    ["null action", { action: null, proof }],
    ["unknown action type", { action: { type: "LaunchMissile" }, proof }],
    ["extra action field", { action: { ...run("npm", ["test"]), escalate: true }, proof }],
    ["prototype pollution key", JSON.parse('{"action":{"__proto__":{"x":1},"type":"RunCommand"},"proof":null}')],
    ["non-digest hashes", { action: run("npm", ["test"]), proof: { ...proof, cbc_hash: "not-a-digest" } }],
    ["non-boolean check", { action: run("npm", ["test"]), proof: { ...proof, checks: [{ id: "x", ok: "yes", detail: "" }] } }],
  ];

  for (const [name, submission] of malformed) {
    it(`denies instead of throwing: ${name}`, () => {
      const result = verifyAction(cbc, submission, { ledger: new SessionLedger() });
      assert.equal(result.allowed, false);
      assert.equal(result.authorization, undefined);
    });
  }

  it("does not charge the ledger for malformed input", () => {
    const ledger = new SessionLedger();
    verifyAction(cbc, { action: null, proof: null }, { ledger });
    assert.equal(ledger.committedCents, 0);
    assert.equal(ledger.authorizedActions, 0);
  });
});

describe("contract structure validation", () => {
  it("accepts the reference contract", () => {
    assert.equal(validateCBC(cbc.cbc).ok, true);
  });

  it("refuses to sign a contract with duplicate capability ids", () => {
    const draft = relaxedContract((c) => {
      c.constraints.executables.push({ ...c.constraints.executables[0]! });
      return c;
    });
    assert.throws(() => signCBC(draft), /duplicate executable capability id/i);
  });

  it("refuses to sign overlapping directory roots", () => {
    const draft = relaxedContract((c) => {
      c.constraints.directories.push({
        id: "nested",
        root: "/sandbox/src",
        writable: true,
        write_cost_cents: 1,
        requires_human_approval: false,
      });
      return c;
    });
    assert.throws(() => signCBC(draft), /overlap/i);
  });

  it("refuses to sign a relative directory root", () => {
    const draft = relaxedContract((c) => {
      c.constraints.directories[0]!.root = "sandbox";
      return c;
    });
    assert.throws(() => signCBC(draft), /non-absolute root/i);
  });

  it("refuses to sign an executable with no operations", () => {
    const draft = relaxedContract((c) => {
      c.constraints.executables[0]!.operations = [];
      return c;
    });
    assert.throws(() => signCBC(draft), /no allowed operations/i);
  });

  it("refuses to sign duplicate argv definitions", () => {
    const draft = relaxedContract((c) => {
      const executable = c.constraints.executables[0]!;
      executable.operations.push({ ...executable.operations[0]! });
      return c;
    });
    assert.throws(() => signCBC(draft), /same argv twice/i);
  });
});

describe("trusted cost accounting", () => {
  it("charges the contract cost, which the agent cannot influence", () => {
    const ledger = new SessionLedger();
    const result = verifyAction(cbc, generatePCA(run("npm", ["run", "render-farm"]), cbc), { ledger });
    assert.equal(result.allowed, true);
    assert.equal(result.cost_cents, 900);
  });

  it("reserves the budget at authorization and settles it on execution", () => {
    const ledger = new SessionLedger();
    const result = verifyAction(cbc, generatePCA(run("npm", ["test"]), cbc), { ledger });
    assert.ok(result.authorization);
    assert.equal(ledger.reservedCents, 5);
    assert.equal(ledger.spentCents, 0);
    ledger.settle(result.authorization.claims.grant_id);
    assert.equal(ledger.spentCents, 5);
    assert.equal(ledger.reservedCents, 0);
  });

  it("releases the reservation when the executor does not run the action", () => {
    const ledger = new SessionLedger();
    const result = verifyAction(cbc, generatePCA(run("npm", ["test"]), cbc), { ledger });
    assert.ok(result.authorization);
    ledger.release(result.authorization.claims.grant_id);
    assert.equal(ledger.committedCents, 0);
  });

  it("counts reservations against the budget before they settle", () => {
    const ledger = new SessionLedger();
    verifyAction(cbc, generatePCA(run("npm", ["run", "render-farm"]), cbc), { ledger });
    const second = verifyAction(cbc, generatePCA(run("npm", ["run", "build"]), cbc), { ledger });
    assert.equal(second.allowed, false);
    assert.match(second.reason, /budget exceeded/i);
  });

  it("enforces a maximum number of authorized actions per session", () => {
    const limited = signCBC(
      relaxedContract((c) => {
        c.constraints.max_actions_per_session = 1;
        return c;
      })
    );
    const ledger = new SessionLedger();
    assert.equal(verifyAction(limited, generatePCA(run("npm", ["test"]), limited), { ledger }).allowed, true);
    const second = verifyAction(limited, generatePCA(run("git", ["status"]), limited), { ledger });
    assert.equal(second.allowed, false);
    assert.match(second.reason, /action limit reached/i);
  });
});

describe("human approval for high-impact operations", () => {
  const deploy = run("deploy", ["production"]);

  it("denies a flagged operation with no approval token", () => {
    const result = verifyAction(cbc, generatePCA(deploy, cbc), { ledger: new SessionLedger() });
    assert.equal(result.allowed, false);
    assert.match(result.reason, /requires human approval/i);
  });

  it("allows it with a token bound to the action and signed by a listed approver", () => {
    const pca = generatePCA(deploy, cbc);
    const approval = signApproval(pca.proof.action_hash, cbc.cbc_hash, "operator-1");
    const result = verifyAction(cbc, pca, { ledger: new SessionLedger(), approvals: [approval] });
    assert.equal(result.allowed, true);
    assert.equal(result.cost_cents, 50);
  });

  it("rejects a token signed by an unlisted key", () => {
    const rogue = generateKeyPairSync("ed25519");
    const pca = generatePCA(deploy, cbc);
    const approval = signApproval(
      pca.proof.action_hash,
      cbc.cbc_hash,
      "rogue",
      new Date(),
      rogue.privateKey
    );
    const result = verifyAction(cbc, pca, { ledger: new SessionLedger(), approvals: [approval] });
    assert.equal(result.allowed, false);
  });

  it("rejects an approval issued for a different action", () => {
    const other = generatePCA(run("npm", ["test"]), cbc);
    const approval = signApproval(other.proof.action_hash, cbc.cbc_hash, "operator-1");
    const result = verifyAction(cbc, generatePCA(deploy, cbc), {
      ledger: new SessionLedger(),
      approvals: [approval],
    });
    assert.equal(result.allowed, false);
  });

  it("rejects an expired approval", () => {
    const pca = generatePCA(deploy, cbc);
    const approval = signApproval(
      pca.proof.action_hash,
      cbc.cbc_hash,
      "operator-1",
      new Date(Date.now() - 900_000)
    );
    const result = verifyAction(cbc, pca, { ledger: new SessionLedger(), approvals: [approval] });
    assert.equal(result.allowed, false);
  });

  it("lists exactly one demo approver in the reference contract", () => {
    assert.deepEqual(cbc.cbc.constraints.approvers, [demoApproverPublicKey]);
  });
});

describe("expiring replay protection", () => {
  it("forgets entries only after they expire", () => {
    const set = new ExpiringSet();
    const now = Date.now();
    set.add("k", now + 1000);
    assert.equal(set.has("k", now), true);
    assert.equal(set.has("k", now + 1001), false);
    assert.equal(set.size, 0);
  });

  it("keeps a nonce unusable for the whole proof validity window", () => {
    const ledger = new SessionLedger();
    const now = new Date();
    const pca = generatePCA(run("npm", ["test"]), cbc, { now });
    verifyAction(cbc, pca, { ledger, now });
    assert.equal(ledger.isNonceUsed(pca.proof.nonce, new Date(now.getTime() + 299_000)), true);
  });
});


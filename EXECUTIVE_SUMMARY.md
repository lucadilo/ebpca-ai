# EBP-CA — Execution-Boundary Proofs with Cryptographic Authorization

**Executive Summary | Luca Di Lorenzo, Solution Architect | Confidential**

## Problem

Autonomous agents derive their safety from model behavior. Alignment training, system prompts and
refusal policies are probabilistic controls: they degrade under prompt injection, tool-chain
compromise and long-horizon task drift. When an agent writes files, executes processes or reaches
the network, the enforcing authority is the model itself — a component that an attacker can
influence through untrusted input. The industry currently lacks a deterministic authorization layer
between agent intent and privileged execution.

## Approach

EBP-CA is a model-agnostic reference-monitor protocol. The agent proposes structured actions and
never holds execution authority. A minimal, independently verifiable control plane decides:

- **Capability Contracts (CBC)** — Ed25519-signed, non-negotiable grants of authority scoped to
  named directories, exact `argv` operations and explicit network endpoints.
- **Independent recomputation** — the verifier treats every agent claim as untrusted input,
  revalidates each boundary condition from the action itself and rejects divergence.
- **Single-use execution grants** — short-lived, signed, action-bound tokens. The executor performs
  no work without a valid grant and consumes it atomically.
- **Trusted cost and escalation policy** — operation cost and approval requirements derive from the
  signed contract, not agent declarations. High-impact operations require a one-shot, action-bound
  human approval token.
- **Tamper-evident receipts** — hash-chained audit records bind decision, authorization and outcome.

Security properties are enforced by construction and remain invariant across model, vendor and
prompt. The control plane is small enough to audit and to place outside the agent trust domain.

## Validation status

The prototype passes **74 security tests** covering forged proofs and self-asserted checks, proof
swapping and replay, path traversal and capability escape, command and `argv` injection, undeclared
network endpoints, contract expiry, hostile and malformed submissions, budget and action-count
exhaustion, and approval-token misuse. Verification is total and fail-closed: malformed input
produces a deny, never an exception.

The current implementation validates the **authorization protocol**, with simulated execution. It is
deliberately not a substitute for kernel-level isolation. Production hardening — microVM execution,
`openat2`-based path resolution, default-deny egress, KMS/HSM key custody, durable ledger and
externalized audit — is specified and scoped as the next engineering phase.

## Strategic relevance

Agentic deployment is constrained less by capability than by the absence of demonstrable,
auditable limits on agent authority. EBP-CA converts unbounded model intent into narrowly scoped,
cryptographically attested and fully reconstructable execution authority, producing the evidence
required for enterprise, regulated and high-autonomy deployments.

## Proposed next step

A formal technical evaluation under a mutually agreed review framework, covering threat model,
protocol specification, test evidence and production architecture. The work is available for
discussion under commercial licensing, technology transfer or acquisition terms.

**Contact:** Luca Di Lorenzo — proprietary technology, all rights reserved.

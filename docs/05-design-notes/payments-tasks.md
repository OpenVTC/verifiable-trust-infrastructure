# Agentic payments in the VTA and VTC: task checklist

**Status:** P1a in progress (K1 to K7 done on the `payments` branch). P0 and
P1b onward not started.
**Companion to:** [payments.md](payments.md) (the design) and
[payments-plan.md](payments-plan.md) (the plan this follows).
**Owner:** to be assigned
**Last updated:** 2026-12-15

Each task: **Acceptance** (true when done) · **Verify** (the evidence) ·
**Files** · **Deps**. Tests are plain `assert!`s with sentence names. Every
refusal test asserts the typed error. No census passes by raising a count or
growing an allowlist.

---

## P0: specifications and checks

- [ ] **S1 — The `payments/*` family.**
  - Acceptance: every task in payments.md §7 has `spec.md` and
    `payload.schema.json` in dtgwg-trust-tasks-tf, with declared error codes;
    no schema names a provider or has a field that could carry a card number.
  - Verify: the family is published as `draft`; every fixture validates.
  - Deps: none.

- [ ] **S2 — The `payment.authorize` consent effect.**
  - Acceptance: the effect kind, what the owner's device shows and what the
    signed decision binds (seller, amount, currency, instrument, reference)
    are specified.
  - Deps: S1.

- [ ] **S3 — The `VTI-PAY-*` chapter.**
  - Acceptance: a change proposal to dtgwg-vti-spec states the rules of
    payments.md §1 as requirements, the capabilities, and the audit events.
  - Deps: S1.

- [ ] **S4 — The seller interface note.**
  - Acceptance: one note, agreed with the seller gateway team: the challenge,
    the credential, the status lookup, the signed seller identity, the
    idempotency key and the lifetimes.
  - Deps: none.

- [ ] **S5 — Provider checks.**
  - Acceptance: every row of payments-plan.md §4 has a result.
  - Deps: an operator with the provider accounts.

## P1a: the core (`vta-payments`)

- [x] **K1 — Skeleton.** The crate is a workspace member with
  `[lints] workspace = true`, registered wherever a published crate is
  (`Dockerfile.nitro`, the crate table, `RELEASING.md`,
  `scripts/semver-report.sh`).
  - Verify: `python3 scripts/check-docs.py`;
    `scripts/check-workspace-lints.py`;
    `scripts/check-nitro-copies-every-member.py`.

- [x] **K2 — Money.** `Money` and `Currency`: minor units, checked
  arithmetic, no floats, no mixing of currencies.

- [x] **K3 — The card-number guard.** `guard`: finds a card number in any
  string or JSON value (a run of 13 to 19 digits, separators allowed, passing
  the Luhn check) and refuses it.
  - Verify: tests for spaced and dashed numbers, numbers inside longer text,
    and identifiers that must not trip it.

- [x] **K4 — The model.** Instruments, scope, rail descriptors, credential
  references and the payment states with their allowed transitions.

- [x] **K5 — Limits and the ledger.** Per-currency limits over day, week and
  month; one step that checks every window and writes the hold; idempotent on
  `reference`; capture, release, expiry and refund.
  - Verify: tests that two payments cannot both pass on the same remaining
    budget, that a repeat returns the first payment, that a repeat with other
    terms is refused, and that a refund returns budget.

- [x] **K6 — The rail interface and the simulated rail.** `Rail`,
  `RailDescriptor`, the request and outcome types, and `SimulatedRail` with
  scripted outcomes.

- [x] **K7 — The conformance suite.** `conformance::run`: safe retries,
  lookup after an unknown outcome, revocation, fail-closed on outage, and no
  card data in any result, run against any `Rail`.
  - Verify: it passes on `SimulatedRail`, and fails on a deliberately broken
    rail in the crate's own tests.

- [ ] **K8 — The other four adapter interfaces.** Checkout protocol, mandate
  format, wallet link and agent identity, each with a descriptor and a
  simulated implementation.
  - Deps: S4 for the checkout interface.

- [ ] **K9 — The router.** Chooses a rail for a payment from the descriptors:
  credential kind, deployment mode, currency, and whether the provider
  prompts.

## P1b: storage and the spine

- [ ] **W1 — Keyspaces and stores.** `payments_*` names in `vta-keyspaces`,
  the backup partition decided for each, the stores over them.
- [ ] **W2 — Audit vocabulary.** `payments.*` actions; audit before the state
  change, failing closed.
- [ ] **W3 — The `payments` feature.** Optional dependency in `vta-service`,
  off by default, a feature-flags row and a feature-combination CI step.
- [ ] **W4 — Capabilities.** The seven capabilities of payments.md §7.
- [ ] **W5 — Handlers.** One per pinned task, on the generated types.
  - Deps: S1 pinned.
- [ ] **W6 — The consent effect.** `payment.authorize` through task consent.
  - Deps: S2.

## P1c: MPP and Stripe

- [ ] **M1 — The MPP adapter.** Parses the challenge, checks expiry and body
  digest, builds the credential, reads the receipt; Stripe charge only.
- [ ] **M2 — The Stripe client.** Our own, over the workspace HTTP client;
  restricted keys; the guard on every response.
- [ ] **M3 — The Stripe account rail.**
- [ ] **M4 — The Link rail.**
- [ ] **M5 — The seller sandbox run.**

## P1d: the agent

- [ ] **A1 — The MCP tools** and their guard classification.
- [ ] **A2 — Result codes** and the seller result mapping.

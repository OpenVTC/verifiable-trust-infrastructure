# Agentic payments in the VTA and VTC: implementation plan

**Status:** step 1 in progress on the `payments` branch (the `vta-payments`
core). Step 0's specification drafts and provider checks are not started.
**Companion to:** [payments.md](payments.md) (the design) and
[payments-tasks.md](payments-tasks.md) (the P0 and P1 checklist).
**Owner:** to be assigned
**Last updated:** 2026-12-15

---

## 1. Branch

All VTA and VTC payments work lands on the long-lived `payments` branch, not
`main`. Feature branches are cut from `payments` and merged back into it.
`payments` is rebased or merged from `main` regularly. Nothing reaches `main`
until the maintainers decide it should, and then as single-unit PRs in the
order of §2.

The `payments/*` Trust Task specifications are specific to agent payments.
For now they land in an Affinidi Trust Task repository, not
dtgwg-trust-tasks-tf, and reach this workspace as a pin in a new generated
crate, `vti-specs-payments`, whose `trust-tasks.toml` names that repository's
registry. No handler is written against an unpinned
type.

## 2. Steps

| # | Step | Lands as | Exit check |
|---|---|---|---|
| 0 | Specifications and provider checks: the `payments/*` family, the `payment.authorize` consent effect, the `VTI-PAY-*` chapter, the interface note with the seller gateway, and the checks in §4 | PRs to the Affinidi Trust Task repository (to be named) and to dtgwg-vti-spec; a results table in this note | Family published as `draft`; each check has a recorded result |
| 1 | **P1a, the core.** `vta-payments`: money, the card-number guard, the model, limits, the ledger, the rail interface, the simulated rail, the conformance suite | `payments` branch | The conformance suite passes on the simulated rail; clippy and docs checks pass |
| 2 | **P1b, storage and the spine.** Keyspaces, stores, audit vocabulary, the `payments` feature in `vta-service`, the handlers for the pinned tasks, capabilities, the consent effect | `payments` branch, after step 0 pins | A payment runs end to end on the simulated rail over a Trust Task |
| 3 | **P1c, MPP and Stripe.** The MPP checkout adapter (Stripe charge, HTTPS), the Stripe client, the Stripe account rail and the Link rail | `payments` branch, behind features | A VTA pays the seller gateway's sandbox by card |
| 4 | **P1d, the agent.** The `vta-mcp` tools: `payments_instruments`, `payments_budget`, `payments_pay` (which returns what the seller delivered), `payments_status`, `payments_cancel` | `payments` branch | An agent pays through MCP and never sees a token |
| 5 | **P2, protocols.** Mandate presentation, the network-token rail, UCP, Web Bot Auth, x402 with wallet links | later | payments.md §8 and the design page |
| 6 | **P3, VTC wallets.** Deployment modes, group cards, issued cards, recovery rules | later | |

Order rationale. Step 1 needs no specification, no provider and no key, so it
starts now and fixes the two things everything else rests on: the ledger that
cannot double-spend a limit, and the rail interface a provider is written to.
Step 2 waits for the pin because a handler is never written against a
hand-copied type. Step 3 waits for the provider checks because they decide
which Stripe rail exists.

## 3. Risks

| Risk | Effect | Answer |
|---|---|---|
| A third party cannot register as a Stripe Link client | Personal and community modes have no card rail | Card spending through a registered business VTC; x402 for the rest |
| Token issuance from a business Stripe account is not open in live mode | No Stripe rail at all | The network-token partner |
| The Affinidi Trust Task repository and its registry are not set up | No pin, so no handler | The core, the adapters and the router need no pin and go first |
| The `payments/*` family changes while `draft` | Re-pin and rework handlers | Handlers land after the family is published; pins are by digest |
| The seller gateway's identity and status lookup arrive late | No verified seller, no crash recovery against it | The first joint payment runs against its sandbox only |
| A card number reaches a log through a provider error body | Breaks rule 1 | The guard runs on every adapter result and every error string before it is stored or logged |

## 4. Provider checks

Each is run by the operator who holds the provider account. Results are
recorded here.

| Check | Passes when | If it fails | Result |
|---|---|---|---|
| Third-party access to Stripe Link wallets | We register as a client and receive token credentials, never card numbers | No card rail in personal and community modes | not run |
| Token issuance from a business Stripe account | Tokens issue in live mode under the preview terms | Network-token partner and issued cards only | **test mode only** (2026-12-15): a restricted test key issues, finds and revokes a token. Live mode not run |
| A token for a seller's Stripe profile | Each rail mints a token for the seller sandbox's profile and the sandbox charges it | The first joint payment uses whichever rail passes | **half** (2026-12-15): a token is minted for a test seller profile; no seller account was available to charge it, and the issuing account cannot charge its own token |
| Which Stripe API version issuance needs | One version is confirmed; Stripe's pages disagree | Pin the preview version | **passed in test mode** (2026-12-15): `2026-11-18.endive` is accepted for token issue, read and revoke, a setup-mode Checkout Session, and payment-method and event reads |
| Network-token partner onboarding | Terms and countries are workable and no card number is returned | Assess another partner | not run |
| Provider terms | Written confirmation that this use is allowed | Restrict card sharing in community mode | not run |

## 5. Milestone checks

- **P1a:** `cargo nextest run -p vta-payments`, the conformance suite on the
  simulated rail, `cargo clippy -p vta-payments --all-targets -- -D warnings`,
  `python3 scripts/check-docs.py`.
- **P1b:** a payment over a Trust Task on the simulated rail; every refusal
  test asserts the wire code, the typed error and the audit row; the same
  with the `payments` feature off compiles and serves nothing.
- **P1c:** one card payment to the seller sandbox, with the approval on the
  owner's device, the token minted for the seller's profile, and the receipt
  in history. A killed process between mint and receipt recovers without
  paying twice.
- **P1d:** the MCP tools return one of `paid`, `pending_approval`, `denied`,
  `needs_user`, `expired`, `try_later`, each with its next step.

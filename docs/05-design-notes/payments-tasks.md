# Agentic payments in the VTA and VTC: task checklist

**Status:** P1a in progress (K1 to K11 done on the `payments` branch). P0 and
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

- [x] **S1a — The `payments/*` family, phase 1 (draft, in this branch).**
  Fifteen tasks at 0.1 under `vti-specs-payments/specs/`, each with
  `spec.md`, `payload.schema.json` and invalid examples:
  `instruments/{enrol,list,get,suspend,resume,delete}`, `policy/set`,
  `mandates/{create,list,revoke}`, `pay`, `status`, `cancel`, `budget/usage`,
  `transactions/list`. `_shared/0.1/CONVENTIONS.md` states the family's
  rules, error codes and capabilities. An owner approves a waiting payment
  with a closed mandate (`mandates/create`) and denies it with `cancel`, so
  phase 1 needs no separate approval task. Built into a registry and pinned
  as the source `affinidi` by `scripts/build-payments-specs.sh`; generated
  by the new crate `vti-specs-payments`.
  - Verify: `scripts/build-payments-specs.sh` (builds, pins, checks);
    `cargo build -p vti-specs-payments`.
- [ ] **S1b — The family's own repository.** Move `specs/` to the Affinidi
  Trust Task repository, settle the Type URI authority
  (`https://trust-tasks.affinidi.com` is provisional), publish its registry
  and change the source from `path` to `url`.
  - Deps: the repository is named.
- [ ] **S1c — The rest of the family.**
  - Done: `scope/set` (an owner moves an instrument; `scope/get` is
    `instruments/get`), `receipts/get`, `transactions/export` (its own
    capability, `PaymentHistoryExport`, recorded before it is answered),
    `freeze` and `unfreeze` (decided 2026-12-16: an administrator of the
    context or an agent that may use the card freezes; only the owner
    unfreezes), `transactions/annotate` and `transactions/flag` (the owner's
    own note and flag on a payment, kept beside it and exported with it;
    neither changes the payment), `retention/{set,get}` (how long a receipt's
    document is kept; a pass every six hours removes those past it, never a
    payment and never a flagged payment's receipt), `providers/status` (the
    rails set up and whether each is ready, with the reason when not).
    Specified, pinned, served, in the SDK catalogue and the MCP
    guard.
    Verify: `cargo nextest run -p vta-service --features payments --lib -E
    'test(payments::tests) | test(conformance)'`.
  - Done as well: `credentials/{list,revoke}`: the owner sees the payments
    that may have a usable credential and stops one. The rail decides
    whether the charge or the revocation came first
    (`engine::revoke_credential`).
  - Not planned as tasks: `providers/configure` (a rail is set up in
    `[payments]` and an external account, which a task cannot change in a way
    that survives a restart in an enclave) and `credentials/request` (it
    would hand a credential to a client, which the design allows only for a
    client that is not an agent; nothing needs it yet).

- [x] **S2 — The `payment.authorize` consent effect.** In the family's
  conventions (`_shared/0.1/CONVENTIONS.md` §5): who is asked (the
  instrument's owner alone), the one effect and its members, what the signed
  decision binds (instrument, reference, agent, seller, amount and currency),
  and what a decision does (a closed mandate, or a denial, as the owner).
  - Open: the effect kind is not registered with the task-consent
    specification, so a consent surface that does not know it shows its
    `summary` alone.
- [ ] **S3 — The `VTI-PAY-*` chapter.**
  - Acceptance: a change proposal to dtgwg-vti-spec states the rules of
    payments.md §1 as requirements, the capabilities, and the audit events.
  - Deps: S1.

- [ ] **S4a — The seller's tasks** (decided 2026-12-16: Agent Pay and the
  VTA speak Trust Tasks over DIDComm; no MCP or HTTP client for it). Drafted
  and pinned: `payments/seller/{describe,quote,pay,status}/0.1`, sent by the
  VTA and never served. The adapter is built
  (`vta_payments::trust_task_checkout`, passing `checkout_conformance::run`)
  and wired: a DID target goes to it, carried end to end only by
  `operations::payments::seller_loop`. The seller test kit
  (`vta-payments/test-kit/seller/`: the signed requests the VTA sends, 24
  answer cases with what the VTA does on each, held to the adapter by
  `seller_test_kit_tests`) is ready to hand to Agent Pay. Agent Pay serves
  the four tasks on a development branch; its answers, read against the
  specifications on 2026-12-26, match them. **No run has been made.** One
  needs their gateway deployed in test mode with a mediator, a surface that
  admits the VTA's DID, and a seller's Stripe test account; both on one
  mediator, since their gateway answers through its own mediator without a
  forward. It takes DIDComm only and answers on the document's thread, which
  the VTA did not match until 2026-12-26 (`payments_seller_tsp` now pays a
  seller over each transport). A seller DID holding a percent-encoded port is refused by `Target::parse`.
  Open also: a delegation-chain member if a surface needs one.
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

- [x] **K8 — The other four adapter interfaces.** `checkout`
  (`CheckoutProtocol`, `Quote`, and `Quote::same_terms` for a quote fetched
  again after a slow approval), `mandate` (the internal model, `covers`, and
  `MandateFormat` over a seller's view only), `wallet_link` and `identity`.
  The checkout interface is provisional until S4 is agreed.
  - Verify: tests that a fresh quote differing in seller, provider account,
    identity or amount does not have the same terms, that a closed mandate
    covers exactly one payment, and that a seller is never shown an open
    mandate.

- [x] **K9 — The router.** `router::route` chooses rails for a payment from
  the descriptors: enrolment, deployment mode, currency, credential kind, and
  whether the provider prompts. Each unusable rail says why.

- [x] **K10 — A simulated seller.** `SimulatedSeller`, a `CheckoutProtocol`
  with no seller behind it and scripted outcomes (declined, review, lost
  answer, already used, outage), and `checkout_conformance::run` beside the
  rail suite.
  - Verify: the suite passes on the simulated seller and fails a seller that
    forgets a payment it charged.

- [x] **K11 — The payment engine.** `engine::advance` moves one
  `PaymentRecord` a step at a time: quote, authority, hold, rail, credential,
  seller, record. The record is all a caller stores between steps, and never
  holds a credential's secret. A hold is released only once no credential can
  still be charged.
  - Verify: `engine_tests`: paid end to end inside an open mandate and after
    an approval; a lost answer at the rail and at the seller each end in one
    credential and one charge; a decline revokes the credential and returns
    the budget, and not while the provider is down; a slow approval is paid
    on a fresh quote with the same terms and goes back to the owner when the
    price changed.

## P1b: storage and the spine

- [x] **W1 — Keyspaces and stores.** `payments_instruments` (instruments
  with their limits, mandates) and `payments_ledger` (each instrument's
  ledger and payments, in one keyspace so a step is one batch), both backed
  up, with key layouts and the DID- and context-deletion answers.
  `vta_payments::store::PaymentStores`, whose `commit` writes a step only if
  the ledger is unchanged since it was read.
  - Verify: `cargo test -p vta-payments store`, `cargo test -p vta-keyspaces`.
- [x] **C1 — SDK client and `pnm payments`.** `vta_sdk::client::payments`
  (one method per pinned task, generated payload in and generated response
  out) and `pnm payments {providers,cards,mandates,pay,status,cancel,history,
  credentials}` over it (`vta_cli_common::commands::payments`). Requests are
  built as the generated payload types, so a flag the schema refuses is
  refused before sending.
  - `pnm payments cards authorize` (2026-12-26): the owner hands over the
    address an account-link provider sent their browser to
    (`payments/instruments/authorize`), prompted for without echo.
  - Verify: `cargo test -p vta-cli-common payments`; the client against the
    real router, `cargo nextest run -p vta-service --features payments --test
    it -E 'test(payments_client)'`. `pnm payments` itself has not been run
    against a live VTA.
- [x] **W8 — Freeze, after review** (2026-12-16, four decisions).
  - A freeze asks each rail to revoke the credential of every payment under
    way; an unused one ends the payment and returns its budget, a charged one
    runs its course (`credentialsRevoked`).
  - A freeze fails towards stopped: it proceeds without its audit row or a
    reachable rail, with a `security_alert`. Design note §5, *Which way a
    task fails*, classifies every task; `cancel`, `mandates/revoke`,
    `instruments/suspend` and `credentials/revoke` follow the same rule
    (decided 2026-12-17, `actions::STOPS`).
  - Unfreezing follows the instrument's approval rules: without rules that
    all say `never`, it is put to the owner's device and lifted only on an
    approval with a verified proof (`payment.instrument.unfreeze`).
  - The owner is told of a freeze by a one-way signed notice the VTA sends,
    `payments/instruments/frozen/0.1` (pinned; 28 pins, 27 served).
  - Open: no wallet app sends proofs or shows the notice yet, so a card with
    default rules cannot be unfrozen in practice until one does.
- [ ] **W7 — What deletions do.** Decided at the payment, not at the
  deletion, so a deletion by any path (a task, the offline CLI, a restore)
  binds the next payment with no hook to forget.
  - Done: `service::Directory` (the host's contexts and access list). A new
    payment is refused `instrumentNotFound` unless the instrument's owner
    still holds a live entry and, for a scope naming a context, that context
    exists and is no newer than the scope (`InstrumentRecord::scope_since`):
    a context created again at the same path inherits no instrument. A
    payment already begun runs its course. Enrolment into a context that is
    not there is refused.
  - Done: a mandate binds the agent's access-list entry that existed when it
    was issued (`Mandate::binds_entry_made`, against `AclEntry::created_at`,
    to the second): an entry deleted and granted again pays under none of the
    old mandates and is put to the owner like any agent without one. A key
    rotation (`acl/swap-key`) or a hand-off rollover carries the rotated
    identifier's instruments and the mandates given to it
    (`Payments::carry_identity`, called beside the collection claims and the
    key namespace; a carried mandate is bound at the carry).
  - Open: a payment begun before an agent's rotation keeps the old agent
    identifier, so the successor cannot continue or read it (the owner can);
    reconciling each instrument against its rails' events after a restore,
    which waits on `Rail::events`.
  - Deps: W5.
- [x] **W2 — Audit vocabulary.** `service::actions`: ten `payments.*`
  dotted actions in the chained audit sink, written before the change and
  failing closed; a refusal is recorded as `denied`. A payment's row is
  written before its step is committed, and names the reference, the states,
  the amount and the seller, never a credential.
- [x] **W5a — The tasks over the core.** `service::Payments`: one method per
  pinned task, generated payload in and generated response out. Capability
  and ownership checks (only the owner changes an instrument; an instrument a
  caller cannot reach does not exist for it), the wire mapping, and the loop
  that carries `payments/pay` forward with the compare-and-set commit.
  - Verify: `cargo test -p vta-payments service_tests`.
- [x] **W3 — The `payments` feature.** `vta-service` feature `payments`, off
  by default (`vta-payments`, `vti-specs-payments`, `vti-specs/payments`);
  `AppState.payments` (`operations::payments::PaymentsState`); `[payments]`
  in `vta-config`; a feature-flags row and a CI clippy step.
- [x] **W4 — Capabilities.** Seven `payment-*` capabilities in
  `vti_common::acl::Capability`, all **additive**: no role derives one, so an
  administrator does not spend, or see spending, by being an administrator,
  and only a super-admin can grant one.
- [x] **W5b — Dispatch.** `trust_tasks/payments.rs`: fifteen rows in the
  dispatch table, the `Caller` built from the stored ACL entry and the
  caller's context scope, and `ServiceError` mapped to the framework's codes
  and to the family's, each sent only where its task declares it. Conformance
  witnesses for all fifteen.
  - Verify: `cargo nextest run -p vta-service --features payments --lib -E
    'test(payments) | test(census) | test(every_)'`.
- [x] **W5c — The catalogue and the guard.** The family is pinned by default
  in `vti-specs` (served only behind the feature, as `hcp/*` is).
  `vta_sdk::trust_tasks` has a constant per task, `PAYMENTS_URIS`, and the
  family in `ALL_URIS`; `retry_safety` classifies each (`pay` is retry safe:
  its `reference` is its key). The MCP guard knows the one family outside
  `trusttasks.org` by its whole prefix and classifies every task by its own
  slug (`pay` mutating; `instruments/delete` and `mandates/revoke`
  destructive), so `vta_call` reaches a VTA that serves them.
- [x] **W6 — The consent effect.** `trust_tasks/payments/approval.rs`: a
  `pay` left `awaitingApproval` raises one `task-consent/request` bound to
  the instrument's owner, with the `payment.authorize` effect; the
  `task-consent/decision` handler hands the owner's verified decision to
  `approval::consent_decided`, which gives a closed mandate for exactly that
  payment (or denies it) as the owner, through the owner's own tasks. The
  approval's grant is spent there.
  - Verify: `cargo nextest run -p vta-service --features payments --lib -E
    'test(payments::tests)'` (approval, decline, and another holder of
    `PaymentPay` approving nothing, each with a signed decision).
  - Not tested: the push reaching a real device.
  - Deps: S2.
- [x] **W6b — Proof that the owner was there.** Per card and currency
  (`ApprovalPolicy`: `always`, `above` an amount, `never`; absent = always),
  set with `payments/policy/set` and at enrolment, returned by
  `instruments/get`. `approval::check_proof` verifies a passkey assertion
  (the device's enrolled passkey, else a passkey of the owner's DID), a
  second decision by the device's hardware or passkey-sealed key, or a
  VTA-checked PIN, before the decision is recorded. Conventions §5 item 7.
  - Verify: `cargo nextest run -p vta-service --features payments --lib -E
    'test(payments::tests)'` (the rule by amount; a refused approval leaves
    the payment waiting; each of device passkey, hardware key and PIN, with
    a wrong proof refused first).
  - Not tested: a passkey of the owner's own DID (needs an owner whose
    `did:webvh` carries a passkey method); the passkey-sealed key (same code
    path as the hardware key); any real wallet sending a proof.
  - Open: no wallet sends one yet (`vta-mobile-core`, Keyring, the browser
    plugin), so a card left at the default cannot be approved on a device
    until one does; the owner can still give a mandate by task.

## P1c: MPP and Stripe

- [x] **M1a — MPP on the wire.** `vta_payments::mpp`: reads a `Payment`
  challenge and a Stripe charge request, builds the credential (the
  challenge echoed exactly, the token and the payment reference as
  `externalId`), reads the receipt and the problem types. No HTTP, no key.
  Written against draft-httpauth-payment-01 and draft-stripe-charge-00.
  - Verify: `cargo test -p vta-payments mpp`.
- [x] **M1b — The MPP adapter.** `mpp_checkout::MppCheckout`, a
  `CheckoutProtocol` over `http::HttpFetch`: fetches the seller's 402 over
  HTTPS only, takes the card-charge challenge among several, sends the
  credential, and reads the answer (a receipt for this payment is paid; a
  served answer without one, or a 403, is unknown and settled by the rail;
  problem types map to expired, already used and declined). It refuses a
  challenge with a body digest, since it sends no body. The paid resource is
  kept for `take_delivery`, once.
  - Verify: `cargo test -p vta-payments mpp_checkout`.
- [x] **M1c — `HttpFetch` over the workspace client.**
  `operations::payments::ForeignFetch`, on the foreign-fetch profile (public
  addresses only, no redirects, bounded time, a 1 MiB body). Not exercised
  by a test: it needs a public HTTPS seller.
- [x] **M1d — Configure the Stripe rail.** The restricted key is the secret
  of an external account: `vta-external` serves the specification's
  `static-secret` model with one driver, `stripe-shared-payment-token`
  (`static_secret.rs`; never brokered, so nothing is issued to a consumer).
  `[payments.stripe]` names the account, and
  `operations::payments::StripeAccountRail` reads the key from it at each use:
  unavailable until an active account holds a restricted key, and again after
  a restore, which does not carry secrets.
  - Verify: `cargo nextest run -p vta-service --features payments --lib -E
    'test(operations::payments)'`; `cargo test -p vta-external static_secret`.
  - Not tested: `external/accounts/create` and `secret/set` for the new model
    through their handlers.
- [x] **M2 — The Stripe client.** `stripe::StripeRail::call`: our own, over
  `HttpFetch`; restricted keys only (a secret key is refused at
  construction); the API version pinned; the guard on every response.
- [x] **M3 — The Stripe account rail.** `stripe::StripeRail`: enrolment on
  Stripe's hosted page, a Shared Payment Token limited to the seller, amount
  and expiry under the payment's reference as the idempotency key, revoke,
  and lookup by repeating the request (`Rail::lookup_request`).
  **Written from the published reference and not run against Stripe.** The
  open points are marked `UNVERIFIED` in the module: the API version, the
  unit of `max_amount`, `expand[]=setup_intent`, where a charge id comes
  from, and reading token events. `conformance::run` has not been run on it.
  - Verify: `cargo test -p vta-payments stripe` (a scripted `HttpFetch`).
- [ ] **M4 — The Link rail.** Built, host side included, and ended with its
  instrument or its owner's DID ([payments-link-rail.md](payments-link-rail.md)
  §5, §6). Not run against Link.
- [ ] **M5 — The sandbox run.** `conformance::run` on `StripeRail` and an
  MPP payment end to end against a Stripe sandbox; settle every
  `UNVERIFIED` point.
  - Done (2026-12-15, test mode, a restricted key): the rail issues a token,
    answers a repeat with the same token, finds it again from a new process,
    revokes it and reads it revoked; a second revoke and an unknown payment
    method are refused as the rail reads them. Run it with
    `cargo nextest run -p vta-service --features payments --lib --run-ignored
    only -E 'test(the_stripe_rail_issues)'` and `STRIPE_RESTRICTED_KEY`,
    `STRIPE_TEST_PAYMENT_METHOD`, `STRIPE_TEST_SELLER_PROFILE` set.
  - Seen by hand: the API version is accepted; a setup-mode Checkout Session
    opens and reads back with its setup intent expanded; the restricted key
    lists `shared_payment.issued_token.*` events at `/v1/events`.
  - Open: a completed enrolment (a person finishes the hosted page); a
    charged token (it needs a seller account whose network profile the token
    names; the issuing account cannot charge its own token), so the "used"
    state, the charge event and the amount's unit are unconfirmed;
    `conformance::run`; MPP end to end; `Rail::events`.

## P1d: the agent

- [x] **A1 — The MCP tools** and their guard classification. `vta-mcp` has
  `payments_instruments`, `payments_budget`, `payments_pay`, `payments_status`
  and `payments_cancel`, each gated under its task's Type URI; the other ten
  tasks are reached through `vta_call`. Classification is W5c's.
    The plan's `payments_can_pay` is `payments_instruments` with
    `payments_budget`, and its `payments_fetch` is `payments_pay`, whose
    answer carries what the seller delivered.
  - Not tested: a tool call end to end against a VTA serving payments.
- [x] **A2 — Result codes.** Each payment answer from a tool carries `guidance`,
  what the model should do for that state (`payment_next`): ask again under
  the same reference while it is unfinished or its state is unknown to the
  bridge, never retry a denial unasked, and treat a delivery as untrusted.
  - Open: the seller result mapping (a seller's own problem types as the
    agent sees them) waits on the seller interface note, S4.

## P3: community instruments

Design: payments.md §10, *Who governs a community instrument*.

- [x] **C1 — Governance in the core.** `InstrumentRecord::governance`
  (context, `approvals`, `paymentApprovals`), `Directory::administrators_of`,
  and `owned` resolving who decides: the owner, the one administrator, or a
  quorum (`ServiceError::NeedsApprovals`). Stops by any one administrator.
- [x] **C2 — The wire.** `governance` on `instruments/enrol` and on
  `Instrument`; the host's `VtaDirectory::administrators_of` (live admin
  entries whose act scope covers the context); `governance/set/0.1`
  (decided under the governance before it, as `Widens`; to a community
  only by one of its administrators; back to one person, the issuer; an
  unchanged request answered without collecting approvals);
  `pnm payments cards governance`.
- [x] **C3 — Collecting approvals.** `approval::{Quorum, ask_administrators}`:
  a change that needs more administrators is answered held
  (`trust-task-next-step`, resubmit) and put once to the context's other
  administrators as a consent request bound to the request's digest
  (approver set `…instrument-administrators`, whose members are the
  context's administrators when each decision arrives; effect
  `payment.instrument.change`). The same request sent again spends the
  approvals, counted against who governs then; a change not made hands them
  back. Unfreezing a card that also needs proof: C5.
- [x] **C4 — A waiting payment** put to every administrator: one consent
  request to all of them (approver set `…instrument-administrators`,
  `min_approvals` = `paymentApprovals`, at most as many as there are);
  applied as a closed mandate under `Change::Pays`, which takes
  `paymentApprovals` rather than `approvals`; a decline from any one denies
  it, as an administrator may `cancel`.
- [x] **C5 — What every governor sees.** Done: the frozen notice goes to
  every administrator; an unfreeze needing proof is put to the administrator
  who asked, once the quorum approved (the approvals stay unspent until the
  proof arrives). The freeze record is shown to every administrator
  (`Payments::shown`). History, receipts, the export, mandates and
  credentials are read by whoever decides for the card now
  (`Payments::decides`), as its owner reads them; an administrator who left
  reads nothing more (2026-12-17).
- [x] **C6 — `pnm payments cards enrol --community`** (`--approvals`,
  `--payment-approvals`; the context is `--scope`'s) and the guide; every
  `pnm payments` command answers a held change with what to do next
  (`held_for_approval`), not an error.

### P3b: community cards in a VTC

Design: payments.md §10, *Community cards in a VTC* (decided 2026-12-17).

- [x] **V1 — Per-mandate budgets at the VTA, and `mandateId` on `pay`.** An
  open mandate's limits count only its own payments; `pay` names the mandate
  it draws on.
- [x] **V2 — The VTC's draft tasks** (`payments/community/*` in
  `vti-specs-payments`): governors' `cards/{enrol,list,limits,freeze,unfreeze,delete}`,
  `groups/{open,close}`, `transactions/list`, `approvals/decide`; members'
  `mine`, `pay`, `status`.
- [x] **V3 — The VTC's side.** Feature `payments` in `vtc-service`;
  capability `vtc.payments.manage` with qualifier `card:<id>`; keyspace
  `community_payments` (backed up); the consent-gated acts
  (`Act::ChangePaymentCard`, five action-list kinds); the VTA calls through
  `VtaLink`. Stops hold locally first; owed revocations retried at the next
  change. `vtc-service/tests/it/community_payments.rs` (eight, a stand-in VTA).
- [x] **V4 — `cnm payments …` and `vtc-mcp` tools.** `vtc_client::payments`
  (every task, schema-checked); `cnm payments` (`limits-init` offline, `cards`,
  `groups`, `transactions`, `decide`); `vtc-mcp` sends them through `vtc_call`
  and serves `docs/03-vtc/payments.md` as `vtc://guide/payments`.
- [x] **V5 — The admin console and member portal pages.** Console *Payment cards*
  (governors: enrol, limits, groups, approvals, freeze, lift, delete); portal `#/payments`
  with the portal key scoped to `payments/community/{mine,status,pay}`; a portal payment
  names `maxAmount` and waits for the member's own step-up on their device (hand-off link
  for Keyring / the browser plugin). `payments/pay` gained `maxAmount` (`overMaxAmount`).
  Open: Keyring's screen for a payment step-up, and its (and the browser plugin's)
  enrolment of a member's approval device.
  - Done (2026-12-18, decided by the user: "that is for them to manage"): members
    enrol and remove their own approval devices, `payments/community/approvers/
    {enrol/start,enrol/finish,list,revoke}/0.1` (50 pins). Payments-only: kept out
    of every step-up approver read (`live_approvers`), offered only by the member's
    payment step-up. Portal: *Your approval devices* (list, remove). Verify:
    `community_payments::a_member_enrols_their_own_payment_approver_and_it_answers_only_their_payments`.
  - Done (2026-12-26): a community finishes linking an account,
    `payments/community/cards/authorize/0.1` (53 pins), in `cnm` and the console.
    Verify: `community_payments::end_to_end::a_community_finishes_linking_a_card_and_keeps_no_code`
    and the refusals beside it.
- [x] **V6 — End to end**: a VTC and its VTA with a simulated seller.
  `vtc-service/tests/it/community_payments.rs` `end_to_end`: the community signs to a real
  VTA (`MockVta`, payments on) as its own DID; enrol, open a group, a payment captured at the
  seller's price, one over the group's limits denied (`overBudget`), one in a currency the
  group's mandate does not cover waiting for a governor and captured after the decision, a
  member's `maxAmount` below the price denied, and a freeze refusing the next payment. It
  found the guides saying an over-limit payment waits for approval; the VTA denies it
  (`mandates/create` rule 1), and the guides and portal now say so.

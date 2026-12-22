# Agentic payments in the VTA and VTC: design

**Status:** draft design on the `payments` branch. Nothing here is on `main`,
and no specification text is filed yet ([payments-plan.md](payments-plan.md),
step 0).
**Companion to:** [payments-plan.md](payments-plan.md) (steps, milestones,
risks) and [payments-tasks.md](payments-tasks.md) (the P0 and P1 checklist).
**Owner:** to be assigned
**Last updated:** 2026-12-15

An AI agent working for a person, a family or a company needs to pay for
things. This note says how the VTA becomes the wallet that pays on the agent's
behalf, under limits the owner signed, without any VTI component ever holding
a card number.

---

## 1. Rules that do not bend

1. **No card number, anywhere.** No VTA, VTC, MCP bridge, CLI, log, audit row
   or backup holds, relays or displays a card number, an expiry date or a
   security code. A card is enrolled on the owner's device straight to the
   payment provider. The VTA stores the provider's reference, the brand and
   the last four digits. Credentials are provider tokens that carry their own
   limits. A provider product that hands back a card number, even a
   single-use one, is not used.
2. **The agent never holds a credential.** The VTA completes the payment
   itself ("proxy-pay"). An agent gets a result, never a token.
   `payments/credentials/request` exists for non-agent clients and refuses an
   agent.
3. **Only the owner manages a payment method.** Enrolment, limits, scope and
   removal need the owner's device. An agent can lower a limit and can never
   raise one.
4. **One ledger per payment method.** Limits, holds and freezes sit on the
   payment method, above every provider under it, so moving to another
   provider cannot spend a limit twice.
5. **Fail closed.** A provider that cannot be reached, an outcome that is not
   known and a record that cannot be audited all refuse or hold; none pays.
6. **Tokens only in version 1, in every deployment mode,** including a
   registered business that declares a PCI-compliant environment.

## 2. The model

| Term | Meaning |
|---|---|
| Instrument | A payment method: an owner's card, a card issued to a group, or a stablecoin account. The unit of ownership, limits, freeze and history |
| Rail | A provider path that can turn an instrument into credentials (Stripe Link, a Stripe account, a network-token partner, x402) |
| Credential | A provider token for one payment, limited to an amount, a seller and an expiry |
| Mandate | The owner's signed authority to spend: open (a budget for unattended spending) or closed (one payment) |
| Payment | One attempt to pay, keyed by the caller's `reference`, moving through the lifecycle in §5 |
| Hold | Budget reserved for a payment that has not finished |

An instrument is bound to a scope: the whole VTA, a context, or a context and
everything under it. A child context can only narrow what its parent allows
(the `ContextPolicy` intersection rule).

## 3. Plug-in architecture

The core knows no provider. It reaches the outside through five kinds of
adapter, each compiled in behind a cargo feature and selected by
configuration. There are no plug-ins loaded at run time: an adapter runs with
payment authority, so it is reviewed code in this repository.

| Adapter | Job | First adapters |
|---|---|---|
| Rail | Enrol, mint and revoke credentials, look a payment up, report charges | Simulated, Stripe Link, Stripe account |
| Checkout protocol | Fetch and verify a seller's request, complete it, read the receipt | MPP (Stripe charge), then UCP, ACP, x402 |
| Mandate format | Internal mandate to a signed external document and back | AP2 v0.2, Verifiable Intent |
| Wallet link | A limited, revocable right to spend from an owner's stablecoin wallet | Coinbase, Safe |
| Agent identity | Sign outbound requests so a seller can recognise the VTA | Web Bot Auth (RFC 9421) |

Every adapter describes itself (`RailDescriptor` and its siblings): a
reverse-domain id, the credential kinds it produces, the limits the provider
enforces itself, whether the provider prompts the owner on each payment, how
charges are reported, the hosts it calls and the deployment modes that may use
it. The router and the apps read the description. Nothing in the core names a
provider.

The core wraps every adapter call: the idempotency key, a timeout, an audit
row, and a check that nothing shaped like a card number came back
(`vta_payments::guard`). An adapter gets its own secrets and an HTTP client
that reaches only its declared hosts. It never sees the ledger, the policy
engine, another adapter's secrets or a VTA key.

The crate is `vta-payments`, a subsystem crate below the spine behind
`vta-service`'s `payments` feature, off by default
([vta-service-decomposition.md](vta-service-decomposition.md)). The simulated
rail ships with the core, as the reference implementation and so every flow
runs with no provider account. `vta_payments::conformance` is the shared test
suite every rail passes.

## 4. Limits

A policy holds, per currency: a largest single payment, an amount per day,
week and month, and a count of payments per day, week and month. Windows are
calendar periods in UTC (the week starts on Monday). A payment in a currency
the policy does not name is refused; there is no conversion in version 1.

A payment is authorised against the ledger in one step: every window is
checked with the held and captured amounts in it, and the hold is written in
the same step, so two requests cannot both pass on the same remaining budget.
A hold counts in full until it is captured, released or expires.

## 5. Lifecycle

```text
requested → awaiting_approval → held → submitted → captured → refunded
                    │             │         │           └────→ disputed
                    └→ denied     └→ released└→ failed
                    └→ expired               └→ unknown → (lookup) → captured | failed
```

- `reference` is the caller's own value and the idempotency key end to end,
  the seller included. A repeat with the same reference and the same terms
  returns the first payment. A repeat with different terms is refused.
- `unknown` is a state, not an error. The VTA never pays again while an
  outcome is unknown; it asks the rail and the seller first
  (`Rail::lookup`, the seller's status lookup).
- A payment counts in the windows of the moment it was authorised, and a
  refund returns budget to those windows.

### Which way a task fails

Every task that changes something is refused when its audit row cannot be
written or a subsystem it needs is down. That is the right default: a change
nobody can account for does not happen. It is the wrong answer for a stop.
Refusing a freeze because the audit log is down leaves the card spending,
and a party that wants it to keep spending has every reason to take the log
down first.

So each task has a safe direction, and fails towards it:

| Task | When audit or a rail is down | Why |
|---|---|---|
| `freeze`, and the revocations it makes; `cancel`, `mandates/revoke`, `instruments/suspend`, `credentials/revoke` (decided 2026-12-17) | goes ahead; alert raised; a freeze keeps who, when and why on the card | each can only reduce what may be spent |
| `pay`, `mandates/create`, `unfreeze` (which also needs the owner proven present where the card's rules ask), `resume`, `policy/set`, `scope/set`, `instruments/enrol` | refused | each can start or widen spending |
| reads | answered; `transactions/export` refused | an export takes records out and must be accounted for |

A new task states which row it belongs to in its specification. The stops are
one named list in code (`vta_payments::service::actions::STOPS`): an action not
on it is refused without its row whatever the caller asks.

## 6. Approvals

A payment inside an open mandate needs no prompt. Anything else is a task
consent ([approvals-convergence.md](approvals-convergence.md)): the effect is
`payment.authorize`, the owner's device shows the seller and the amount the
VTA fetched and verified itself, and the signed decision is a closed mandate.
Text an agent wrote is never what the owner approves.

Some rails prompt the owner themselves on every payment (Stripe Link). The
descriptor says so, and the router does not offer such a rail for unattended
spending.

## 7. The Trust Task family

`payments/*`, specified before any handler exists here. The family is
specific to agent payments, so for now it lives in an Affinidi Trust Task
repository and not in dtgwg-trust-tasks-tf; it is pinned from that
repository's registry by a generated crate of its own, `vti-specs-payments`
(each generated crate names its registry in `trust-tasks.toml`). Which
repository is open (§12). The tasks: `instruments/{enrol,list,get,update,suspend,resume,delete}`,
`scope/{set,get}`, `policy/{set,get}`, `mandates/{create,list,revoke}`,
`quote`, `pay`, `status`, `credentials/{request,list,revoke}`,
`budget/usage`, `transactions/{list,get,annotate,flag,export}`,
`receipts/get`, `retention/{set,get}`, `freeze`, `unfreeze`,
`providers/{configure,status}`. No schema names a provider.

New capabilities: `PaymentInstrumentRead`, `PaymentInstrumentManage`,
`PaymentPolicyManage`, `PaymentPay`, `PaymentRequest`, `PaymentHistoryRead`,
`PaymentHistoryExport`. The requirement identifiers are `VTI-PAY-*`, drafted
with the family (payments-plan.md, step 0).

## 8. Paying over MPP

MPP (the HTTP 402 "Payment" scheme, `draft-httpauth-payment`) is the first
checkout protocol, limited to `method="stripe"`, `intent="charge"`, over
HTTPS. It is how a VTA pays an Agent Pay seller by card.

1. The VTA requests the resource itself and receives 402 with a challenge:
   amount, currency, expiry and the seller's Stripe profile.
2. It verifies the seller's signed identity, checks policy and places a hold.
   Outside a mandate, the owner is asked.
3. If the approval outlasted the challenge, it fetches a fresh one for the
   same request. Seller, amount and currency must match what was approved, or
   the payment goes back to the owner.
4. The rail mints a Shared Payment Token for that seller profile, amount and
   expiry.
5. It retries with the challenge echoed unchanged and the token. The payment
   `reference` travels as `externalId`.
6. The seller charges the token and returns a receipt.

Plain MPP has no signed seller identity, no status lookup and unsigned
receipts. Those come from the seller gateway and are recorded in the interface
note agreed with it (payments-plan.md, step 0).

## 9. History and privacy

A record holds the payment, its states, the seller as verified, the mandate
or approval that authorised it and the receipt. It never holds a credential.
Who sees a record follows the scope the instrument is bound to; in a VTC a
member sees their own payments and the payment owner sees all of them, and
members are told so. Retention is set per instrument, and a deleted record
leaves the audit row that it existed.

## 10. Deployment modes

| Mode | Who runs it | Card rails |
|---|---|---|
| Personal | One person | Stripe Link (prompts every time) |
| Community | A family or group, through a VTC | Stripe Link on the owner's card |
| Registered business | A business registered with a provider | Its own Stripe account, a network-token partner, issued cards |

A mode is checked at start-up, and a rail declares the modes it serves.

### Who governs a community instrument

Decided 2026-12-16: it follows the community's administrator structure.

A community instrument is held by the community's VTA and names a context.
Its **governors** are the administrators who may act in that context, read
from the access list at each request, never copied onto the instrument.

| Administrators of the context | Who decides |
|---|---|
| One | That administrator, alone, exactly as an owner does |
| Two or more | A change needs `approvals` distinct administrators, the one asking included. Set per instrument, 2 at least, 2 by default |
| None | Nobody. The instrument pays nothing until there is one |

So a family with one parent administering works like a personal card, and
the same card asks for a second administrator the day a second one is added,
with nothing to reconfigure.

Which requests need the approvals follows the failure direction above:

- **Needs the approvals**: anything that starts or widens spending
  (`policy/set`, `scope/set`, `mandates/create`, `unfreeze`,
  `instruments/resume`, `retention/set`, `instruments/delete`).
- **Any one administrator**: anything that only stops (`freeze`,
  `instruments/suspend`, `mandates/revoke`, `credentials/revoke`, `cancel`),
  and every read an owner has.
- **A payment waiting for approval** is put to every administrator and needs
  `paymentApprovals` of them (1 by default), each proven present where the
  instrument's approval rules ask.

The administrator who enrolled the payment method stays recorded as its
`owner`: the provider's link is theirs and decision 4 holds them to answer
for the spending. That record gives them no say beyond any other
administrator's.

Approvals are collected with task consent, as every other multi-party
decision in the VTA is: the request is answered as held, the other
administrators are asked on their devices, and the administrator who asked
sends it again once enough have approved.

### Community cards in a VTC

Decided 2026-12-17. A VTC's community card is held at the community's VTA
like any card, with one difference in who owns it: **the VTC's own DID is the
card's single owner** at its VTA. Everything the community decides is decided
in the VTC, by its administrators, through its action list; the VTA sees one
owner and enforces the money.

| Question | Answer |
|---|---|
| Who governs a card | The VTC's administrators who hold `vtc.payments.manage` for it (unqualified, or `card:<cardId>`). A change that starts or widens spending (enrol, limits, opening a card to a group, unfreeze, resume, delete) is a VTC consent-gated act: the requester's step-up, then the community's consent threshold of the other administrators who may approve `vtc.payments.manage` (read off approve scope, as every VTC consent is), or the requester alone in single-administrator mode. Any one governor stops (freeze, close a group, cancel). |
| Who spends | A group the card is opened to. Each such group has its own open mandate at the VTA, given to the VTC's DID, with that group's limits and sellers, so the VTA's ledger counts the group's spending against the group's budget and the card's. A member of the group asks the VTC to pay (`payments/community/pay`); the VTC checks the member's live membership and sends `payments/pay` as itself with the group's `mandateId`. |
| A payment outside the group's mandate (a currency, seller or date it does not cover; one over its limits is denied, `overBudget`, never sent for approval) | Waits. Any one governor decides it (`payments/community/approvals/decide`, step-up bound to it): approving sends the closed `mandates/create` for exactly that payment, declining sends `cancel`. The member's agent sends the same request again to carry it on. |
| What a member sees | The cards open to their groups (label, brand, last four), and their own payments. Never another member's. |
| Paying from the member portal | The portal's sign-in key (`K_b`) reads `mine` and `status`, and may send `pay` only with a `maxAmount` and the **member's own operation-bound step-up** (decided 2026-12-17): the VTC refuses the first ask with `details.stepUpRequest` and, where the member holds an approver, `details.stepUpHandoff`; the member's wallet (Keyring, the browser plugin) reads it by the `step-up` link and answers as the member, with the evidence of one of the member's own factors; the identical request sent again spends the step-up and pays once. What the device shows names the card, group, target and ceiling. A member with no factor is told to enrol an approval device or pay from their agent. A sign-in key never spends alone (CONVENTIONS rule 9). |
| A member's approval devices | Decided 2026-12-18: the member enrols and removes their own (`payments/community/approvers/{enrol/start,enrol/finish,list,revoke,notices}`), no administrator involved. Enrolment is signed with the member's own DID, never the portal key, and the device proves possession with an `attest/0.2` `enrol` statement. Anchored on the member's DID, so it is **not** a VTI-APV-016 step-up approver: it answers only the member's own `payments/community/pay` step-ups (offered only by `payment_factors_of`, matched against the offer), never an administrative act, never counts as a held factor (no self-service step-up enrolment from it) and never displaces an administrator's passkeys. What it guards against is the sign-in key, which cannot sign as the member. The portal may list and remove (a stop), never enrol. One rebinding is allowed: the member's live payment approver enrolled again as **their** step-up approver (invite, self-service, install), behind that enrolment's own anchor and proof — a wallet keeps one approver key per community, so a member who becomes an administrator must not be stuck. Never to another subject, never back down, never after removal. CONVENTIONS rule 10. Hardened 2026-12-22 after Keyring's review (fixes A–D): (A) only the first enrolment rests on the member's DID alone; every later one is held (`enrol/finish` rule 7) for an operation-bound step-up offered to the member's live payment approvers only (`bound_step_up::redeem_or_request_by_payment_approver`, no passkey) and bound once the same request is sent again; (B) every enrolment, held enrolment and removal is a notice (`paynote:` in `step_up_approvers`, ninety days) read by the approvers themselves with `approvers/notices`, signed by their own `did:key` — pull, because nothing can push to an approver device; (C) each binding records a digest of the member's DID-document keys, and a read that finds them changed removes every payment approver (`removedBy: keysChanged`, `payment_approvers::reconcile`); and, added to close A, a 72-hour cooling-off after the last approver is removed by any cause (`payments:enrollmentCoolingOff`), so a taken DID cannot clear the devices and enrol its own at once. Its cost: a member who rotates their own keys waits 72 hours to enrol again. (D) `memberStepUp` (CONVENTIONS rule 11). |
| A member's own payments | Signed with the member's own DID they need no step-up (rule 9 guards the sign-in key) — unless the card or the group sets `memberStepUp`, `always` or `above` an amount (decided 2026-12-22, fix D; off by default). Then the payment names `maxAmount` and takes the member's step-up as a portal payment does. A card's and a group's settings combine as the stricter; `above` amounts in two currencies combine as `always`. |
| What a governor sees | The card, its groups and their mandates, and every payment with the member and group it was made for. |
| What the VTA holds | The card, its limits, one mandate per open group, and the payments under the VTC's DID. The VTA does not know the VTC's members: the member and group of a payment are the VTC's records, kept beside the reference it sent. |
| Approval rules at the VTA | `never` for each currency: the VTC's owner is a service that cannot prove presence on a device. The governors' step-up in the VTC is the presence proof, and it is bound to the operation before the VTC sends anything. |

The VTC needs, at its VTA, an entry holding the seven `payment-*`
capabilities in the context its cards are scoped to (`[payments] context`,
default the VTC's own context). It never holds a VTA administrator entry: its
authority over a card is that of the card's owner and nothing more.

A group's budget is shared by its members. A per-member limit would need a
mandate per member, which is left for later.

## 11. Decisions

1. Tokens only in version 1, in every mode.
2. Each operator holds its own provider relationships. There is no shared
   broker.
3. Our own small Stripe client. No new third-party dependency.
4. The owner of a card is linked across personas and sellers, and answers for
   all spending on it, delegated spending included. Enrolment says so.
5. The VTA pays on the agent's behalf.
6. Card recovery is chosen per card: never, a named successor, or a recovery
   quorum.
7. Basis Theory is the candidate network-token partner, provisionally.
8. Community stablecoin accounts ship with personal ones, marked as legally
   unreviewed, with no liability accepted.
9. Coinbase and Safe are the first wallet links.
10. MPP joins the first phase as a checkout protocol. x402 stays in the second.
11. The payment `reference` is the one idempotency key end to end.
12. A community instrument is governed by the administrators of its context:
    one administrator decides alone; two or more need a quorum (§10).
13. The Stripe Link rail (2026-12-18, [payments-link-rail.md](payments-link-rail.md)):
    each operator registers its own Link OAuth client; Shared Payment Tokens
    only, prompting every time; US and Canada owners for now, with countries and
    currencies as configuration so nothing in code limits them; approval
    policies (unattended spending from a Link balance) later.

## 12. Open

- Which Affinidi repository and registry hold the `payments/*`
  specifications, and whether the family later moves to dtgwg-trust-tasks-tf.
- Currency: one per policy line; conversion is not designed.
- Period boundaries are UTC. Whether a policy carries the owner's time zone is
  undecided.
- The Keyring screens: add a payment method, connect an agent, approve, and
  history.
- Legal review of community stablecoin accounts, and of who answers for an
  agent's unwanted purchase.
- The provider checks in payments-plan.md §4. Their results may change the
  rails above.

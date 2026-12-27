# Agent payments

> **Draft, on the `payments` branch.** Not released, not reviewed for
> compliance, and run against Stripe's test mode only in part
> ([task checklist](../05-design-notes/payments-tasks.md), M5). Do not use
> it with a live Stripe key.

A VTA built with the `payments` feature holds payment instruments for its
principal and pays a seller on an agent's behalf. The agent names what to buy;
the VTA reads the seller's payment request, checks it against the limits and
the mandate the owner set, and pays the seller itself. The agent receives no
card data and no payment token. Design:
[payments.md](../05-design-notes/payments.md).

**No card number is stored, sent or shown by the VTA.** A card is entered on
the provider's own hosted page; the VTA keeps the provider's reference, the
brand and the last four digits.

## Build and configure

```bash
cargo build -p vta-service --features payments
```

```toml
[payments]
# Let an agent pay a seller whose identity is not verified (every seller
# reached over plain MPP). Default false: such a payment waits for the owner.
allow_unverified_sellers = false

[payments.stripe]
context = "home"                 # the context of the external account below
account = "stripe"               # that account's id
enrol_return_url = "https://wallet.example/enrolled"   # https only
currencies = ["USD"]
test_mode = false                # true: Stripe test mode, no money moves
```

`test_mode` and the key must agree. With it on, only a test key (`rk_test_…`)
is used and only a seller in Stripe test mode is paid; with it off (the
default), only a live key and a seller in live mode. A key of the other mode
leaves the rail unavailable, and the log says why.

### The Stripe Link settings

The Link rail pays from the owner's own Link account
([design](../05-design-notes/payments-link-rail.md)):

```toml
[payments.link]
context = "home"                 # the external account holding the client secret
account = "link"
client_id = "<your Link OAuth client id>"
publishable_key = "pk_live_…"
# One for each app that links an account. Register each with the client too.
redirect_uris = [
  "https://<extension-id>.chromiumapp.org/payments",   # the browser plugin
  "https://wallet.example/linked",                     # another app
]
owner_countries = ["US", "CA"]
```

An app names its own address when it starts a link (`redirectUri` in
`payments/instruments/enrol`). It must be the same text as a listed one: a
trailing slash, a query or another letter case is a different address. An
address that is not listed is refused (`payments:redirectNotAllowed`). An app
that names none is served only when the list has one address; with several it
is refused (`payments:redirectRequired`). The address is kept with that
enrolment, so a page fetched again returns to the same app. Taking an address
off the list stops enrolments that were using it.

A single address, `redirect_uri = "https://…"`, still works.

With neither `[payments.stripe]` nor `[payments.link]` no rail runs: the tasks are served, and nothing
can be enrolled or paid. `simulated = true` runs a simulated rail and seller
for development; no money moves and nothing it records is evidence of a
payment.

## Which sellers it pays

What the agent names in `payments/pay`'s `target` decides how the VTA reaches
the seller:

- **A seller's DID**, such as
  `did:webvh:…:pay.example?surface=forecasts&point=mpp:stripe:stripe`: the
  VTA asks the seller with the `payments/seller/*` Trust Tasks (drafted with
  Agent Pay): what the surface sells, a quote under the payment's reference,
  then payment with a Shared Payment Token. `surface` and `point` name what is
  bought and how; `request=<id>` names a charge request the seller opened.
  The requests are signed by the VTA and go over TSP or DIDComm only, never
  plain HTTPS, because `pay` carries the token. The seller is verified by the
  DID that signs its answers, so such a payment does not need
  `allow_unverified_sellers`. If the answer to `pay` is lost, the payment is
  in doubt and the VTA asks the seller (`status`) and the rail; it never
  sends a second token.
- **An HTTPS address**: plain MPP. The seller is unverified (see
  `allow_unverified_sellers`).

The VTA needs a mediator (DIDComm) or TSP for the first kind; without one such
a payment answers "try later".

## The Stripe key

The rail's key is **not** in the configuration. It is the secret of an
[external account](external-accounts.md): wrapped at rest, never returned by
any task, and not carried by a backup.

```bash
# 1. The account. Settings never carry a secret.
pnm external create stripe --context home --label "Stripe" \
    --settings '{"model":"static-secret","driver":"stripe-shared-payment-token",
                 "baseUrl":"https://api.stripe.com"}'

# 2. What to create at Stripe: a restricted key with write access to Shared
#    Payment Tokens and Checkout Sessions, read access to Payment Methods,
#    and nothing else.
pnm external setup stripe --context home

# 3. The key, read without echo. Only a fingerprint comes back.
pnm external secret-set stripe --context home
```

- Only a **restricted** key (`rk_live_…`, `rk_test_…`) is used. A secret key
  (`sk_…`) can do everything the Stripe account can; the rail refuses it and
  stays unavailable.
- The key is read from the account each time the rail is used. Until an
  active account holds one, a payment answers that the rail is unavailable
  and can be asked again; nothing is refused for good.
- **After a restore the key is gone** (a backup carries no secret): set it
  again with step 3.
- `pnm external suspend stripe --context home` stops the rail at once.
- A mode is not mixed: a token Stripe issues in the other mode from the key's
  is refused.

## Who may do what

Seven capabilities, each granted **by name** to an ACL entry. No role implies
any of them, an administrator's included.

| Capability | Lets its holder |
|---|---|
| `payment-instrument-read` | see instruments it owns or may use (brand, last four digits, state), their limits and usage, and its own mandates |
| `payment-instrument-manage` | enrol an instrument, and suspend, resume, unfreeze, move or delete one **it owns**; freeze one it may see |
| `payment-policy-manage` | set the limits and the retention of an instrument it owns |
| `payment-pay` | give and revoke mandates on an instrument it owns, deny a waiting payment, revoke the credential of a payment in flight, and keep a note or a flag on one of its payments |
| `payment-request` | as an agent, ask for a payment in a context it may act in, and read or withdraw its own; freeze a card it may use |
| `payment-history-read` | read every payment on an instrument it may see |
| `payment-history-export` | take a copy of the payments, histories and receipts of a card it owns, or of one it may see and holds `payment-history-read` for |

Only the party that enrolled an instrument changes it. A capability alone is
never enough, whatever the holder's role.

An instrument is scoped to the whole VTA, one context, or a context and
everything under it. It pays only while its owner still holds an entry and
the context it names still exists: a context deleted and created again at the
same path inherits no instrument.

## When a payment needs its owner

A payment no mandate covers waits. The VTA sends the instrument's owner, and
nobody else, a consent request showing the amount, the seller (and whether
its identity was verified) and the card by its label and last four digits:
what the VTA read from the seller, never the agent's description. The owner's
signed approval allows exactly that payment once; a decline denies it. A
seller that then asks for a different amount is asked about again. The agent
carries the payment on by asking again with the same reference.

### Proof that the owner was there

Each card has approval rules, set by its owner with `payments/policy/set`
(`approval`), that say when an approval must carry a proof that the owner was
verified on their device, beyond the device's signature. They are by
currency:

| `proof` | An approval needs the proof |
|---|---|
| `always` | every time |
| `above`, with `amount` | when the payment is more than `amount` (in the currency's smallest unit) |
| `never` | never |

```json
"approval": { "lines": [ { "currency": "USD", "proof": "above", "amount": 10000 } ] }
```

So one card can let anything up to 5.00 USD through on a signature
(`above`, `500`) and another ask for the proof only over 100.00 USD
(`above`, `10000`). A currency with no rule, and a card with no rules, always
need the proof. The rules are replaced whole by each `payments/policy/set`:
one that sends limits and no `approval` puts the card back to "always".

The consent request tells the device which applies (`userVerification`:
`required` or `notRequired`). The VTA accepts as proof:

- a **passkey**: the decision's `evidence` of kind `webauthn`, an assertion
  with user verification over the decision's challenge, by the passkey the
  owner's device enrolled as its user-verification key, or else by a passkey
  of the owner's own DID;
- the device's **hardware or passkey-sealed key**: a second decision by that
  key over the same challenge and digest, in
  `ext["org.openvtc.uv-consent"].decision`;
- a **PIN the VTA checks**: its proof in
  `ext["org.openvtc.uv-consent"].pinProof`, counted against the PIN's guess
  limit.

The device keys are the ones [wallet sign-in](wallet-sign-in-uv-keys.md)
enrols. An approval that needs a proof and has none is refused
`evidenceRequired`, one whose proof does not verify `evidenceInvalid`; the
payment still waits and the owner can decide again. A decline needs no
proof. The audit row of the mandate records which proof was used.

These rules cover the approval on a device. The owner giving a mandate by
task (`payments/mandates/create`) is a different door: to ask for
re-authentication there, add a rule with `pnm approvals require`
([approvals](approvals.md)).

The owner can also decide without a device prompt, with
`payments/mandates/create` (a mandate for that one payment) or
`payments/cancel`.

## Moving a card, freezing, receipts and export

- **Moving a card** (`payments/scope/set`): the owner changes where a card
  may be used. The new place must be a context that exists; mandates are
  kept, and an agent can then pay only where the card now is. This is also
  how an owner takes a context that was deleted and made again.
- **Freezing a card** (`payments/freeze`): the stop button for someone who
  is not the owner. An administrator of the context the card is used in
  (`payment-instrument-manage`), or an agent that may use the card
  (`payment-request`), stops it at once, with an optional reason that is
  written to the audit trail. Nothing new is paid until the **owner** sends
  `payments/unfreeze`; nobody else can. A freeze only ever stops spending. It
  does mean an agent that misbehaves can block a card until its owner acts.
  What a freeze does to payments under way:
  - A payment the owner has not yet approved stays waiting. The agent is
    told to try later (`wait: instrumentStopped`), the owner is not asked
    again, and an approval sent while the card is stopped is refused: the
    owner unfreezes first.
  - A payment that was approved but has no payment token yet ends unpaid and
    its budget is returned.
  - A payment whose token was already issued: the VTA asks the provider to
    revoke the token. If it was still unused it is revoked, the payment
    fails and its budget is returned. If the seller had already charged it,
    nothing is revoked and the payment runs its course. The answer's
    `credentialsRevoked` says how many payments ended this way. Sending the
    freeze again asks the provider again, which is how to retry when the
    provider could not be reached.

  A freeze goes ahead when the audit log cannot be written or the provider
  cannot be reached. So do the other stops: cancelling a payment, revoking a
  mandate or a credential, and suspending a card. Every other change is
  refused without its audit row; a stop is not, because refusing it would
  leave the card spending, and someone trying to keep it spending could aim
  at exactly that. The VTA logs a security alert, and who froze the card,
  when and why are kept on the card itself. Resuming a suspended card and
  unfreezing one are not stops: each needs its audit row.

  **Unfreezing needs the owner present.** Lifting a freeze starts spending
  again, so it follows the card's approval rules. Unless every rule on the
  card says a proof is never needed, `payments/unfreeze` alone lifts nothing:
  the VTA answers `next: ownerVerification` and sends the unfreeze to the
  owner's device, showing the card, who froze it and why. It is lifted when
  the owner approves there with a passkey, the device's key or its PIN. A
  card with no approval rules always needs this. A wallet app that sends
  these proofs does not exist yet, so for now only a card whose rules are
  all `"proof": "never"` can be unfrozen in practice.

  A freeze and the owner's own pause (`suspend`) are separate. A card frozen
  while paused stays paused, and becomes frozen, not active, when the owner
  resumes it; `unfreeze` lifts the freeze only. The owner sees who froze the
  card, when and why in the card's `freeze` member (`pnm payments cards
  show`). Nobody else is shown it.

  **The owner is told.** When a freeze is placed, the VTA sends the owner
  one signed notice (`payments/instruments/frozen`) naming the card, who
  froze it, when, the reason and how many tokens were revoked. It goes to
  the owner's device the way approval requests do, and wakes it. The freeze
  never waits for the notice, a repeated freeze sends none, and a wallet
  app that displays it does not exist yet.
- **A receipt** (`payments/receipts/get`): the seller's receipt for one
  payment, as the VTA kept it, for anyone who may see that payment. It is the
  seller's own text.
- **A note or a flag** (`payments/transactions/annotate`,
  `payments/transactions/flag`): the owner keeps a note of their own with a
  payment, or marks it as one they question (`unrecognised`, `wrongAmount`,
  `notReceived`, `other`). Both are the owner's records only: they change
  nothing about the payment, stop nothing, and are never sent to a seller or
  an agent. A flag is not a dispute; a dispute is raised with the card's
  issuer or the provider, and the export is what the owner takes there. The
  audit trail records that a note was set, not what it says.
- **Stopping a payment that is in flight** (`payments/credentials/list`,
  `payments/credentials/revoke`): once a payment token has been issued,
  `payments/cancel` refuses the payment. The owner can list such payments
  (seller not yet answered, or still reviewing) and revoke one. The provider
  decides which came first. If the token was still unused it is revoked, the
  payment fails and its budget comes back. If the seller already charged it,
  nothing is revoked and the budget stays spent or held until the seller
  confirms; the answer then says `settled: false` and the owner asks again.
  The list never shows a token. Only the owner (`payment-pay`) can revoke;
  through `vta-mcp` it is classed destructive.
- **Provider status** (`payments/providers/status`): which payment rails
  this VTA is set up with and whether each is ready now, for anyone holding
  `payment-instrument-read`. For a rail that is not ready it says why (for
  example "the external account's secret has not been set", or that the key's
  mode and `test_mode` disagree) and never a key or an account name. For the
  Stripe rail it also says whether the VTA is in test mode. The first thing
  to check when enrolment or a payment answers "unavailable".
- **Retention** (`payments/retention/set`, `payments/retention/get`): the
  owner sets how many days a seller's receipt is kept after its payment last
  changed (`{"receiptDays": 90}`; 1 to 3650; nothing set keeps everything).
  The VTA checks every six hours and removes the receipt text of payments
  past it, keeping the charge reference and noting when it was removed. This
  cannot be undone. It never removes a payment, its amount, its seller or its
  history, and it leaves the receipt of a payment the owner has flagged.
  Through `vta-mcp` setting it is classed destructive.
- **Export** (`payments/transactions/export`): a copy of a card's payments
  with their histories and receipts, optionally for a period. It needs
  `payment-history-export`, which reading history does not give, and each
  export is written to the audit trail before it is answered. Through
  `vta-mcp` it asks for approval on every call.

## When access is removed or a key is rotated

- **An agent's access removed and granted again**: the agent's old approvals
  (mandates) no longer apply. Its next payment is put to the owner, who gives
  a new mandate if they still want the agent to pay unattended. The same
  identifier granted again is treated as a new grant of access.
- **A key rotated** (the `acl/swap-key` task, or the first-boot hand-over): the
  cards the old identifier owned, and the mandates it held as an agent, move
  to the new identifier at the rotation. Nothing needs enrolling again. A
  payment an agent had already begun stays under the old identifier: its
  owner can still see and settle it, and the agent starts a new one.
- **An owner's access removed**: their cards pay nothing new until the owner
  holds an entry again.

## From the command line

`pnm payments` sends every task above. Answers print as JSON. No command
takes a card number: the card itself is entered in the provider's page.

```sh
# Is the provider set up?
pnm payments providers

# Enrol a card usable in `home` and everything beneath it. Amounts are in
# minor units (cents); a currency with no line cannot be spent.
pnm payments cards enrol --label "Everyday card" --rail <rail id from providers> \
  --scope tree:home --limits @limits.json
pnm payments cards list
pnm payments cards show <card>          # while it is not finished: the provider's page again

# Only for a card that links an account at its provider (Stripe Link): approve
# on the page `enrol` named, then hand over the address you were sent to.
pnm payments cards authorize <card>

# Let an agent spend from it without asking each time.
pnm payments mandates create <card> --agent <agent DID> --terms @mandate.json

# As the agent: pay, then ask again with the same reference until it is done.
pnm payments pay <card> --reference order-1 --context home --target https://seller.example/item
pnm payments status <card> order-1

# As the owner: see what was spent, stop a card, stop a payment in flight.
pnm payments cards usage <card> --currency USD
pnm payments history list <card>
pnm payments cards freeze <card> --reason "lost phone"
pnm payments credentials list <card>
pnm payments credentials revoke <card> order-1
```

`cards authorize` asks for the whole address of the page the provider sent your
browser to and reads the `state` and `code` in it. It is not shown, and there is
no flag for it, since a code on the command line stays in the shell's history;
`--address-file <path>` (`-` for stdin) reads it from elsewhere. The code works
once and for minutes. If it is refused, or the page lapsed (after 30 minutes for
Stripe Link), the card stays pending: `cards show` gives you the provider's
page again, a new one if the old can no longer be used. Only the card's owner,
holding `payment-instrument-manage`, is shown it.

When the VTA lists several redirect addresses for the rail, `cards enrol` needs
`--redirect-uri` with one of them; you are sent there after approving.

`limits.json`:

```json
{"lines": [{"currency": "USD", "perPayment": 5000,
  "day": {"amount": 10000, "count": 10},
  "week": {"amount": 50000, "count": 40},
  "month": {"amount": 100000, "count": 120}}]}
```

`mandate.json` (an open mandate: a budget for one agent until a date):

```json
{"kind": "open", "notAfter": "2027-01-31T00:00:00Z",
 "policy": {"lines": [{"currency": "USD", "perPayment": 2000,
   "day": {"amount": 3000, "count": 5},
   "week": {"amount": 10000, "count": 20},
   "month": {"amount": 20000, "count": 60}}]},
 "sellers": {"kind": "anyVerified"}}
```

A payment under a mandate is checked against both: the card's limits count
everything paid with the card, and the mandate's count only what was paid
under that mandate, so one agent's spending never uses another's budget. An
agent holding several mandates on one card names the one it pays under
(`pnm payments pay … --mandate <id>`, `mandateId` in `payments/pay`); a
named mandate covers the payment alone, and the same reference under another
mandate is refused as reused.

An agent may also name the most it agrees to pay (`pnm payments pay …
--max-amount 2500 --currency USD`, `maxAmount` in `payments/pay`, in minor
units). It is a ceiling, never the price: the VTA still reads the amount from
the seller, and a seller asking more, or in another currency, ends the
payment `denied` with reason `overMaxAmount` before anything is held. The
ceiling is part of what the reference names.

Also: `cards limits`, `cards move`, `cards unfreeze`, `cards suspend`,
`cards resume`, `cards delete`, `cards retention`, `mandates list`,
`mandates revoke`, `cancel`, `history export`, `history receipt`,
`history note` and `history flag`. Each has `--help`.

## For an assistant

`vta-mcp` has `payments_instruments`, `payments_budget`, `payments_pay`,
`payments_status` and `payments_cancel` ([vta-mcp](vta-mcp.md)). The bridge's
identity needs `payment-instrument-read` and `payment-request`. A read-only
bridge refuses `payments_pay`.

## Community cards (in progress)

A card enrolled with `"governance": {"kind": "administrators"}` belongs to
the administrators of the context its scope names, not to one person. While
that context has one administrator, they manage the card alone. Once it has
two or more, any one of them can stop it (freeze, pause, revoke), but a
change that starts or widens spending needs two of them (`approvals`, per
card). Such a change is answered as held, the other administrators are
asked on their devices, and the administrator who asked sends the same
request again once enough have approved. An approval is for that exact
request and is used once. Only an administrator of that context can enrol
such a card.

A payment waiting for approval on a community card is put to every
administrator, and `paymentApprovals` of them (default 1) decide it; any one
of them can decline it. A freeze is told to every administrator. Lifting a
freeze takes the card's `approvals`, and where the card's rules want the
owner proven present, the administrator who asked proves it on their device.

Every administrator sees who froze the card, when and why, and reads its
payments, receipts, mandates and credentials and exports its history, as an
owner does; one who stops being an administrator stops seeing them.

Who counts as an administrator is read at each request: whoever may act in
the context now, including the VTA's unrestricted administrators, who
administer every context. `approvals` (default 2) and `paymentApprovals`
(default 1) never ask for more than there are: a card set to 3 with two
administrators needs both.

### Enrolling one

```sh
pnm payments cards enrol --label "Household" --rail <rail id> \
  --scope tree:home --limits @limits.json --community \
  --approvals 2 --payment-approvals 1
```

`--approvals` (2–16, default 2) and `--payment-approvals` (1–16, default 1)
are optional. With `--scope vta` the card belongs to the VTA's unrestricted
administrators.

When a change needs other administrators, `pnm` says so instead of failing:

```text
Not done yet: other administrators of this card must approve the change.
They have been asked on their devices. Once they approve, run the same
command again to make it.
```

Run exactly the same command again: the approvals are for that request.

### Changing who decides

```sh
pnm payments cards governance <card> --community --approvals 3   # make it, or change its numbers
pnm payments cards governance <card> --mine                     # make it yours alone
```

A change is decided under the rules in force before it: on a card with
several administrators it needs their approval like any other change. You
can only hand a card to administrators you are one of. Making a card yours
takes it from the others; its limits, mandates and history stay.

Not built yet for community cards: no wallet app shows these requests yet.

## Not built yet

A wallet that sends the proof (the VTA side is built; no wallet app sends one
yet), card-network and stablecoin rails, a community's shared
instruments in the VTC, and reading a provider's events. The Link rail is built
and has not been run against Link ([payments-link-rail.md](../05-design-notes/payments-link-rail.md)).

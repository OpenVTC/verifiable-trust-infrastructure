# Community payment cards

> **⚠️ Draft, on the `payments` branch. Read this box before enrolling a card.**
>
> - **Who answers for a shared card's spending is not settled.** A community card
>   is spent by members who do not pay its bill. Whether the cardholder, the
>   community, its administrators or the member who paid answers for a payment
>   — to the card issuer, to a seller, or to each other — is **unknown**.
> - **No liability is taken on** by this software or its authors for anything
>   spent with a community card, for a payment made or refused, or for a limit
>   that did or did not hold.
> - **A legal review is pending.** Until it is done, use a community card only
>   in a payment provider's test mode, or with a card whose holder has agreed in
>   writing, outside this software, to every member who can spend with it.
> - Not released, not reviewed for compliance. Do not use it with a live key.

A VTC built with the `payments` feature holds payment cards for the community
and lets the members of chosen groups pay with them, within limits its
administrators set. Design: [payments.md](../05-design-notes/payments.md)
(*Community cards in a VTC*). The VTA side (the wallet that holds the card and
pays the seller) is [Agent payments](../02-vta/payments.md).

**No card number is stored, sent or shown by the community.** A card is
entered on the provider's own page, which enrolling answers. The community
shows a card by its brand and last four digits, and refuses any request that
carries what reads as a card number.

## How it fits together

- **The community's VTA holds the card.** The community's own DID is the card's
  one owner there, in the context set by `[payments] context`. The community
  never holds a card number or a payment credential.
- **Administrators govern it.** Holding `vtc.payments.manage` (for every card,
  or one: `card:<cardId>`) lets an administrator see a card, change it and
  decide its payments.
- **Groups spend it.** A card is opened to a group with the group's own limits,
  sellers and end date; that is one mandate at the VTA, given to the community.
  The card's own limits still count every group's payments together.
- **Members ask the community to pay.** A member of a group the card is open to
  sends `payments/community/pay`. The community checks they are an active
  member now and pays under that group's mandate. The VTA reads the seller's
  request and pays the seller itself.

## Turning it on

```bash
cargo build -p vtc-service --features payments
```

```toml
[payments]
# The context at the community's VTA the cards are in. Absent: `vta_context`.
context = "community"
```

The community's VTA must be built with `payments` too and reached over the
VTA link the community already uses (TSP, else DIDComm). Absent `[payments]`,
every card task answers `payments:walletUnavailable`.

Give the administrators who will govern cards `vtc.payments.manage`
([admin-access.md](admin-access.md)).

## Governing a card (`cnm payments`)

```bash
cnm payments limits-init --currency USD --per-payment 5000 --per-day 20000 -o limits.json
cnm payments cards enrol --label "Team card" --rail dev.simulated --limits limits.json
cnm payments cards list
cnm payments groups open <card-id> <group-id> --limits group-limits.json --days 90
cnm payments transactions <card-id>
```

Amounts are in minor units (cents). Every limit is required: there is no
unlimited.

**A return address, for a provider that links an account (Stripe Link).** The
VTA's operator lists the addresses the provider may return the cardholder to
([The Stripe Link settings](../02-vta/payments.md#the-stripe-link-settings)).
Name yours with `--redirect-uri` (in the console, *Return address*):

```bash
cnm payments cards enrol --label "Team card" --rail <rail> --limits limits.json \
  --redirect-uri https://wallet.example/linked
```

It must be the same text as a listed one. The other administrators see it before
they approve, and the community passes it to the VTA unchanged: only the VTA has
the list. An address that is not listed is refused
(`payments:redirectNotAllowed`). Leave it out only when the VTA lists one;
with several the enrolment is refused (`payments:redirectRequired`). Both are
answered once the change is approved and runs, and nothing is enrolled.

**Finishing the link.** The card stays `pending`, and pays nothing, until the
administrator who enrolled it links the account:

1. Open the provider's page and approve there. `cards enrol` gives it once the
   change is approved, and `cards list` gives it again while the card is
   `pending`, to you only.
2. The provider sends your browser on to the return address. The page may look
   empty or fail to load. Copy its whole address: it carries a `state` and a
   one-time `code`.
3. Hand it over at once (the code lasts about ten minutes, the provider's page
   thirty):

   ```bash
   cnm payments cards authorize <card-id>
   ```

   It asks for the address without showing it; `--address-file` reads it from a
   file. No flag takes it, so it is not in your shell history. In the console,
   use *Finish linking the card* on the card's page.

It takes your passkey gesture, bound to that request, and no other
administrator is asked again: they approved the card's name, rail, limits and
return address, and finishing can change none of them. It is never put in the
action list. The *approve on your phone* link is not offered for it, because the community
would have to keep the code for the phone to read. So make the gesture with a
passkey, or with a wallet in the same browser. An administrator whose only
step-up factor is a wallet on another device cannot finish a link until they
hold a step-up passkey as well.

> **The account is the finisher's choice.** The card spends from whichever
> account is signed in to at the provider, and the provider tells the community
> nothing that identifies it. So only the administrator who enrolled the card
> can finish it, and the others are trusting that person's choice of account.
> If that administrator leaves, delete the card and enrol it again.

The community passes the `code` to its VTA and keeps it nowhere: not in a log,
the audit trail, the action list, a step-up hand-off or a refusal. If it does
not work:

| Answer | What happened | What to do |
|---|---|---|
| `payments:authorizationRefused` | The `state` is not this card's or lapsed, or the provider refused the code | Take the page from `cards list` and start again |
| `payments:railUnavailable` | The provider was not reached; the code may be used up | The same |
| `payments:walletUnavailable` | The community's VTA was not reached. The message says whether the code was sent | Send the same address again: a card that was linked is answered as it stands |

A card is shown as active only once the VTA says it is.

**An enrolment that was waiting for approval before this version must be made
again.** One raised before enrolments could name a return address can no longer
be shown to its approvers as it now reads. Cancel it (`cnm actions cancel`) and
enrol the card again.

**Changes that can start or widen spending wait for approval:** enrolling,
changing limits, opening a card to a group, lifting a freeze and deleting. Each
takes your passkey gesture, then the consent of the other administrators who
may approve `vtc.payments.manage`, by the community's consent threshold
(`cnm actions`). Nothing is sent to the VTA until the last approval; then it
runs, with every check made again. In single-administrator mode your own
gesture is enough.

**Stops are at once:**

```bash
cnm payments cards freeze <card-id> --reason "lost phone"
cnm payments groups close <card-id> <group-id>
```

A stop holds at the community before the VTA is asked. If the VTA cannot be
reached the answer is `payments:walletUnavailable`, but the community already
pays nothing more with that card (or for that group); send the command again
once the VTA answers. A mandate the VTA did not revoke is retried at the next
change to the card.

**A payment over a group's limits is refused; one the group's mandate does not
cover waits for one administrator.** The group's limits narrow the card's and
never widen them, so a payment over them ends `denied` (`overBudget`) even when
the card would allow it: raise the group's limits to allow more. A payment the
mandate does not cover at all — in a currency the group was not opened for, at
a seller outside its list, or after its end date — shows in `transactions` as
*waiting for a governor*:

```bash
cnm payments decide <card-id> <reference> approve
```

Deciding takes your passkey gesture, bound to that one decision. Approving
gives the VTA a one-off mandate for exactly that payment; declining cancels it.

## In the console

*Payment cards* (under Membership) shows the cards you govern, for anyone holding
`vtc.payments.manage`, and only when the VTC serves them. A card's page has its
finish-linking form while it waits for one, its groups (open one, close one now), its payments (approve or decline one waiting
for a governor), its limits, and freeze, lift and delete. The same rules as
`cnm`: changes that widen spending ask your passkey and then wait in the action
list; stops are at once.

## Paying as a member

The member portal's *Payment cards* page (shown on the home page when a card
is open to one of your groups) lists those cards by brand and last four, and
lets you pay with one. The browser's sign-in key never spends on its own:

1. You give what you are buying (the seller's address) and the most you agree
   to pay. The seller sets the price; the community pays only if it is no more.
2. The community asks for your approval on a device of yours. Your wallet app
   (Keyring, or the browser wallet) scans the code the page shows, shows you
   the card, group, seller and ceiling, and you approve there as yourself.
3. *I approved it — continue* sends the same request again, and the community
   pays once.

Approving needs an **approval device** of yours at the community. You manage
them yourself, with no administrator involved:

- **Add one** from your wallet app or the browser plugin (*Payments → Approval
  devices*). Your wallet signs as you (never the portal's sign-in key) and the
  device proves it holds its key (`payments/community/approvers/enrol/start`
  and `/finish`).
- **Your first device** is enrolled on your DID's word alone. **Every later
  one** waits for one of the devices you already have: the wallet's request is
  held, that device approves adding the new one (it shows the new device's
  name and DID), and the same request sent again binds it. Someone who has
  taken over your DID cannot quietly add a device of their own. From the
  portal, *Add this browser's wallet* then shows a link and QR code for one of
  your other devices; approve there, choose *I approved it, continue*, and the
  browser plugin sends its same request again (within 15 minutes).
- **See and remove them** on the *Payment cards* page (*Your approval devices*),
  or with `payments/community/approvers/list` and `/revoke`. Remove a device
  you lose; its key is never accepted again. Up to five.
- **After your last device is removed**, no new one can be enrolled for 72
  hours (`payments:enrollmentCoolingOff`, with the time in `retryAfter`). This
  is what stops a stolen DID from removing your devices and enrolling its own.
- **If your DID's keys change** (rotation or revocation), every approval
  device is removed — none stays bound to keys you no longer hold — and the
  72 hours start. On a card that asks your device for every payment (below),
  you cannot pay with it until a new device is enrolled.
- **Every device is told.** Each enrolment, held enrolment and removal is a
  notice your devices read with `payments/community/approvers/notices`, signed
  by the device's own key (a device removed in the last 30 days still reads its
  own removal). A wallet that can use its device key unattended polls it and
  warns you of a device you did not add: if you see one, remove it and assume
  someone else holds your DID. The browser plugin does not: its device key
  takes your gesture for every use, so it reads nothing in the background.

An approval device approves **only your own payments with community cards**.
It is not a step-up approver: it never approves an administrator's act, and it
does not count as a factor anywhere else. (A step-up approver or passkey an
administrator invited you to enrol approves your payments too.) Without any,
the page says so, and you can still pay from your own agent — unless the card
asks your device for every payment.

**A card can ask your device even when you pay as yourself.** A governor may
set `memberStepUp` on a card (`payments/community/cards/limits`) or on a
group's opening (`payments/community/groups/open`): `always`, or `above` an
amount. While it applies, a payment your own DID signs must name `maxAmount`
(`payments:maxAmountRequired`) and waits for one of your devices exactly as a
portal payment does; `mine` shows you the stricter of the card's and the
group's setting. Governors set it in the console (*Change the card's limits*,
*Open to a group*) or with `cnm`:

```sh
cnm payments cards limits <card-id> limits.json --member-step-up above:2500:USD
cnm payments groups open <card-id> <group-id> --limits group-limits.json --member-step-up always
cnm payments cards limits <card-id> limits.json --member-step-up off
``` It is off unless set, and turning it off is held for the
card's other governors like any change that widens spending.

A member's agent (or `vtc-mcp`'s `vtc_call`) sends:

- `payments/community/mine` — the cards open to the member's groups;
- `payments/community/pay` — `cardId`, `groupId`, the member's own `reference`
  and the `target` to buy, and optionally `maxAmount` (minor units: `{"amount":
  2500, "currency": "USD"}` is 25.00 USD; a seller asking more is not paid,
  reason `overMaxAmount`); sending the same reference again asks about the
  same payment;
- `payments/community/status` — where one of the member's own payments stands.

A member sees their own reference and themselves as the payer. The VTA sees
only the community and a reference of the community's own.

## What a community card cannot do

- Pay without a group: there is no personal use of a community card.
- Be seen by an administrator who governs no part of it, or by a member whose
  group it is not open to now: both get the same `payments:instrumentNotFound`
  as a card that does not exist.
- Carry a card number anywhere but the provider's page.

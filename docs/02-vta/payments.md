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

With no `[payments.stripe]` no rail runs: the tasks are served, and nothing
can be enrolled or paid. `simulated = true` runs a simulated rail and seller
for development; no money moves and nothing it records is evidence of a
payment.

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
| `payment-instrument-manage` | enrol an instrument, and suspend, resume or delete one **it owns** |
| `payment-policy-manage` | set the limits of an instrument it owns |
| `payment-pay` | give and revoke mandates on an instrument it owns, and deny a waiting payment |
| `payment-request` | as an agent, ask for a payment in a context it may act in, and read or withdraw its own |
| `payment-history-read` | read every payment on an instrument it may see |
| `payment-history-export` | reserved for the export task |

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

The owner can also decide without a device prompt, with
`payments/mandates/create` (a mandate for that one payment) or
`payments/cancel`.

## For an assistant

`vta-mcp` has `payments_instruments`, `payments_budget`, `payments_pay`,
`payments_status` and `payments_cancel` ([vta-mcp](vta-mcp.md)). The bridge's
identity needs `payment-instrument-read` and `payment-request`. A read-only
bridge refuses `payments_pay`.

## Not built yet

A step-up (a passkey or PIN) on the owner's approval, Link, card-network and stablecoin rails, a community's shared
instruments in the VTC, receipts and export, and reading a provider's events.

# vta-payments

The VTA's payments core. An AI agent asks the VTA to pay; the VTA pays on its
behalf, under limits the owner signed, through a provider's tokens. No card
number is ever held (design: `docs/05-design-notes/payments.md`).

What is here so far is the part that needs no provider, no key and no storage:

- `money`: amounts in minor units, never floats, never mixed currencies.
- `guard`: finds a card number in any text or JSON and refuses it.
- `model`: payment methods ("instruments"), their scope, and the payment
  states with their allowed transitions.
- `limits` and `ledger`: per-currency limits over day, week and month, and the
  one step that checks every window and places the hold.
- `rail`: the interface a provider adapter implements, and how it describes
  itself.
- `router`: chooses a rail for a payment from the descriptions alone.
- `checkout`: the interface for reading a seller's request and completing it.
- `mandate`: the owner's signed authority to spend, and the interface that
  makes a seller's view of it into an external document.
- `wallet_link`, `identity`: interfaces for an owner's stablecoin wallet and
  for signing outbound requests. No adapters yet.
- `engine`: one payment a step at a time, resumable after every step.
- `simulated`, `simulated_seller`: a rail and a seller with nothing behind
  them, for tests and local runs.
- `checkout_conformance`: the checks every checkout protocol passes.
- `service`: the `payments/*` tasks over the core, on the generated wire
  types of `vti-specs-payments`.
- `store`: the instruments, mandates, ledgers and payments at rest.
- `http`, `mpp_checkout`: the HTTP seam adapters use, and the checkout
  protocol that pays a seller over MPP.
- `mpp`: the Machine Payments Protocol on the wire for card charges
  (challenge, credential, receipt). No HTTP and no key.
- `conformance`: the checks every rail passes.

Storage, the Trust Task handlers and the real provider rails follow
(`docs/05-design-notes/payments-tasks.md`).

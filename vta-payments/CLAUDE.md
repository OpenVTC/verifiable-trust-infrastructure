# CLAUDE.md — vta-payments

The payments core (design: `docs/05-design-notes/payments.md`; tasks:
`docs/05-design-notes/payments-tasks.md`). Lives on the `payments` branch, not
`main`.

Rules to keep:

- **No card number, anywhere.** No type here has a field for a card number, an
  expiry date or a security code, and none may be added. An instrument carries
  a provider reference, a brand and the last four digits. Every adapter result
  and every error string goes through `guard` before it is stored or logged.
- **A credential's secret never prints.** `CredentialSecret` has a redacting
  `Debug`, serialises as a fixed placeholder and is wiped on drop. Do not add
  `Display`, `Clone` or a plain `Serialize`.
- **The core names no provider.** A provider's name belongs in an adapter's
  `RailDescriptor::id` and nowhere else. No `if stripe`.
- **The core reads no clock.** Every time is a `DateTime<Utc>` argument, so
  the ledger's windows are testable and one request sees one "now".
- **The ledger is exclusive.** `Ledger` takes `&mut self`; whoever stores it
  serialises access per instrument, so check-and-hold is one step. Never check
  a limit in one place and write the hold in another.
- **Absent means refused.** A currency with no policy line is refused, and
  every limit in a line is required. There is no "unlimited" default.
- **Unknown is a state.** A rail that cannot say whether it minted answers
  `MintOutcome::Unknown`; the caller looks the key up before doing anything
  else and never mints under a new key.
- **A new rail passes `conformance::run`** before it is offered to the router.
- Public enums are `#[non_exhaustive]`: they are designed to grow.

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
- **The core reads no clock.** Every time is a `SystemTime` argument (`crate::time`; a stored or wire instant is RFC 3339 through `affinidi_time::serde_rfc3339`, never a bare `SystemTime`), so
  the ledger's windows are testable and one request sees one "now".
- **The ledger is exclusive.** `Ledger` takes `&mut self`; whoever stores it
  serialises access per instrument, so check-and-hold is one step. Never check
  a limit in one place and write the hold in another.
- **Absent means refused.** A currency with no policy line is refused, and
  every limit in a line is required. There is no "unlimited" default.
- **Unknown is a state.** A rail that cannot say whether it minted answers
  `MintOutcome::Unknown`; the caller looks the key up before doing anything
  else and never mints under a new key.
- **The owner approves a `Quote`, never an agent's text.** What is held and
  what is shown come from the seller's request as the VTA fetched and checked
  it. A quote fetched again is paid without asking only if
  `Quote::same_terms` holds.
- **A seller sees one payment.** `MandateFormat` encodes a `SellerView`, which
  exists only for a closed mandate. Do not add a way to encode an open
  mandate's budget for a seller.
- **A bad seller signature is an error,** never an unverified seller.
- **The engine makes one money-moving call per step** and keeps what it needs
  in `PaymentRecord`, so a caller stores the record and the ledger after every
  step. Do not add state the record does not carry.
- **A hold is released only when no credential can still be charged**: none
  was minted, or the rail says revoked or expired. A failure with a live
  credential goes through `resolve`, never straight to `Failed`.
- **An owner's revocation asks the rail first.** `engine::revoke_credential`
  fails a payment only when the rail revoked a usable credential or says it
  is already revoked or expired. A charged credential goes to `resolve`; no
  credential at the rail yet means doubt, never failure, because a request
  in flight may be about to mint one.
- **The rail and the credential's expiry are fixed before minting**
  (`choose_rail`), so every repeat is the same mint request. Never choose
  another rail for a payment that may already have a credential.
- **`mpp` echoes a challenge exactly as it arrived.** The seller checks its
  binding over the wire strings, so never re-encode `request` or `opaque`,
  and never build a credential from anything but a `spt_` token.
- **A Trust-Task seller is verified by its signature, which the host
  checks.** `trust_task_checkout` marks a quote verified because a
  `SellerMessenger` returns only an answer signed by the DID addressed; a
  messenger that cannot promise that must not be used with it. After `pay`
  is sent, a lost answer, `NoAnswer` or a refusal other than
  `sellerQuoteNotUsable` / `sellerCredentialRefused` is `Unknown`.
- **The seller test kit follows the adapter.** `test-kit/seller/` is what a
  seller is told the VTA sends and does; `seller_test_kit_tests` fails when
  either drifts. A change to `trust_task_checkout`'s requests or its reading
  of an answer changes the kit's case (and, for a request,
  `UPDATE_SELLER_TEST_KIT=1`) in the same commit. Never weaken a case to pass.
- **A plain MPP seller is unverified.** Do not mark a quote verified from
  anything the challenge itself says.
- **A payment's step is written with `PaymentStores::commit`**, never as two
  writes: the ledger and the record go in one batch, conditional on the
  ledger being unchanged. On `false`, read again and decide again; never
  retry the write with the stale ledger.
- **A new keyspace or key family is declared in `vta-keyspaces`** (name,
  owner, backup partition, both deletion answers, layout) before anything
  writes to it.
- **No HTTP client in this crate.** An adapter takes an `http::HttpFetch`;
  `vta-service` implements it over the guarded workspace client. Never add
  `reqwest` here, and never print an `HttpRequest`'s header values.
- **After a credential is sent, "no clear answer" is `Unknown`**, never
  declined: a served answer without a receipt, a 403, an already-used
  challenge. The rail then says whether the token was charged.
- **Only the owner changes an instrument.** Every changing method in
  `service` goes through `owned`, which checks the capability *and* that the
  caller's DID is the instrument's owner. A capability alone is never enough,
  whatever the caller's role. The one exception is `freeze`, which whoever may
  see the instrument (an administrator or an agent that uses it) may call: it
  only stops, and `unfreeze` goes through `owned`. Never add a second
  exception, and never one that can start spending.
- **A community instrument is its administrators'.** With
  `InstrumentRecord::governance`, `owned` asks the `Directory` who administers
  the scope's context now: one administrator decides alone; several need
  `approvals` of them for a `Change::Widens` (`ServiceError::NeedsApprovals`),
  and any one makes a `Change::Stops`. Approving one waiting payment (a closed
  mandate) is `Change::Pays` and takes `payment_approvals` instead; an open
  mandate is `Widens`. `decides` is who acts for an instrument (owner, or
  its administrators now), and `waiting_of` / `standing_freezes_of` follow it. Never copy the administrators onto the
  record, never read none or an unreadable directory as "anyone", and class a
  new changing method `Widens` unless it can only stop. Only the host sets
  `Caller::co_approvals`, from approvals it verified and spent.
- **A freeze and a suspension are two stops.** The freeze is
  `InstrumentRecord::freeze`; the suspension is the status. `resume` lifts
  only the suspension (a recorded freeze then makes the status `Frozen`) and
  `unfreeze` only the freeze. Never let one clear the other, and show the
  freeze record only to those who decide for the instrument (`shown`: its
  owner, or a community instrument's administrators now). Every read an
  owner has (history, receipts, export, mandates, credentials) goes through
  `decides`, never `instrument.owner == caller`.
- **A stopped instrument issues nothing.** `decide` and `choose_rail` both
  check `usable_in`: a held payment is let go, a waiting one answers
  `Wait::InstrumentStopped` without ending, and a closed mandate is refused
  while the instrument is not active. A new step that can mint must check
  it too.
- **An owner's note and flag are theirs alone.** `OwnerMark` is kept beside a
  payment (`mark:`), never in `PaymentRecord`, so the engine never reads or
  writes it. Never send one to a seller, a provider or an agent, never let it
  change a payment's state, and never put a note's text in an audit row.
- **Retention removes a receipt's document and nothing else.** A payment's
  record, amount, states and times stay for as long as the instrument does:
  the ledger counts from them and a reference is never usable twice. Do not
  add a retention that deletes a `PaymentRecord` or a ledger entry.
- **Not visible is not found.** Use `visible` / `visible_payment`; never
  answer `permissionDenied` for an instrument the caller cannot see.
- **An instrument is checked against the host before it pays.**
  `Payments::stands` asks the `Directory` whether the owner still holds an
  entry and whether the scope's context exists and is no newer than
  `scope_since`. Never authorise a new payment without it, never read a
  missing context or an unreadable directory as "stands", and set
  `scope_since` whenever a scope is set.
- **No approval rule means a proof is needed.** `ApprovalPolicy::needs_proof`
  answers yes for a currency with no rule; `policy/set` replaces the rules
  whole. Never default a missing rule to "never".
- **A mandate binds the entry it was given to.** `pay` drops a mandate whose
  agent's access-list entry was made after the mandate was issued or carried
  (`Mandate::binds_entry_made`). Never match a mandate on the agent's
  identifier alone, and set `bound_at` whenever a mandate is moved to another
  identifier.
- **Lifting a freeze follows the approval rules.** `unfreeze` lifts nothing
  on the owner's request alone when `ApprovalPolicy::unfreeze_needs_proof`
  (no rules, or any rule other than `never`): it answers
  `next: ownerVerification`. Only the host passes `proven = true`, and only
  after it verified a proof of user verification. Never pass it from a task
  handler.
- **A stop fails towards stopped.** The actions in `actions::STOPS`
  (`freeze` and the revocations it makes, `cancel`, `mandates/revoke`,
  `instruments/suspend`, `credentials/revoke`) go ahead when the audit row
  cannot be written (`audit_stop`, which logs `security_alert`), and a
  freeze when a rail cannot be reached. The list decides, never the caller. This is for a change
  that can only reduce what may be spent, and for nothing else: `unfreeze`,
  `resume` and every change that can start or widen spending stay under
  "audit first" and are refused without their row. When adding a task, decide
  which way is safe for it and say so in its specification.
- **Audit first.** `Payments::audit` before a change, and stop if it fails.
  A new action is added to `service::actions` and its `ALL`.
- **Responses are built as JSON and parsed into the generated type**
  (`to_wire`), so a response the schema refuses is an internal error, never
  sent. Never hand-write a payload or response struct for a pinned task.
- **A new rail passes `conformance::run`** before it is offered to the router.
- **The Link rail asks for a Shared Payment Token and nothing else.** Never
  send `credential_type` other than `shared_payment_token` (Link's default,
  `card`, may be a card number), and refuse an answer of another kind or a
  token without `spt_`. Store a rotated refresh token before using the access
  token it came with, and keep refreshes one at a time.
- Public enums are `#[non_exhaustive]`: they are designed to grow.

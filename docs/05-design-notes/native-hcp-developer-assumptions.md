# Native HCP developer kit: assumptions

Assumptions made while building the steps of `native-hcp-developer-plan.md`, one section per step. Each is marked
**Assumption:** with the reason and a same-tier fallback if it proves wrong.

## Step 2: grant store (R1)

What the step is: a general sealed-record API in `vta-sdk` (`session::RecordStore`, `SealKey`, `BackendProtection`) with
no HCP type in it, and the §3.5 grant record (`GrantRecord`, `GrantStore`) in `vta-hcp-client`, stored through it.
`HcpConfig::with_grant_store` turns it on, and `HcpClient::restore_grants` takes the grants back in a new client.

**Fallback of the plan (kept in force when no store is given, or none can be written):** a Rust application keeps the
client alive, and after a restart asks the person to connect again. A grant that cannot be kept still works until the
client stops; the host is told with `HcpEvent::NotKept`.

Investigated (read the code, not assumed): the `SessionBackend` trait is string-in, string-out with no way to list keys,
and the file backend stores values as JSON, so a record is a JSON envelope and the grant store keeps its own index of
handles; `SessionBackend` has no notion of protection, so a defaulted `protection()` method was added; `aes-gcm`
(workspace pin 0.11.1) is what `vti-common/src/store/encryption.rs` uses, and `getrandom` is already in `vta-sdk`'s
`session` feature; every grant, one-scan pushes included, passes through `HcpClient::settle`, so one write point
serves both; token end and revocation checks already fail closed (`instant_passed`, `grant_expired`).

- **Assumption: a backend that does not declare itself a secret store is treated as plaintext.** The trait gains
  `protection()`, defaulting to `Plaintext`; keyring, Azure and the in-memory test backend say `SecretStore`. Reason: a
  host's own backend of unknown strength must not receive a token in the clear by default. Fallback: default to
  `SecretStore` and rely on each custom backend to be honest (weaker; same tier of change).
- **Assumption: with a seal key set, only sealed records are read** (a clear record is refused), including on a secret
  store. Reason: otherwise whoever can write the medium downgrades a record by planting a clear one. Fallback: accept
  clear records on secret-store backends only.
- **Assumption: the record's storage key is the associated data**, under a fixed domain string and a `record:` key
  prefix, rather than a separate namespace argument. Reason: that is what makes a moved record fail to open, and the
  prefix keeps records off session keys. Fallback: add an explicit namespace argument to `put`/`get`.
- **Assumption: one record per handle plus a sealed index record per VTA** (`hcp-grants:<vta_did>`), because the backends
  cannot list keys. Reason: the record is written first and the index second, so a crash leaves an unlisted record that
  is never served. Fallback: a single record per VTA holding every grant (one nonce, larger rewrites).
- **Assumption: `confirmed` in the record is the visitor's confirmation of §3.2**, set by the host through
  `HcpClient::confirm_grant`, not something the client decides. The design note does not define it for the Rust client;
  this reading matches §3.2's "a new connection is unconfirmed". Whether reads and writes are held back until then is
  the host's rule (step 4's `confirm` in TypeScript), not enforced here. Fallback: drop the field from the record until
  step 4 settles its meaning (it is only persisted state).
- **Assumption: "checked" is separate from "confirmed" and is not stored.** A grant taken back from the store is read at
  the VTA (`hcp/grants/read-own`) before anything is presented under it, on `restore_grants` or on first use. Reason:
  §3.5 says each grant is read after a restart. Fallback: none needed; this is the plan's own rule.
- **Assumption: only a refusal that says the grant is gone ends the handle during the check** (`invalidToken`,
  `grantRevoked`, `grantExpired`, `renewalLapsed`, or `permissionDenied` not marked `retryable`). Any other leaves it in
  place, unchecked, and is returned as `HcpError::PutOff` (a transient refusal must not destroy a valid grant); the VTA is
  asked again only after its `retryAfter` (an hour at most) or a wait that doubles from 1 second to 5 minutes. A renewal
  follows the same rule. A held request asked again does not: it stays held only when the VTA could not answer
  (`unavailable`, `internalError`, `indeterminate`) or marks the refusal `retryable`, and any other refusal ends it. A
  transport failure likewise leaves the handle unchecked and unusable until the check succeeds. Fallback: end the handle on any refusal (fail closed, at the cost of the person connecting again).
- **Assumption: a persistent grant's record holds no token** (P2's rule, applied now since the record type is written
  once). On restore its token end is blank, so the existing fail-closed `runs_out_soon` renews it with the client's key
  before use; a renewal refused for good ends the handle, and one refused only for now keeps it. Fallback:
  not storing persistent grants at all until P2.
- **Assumption: the grant store write is synchronous inside the client's state lock.** Writes are small and rare (a
  grant, a renewal, a confirmation); the Azure backend already isolates its own thread. Fallback: `spawn_blocking` with
  the write ordered before the grant is reported.
- **Assumption: `RecordStore::file(dir)` is public** so a host (and the tests) can choose the file backend explicitly
  without setting `VTI_SECURE_STORE` process-wide. It is the same explicit choice, and still writes only with a seal key.
- **Assumption: the client identity is unchanged.** `ClientSecrets::store` still writes the private key through
  `SessionStore`, in the clear on the file backend, as before (§3.5: "unchanged"). The raw-read acceptance test is for
  grant records, with the identity handed in by the host.
- **Not covered:** the keyring and Azure backends were not exercised (no OS keyring or vault here); they are covered by
  the trait's `SecretStore` path through the in-memory test backend only. TypeScript follows the same rules in step 4.

## Step 3 and G3: the connect scan in `vta-hcp-client`

The task `hcp/grants/vta-answer/0.1` was a draft when this was built; it is published and pinned
now. Specification drafts, not yet published: the flows `vta-ask`, `hcp-connect` and
`hcp-fetch` (VTI-LNK-132 to 149, a draft against `dtgwg-vti-spec` `origin/main` `ffa0648`;
`hcp-fetch`, VTI-LNK-132 to 139, is registered in `dtgwg-vti-spec` PR 193).

### What was built

- `connect_scan`: the code (`ConnectScan::vta_ask_link`, `connect_link`), the readers of both
  links (`read_vta_ask`, `read_hcp_connect`), the match number, the reading of the VTA's
  signed answer (`ConnectScan::accept`), the request to the VTA that answered
  (`request_access_via`), a bounded wait over an inbox (`wait_for_answer`) and a mediator
  inbox (`MediatorInbox`, not run live).
- `host_rules`: VTI-LNK-060 on a host, a DID's text and a document's endpoints.
- `tests/vectors/connect-scan.json`: the link and number vectors, for the kit's other bindings.

### Acceptance (plan step 3), and the test that holds each

| Plan bullet | Test (`src/connect_scan/tests.rs`) |
|---|---|
| Passes the link and number vectors | `the_match_number_vectors_hold`, `the_hcp_connect_vectors_are_read_and_refused_as_stated`, `the_vta_ask_vectors_are_read_and_refused_as_stated`, `a_scan_writes_links_its_readers_read_back` |
| A second answer to one code changes nothing | `a_second_answer_changes_nothing`, `two_answers_at_once_give_one_winner` |
| An answered VTA DID or mediator that breaks VTI-LNK-060 is not contacted | `an_answered_vta_or_mediator_that_breaks_the_host_rules_is_not_contacted` |
| An answer with no or an invalid proof is ignored | `an_answer_with_no_proof_or_a_bad_one_is_ignored` |
| The request goes where the answer says, on the code's thread | `the_request_goes_to_the_vta_that_answered_on_the_codes_thread` |

### Fallback (documented)

The Rust application takes a typed VTA address and calls `request_access` (README, "The connect
scan"). There is then no code and no number; the person approves from the wallet's Requests
screen. Nothing in this step is needed for it.

### Investigated

- **The HCP demo carries no link or number vector.** `examples/hcp-demo-ts` in
  `dtgwg-trust-tasks-tf` runs the `hcp/*` tasks, not the trigger links; its scenario names no
  `_from`, `_id` or number. The vectors are Keyring's (`match-number.json`, `connectLink.test.ts`
  at `0f1d9de45`), the five numbers recomputed here independently; the `vta-ask` cases follow
  the registration and Keyring's reader (`vtaAsk.ts`).
- **Keyring's `_id` is a lower-case v4 UUID** for both flows, which is also the thread. It has
  122 random bits, below VTI-LNK-033's 128-bit floor, and it passes VTI-LNK-033's grammar only by
  accident (36 characters of `A-Za-z0-9-` that no whole number of bytes needs spared). The
  registration states the relaxation as a departure (VTI-LNK-140); see A3.6.
- **Keyring sends the "no" unsigned** from a one-time address, and the answer from a one-time
  address too. A signed answer whose `issuer` is the VTA cannot also be authenticated at the
  transport as the one-time address (SPEC 4.8.1: in-band identity and a transport identity
  must agree), so the task states its carriage (the VTA's own sender, or no sender identity).
- **Resolving a `did:web` is a contact.** So the host rules are applied to the answering DID's
  text before any resolution or proof check (`accept`, and its test).
- **No pin is possible locally.** `trust-tasks` is not installed, and the task is not on
  `trusttasks.org`, so no generated module exists. `vta-sdk` has no constant for it.
- **`hcp-fetch` was already drafted** in the links specification (VTI-LNK-132 to 139, now
  `dtgwg-vti-spec` PR 193). The connect-scan flows follow it as VTI-LNK-140 to 149.

### Assumptions

**A3.1. The task is `hcp/grants/vta-answer` 0.1, a new slug, and its URI is a literal.**
Reason: it is a new Trust Task, and nothing can pin it yet. Done: `uris::VTA_ANSWER`, with a test
that failed once `vti_specs` pinned it. It is pinned now, and the URI and payload are the generated
type's. Fallback: a rename is one constant.

**A3.2. The VTA is the document's `issuer`, with its own proof; the payload is `{ requestId }`
only.** Reason: a second statement of the DID in the payload could disagree with the proven one.
How the wallet has the VTA sign (or sends the answer from the VTA) is the wallet's and the VTA's
to settle and is not decided here. Fallback: the VTA sends it itself; the site's reading is
unchanged.

**A3.3. A decline sends nothing.** Reason: an unsigned "no" is indistinguishable from a forgery
and would let anyone who sees the code end the wait. The cost: the site waits to expiry. This
departs from Keyring, which sends `{ id, decision: 'no' }` today. Fallback: a later version
with a `decision` member and a proof-less variant, accepted only as "stop waiting".

**A3.4. The host rules run on the DID's text before resolution, then on the VTA's document.**
Order in `accept`: task, recipient, payload, issuer, window, `expiresAt`, DID host, proof, then
the document's transport, endpoints and mediators (a `did:web` mediator's own document is read
for the hosts it names), then the first-answer lock. Reason: the specification's "before it
contacts either". Fallback: none needed.

**A3.5. An answer that fails any check does not count as the first.** Reason: otherwise a
stranger with a bad-host DID could use up the code. The first answer that passes everything
wins, under the scan's lock, so two arriving together give one winner. Recorded in
VTI-LNK-142 (the connect-scan flows draft). Fallback: count the first provable
answer, whatever its hosts.

**A3.6. The request id stays a v4 UUID (122 bits).** Reason: Keyring reads exactly that and the
id doubles as the thread; changing it needs a Keyring change. Fallback: a 128-bit handle in `_id`
and the thread `urn:uuid:` of a second UUID carried in the link, a new flow version.

**A3.7. The port ban of VTI-LNK-060 is applied to endpoint hosts too.** Reason: the text says
"every endpoint host a reader contacts". A VTA or mediator on a non-default port is therefore
not contacted. Fallback: let endpoint URLs carry a port, which is a specification change.

**A3.8. The `vta-ask` reader ignores unknown names, as VTI-LNK-011 says; the `hcp-connect`
reader refuses a name that does not start with `_`, as Keyring's does.** Reason: each follows
the reader that exists. Fallback: align `hcp-connect` to ignore.

**A3.9. The client never checks a typed number.** The match number is the wallet's; `match_number`
exists so the kit's site can show the same four digits.

**A3.10. `MediatorInbox` connects the site's session with the mediator's DID in the `vta_did`
place** (the session only receives here) **and reads both legs.** Not run: whether a mediator
delivers an anonymous-sender DIDComm or TSP message to a `did:peer` is not settled by the code.
Fallback: the typed VTA address.

**A3.11. Two dependencies were added** to `vta-hcp-client`: `sha2` (the match number) and `url`
(the host parse, so that `0x7f.0x1` is refused). Both are already in the workspace lock.

### What was not run

The camera scan, a real VTA and mediator, `MediatorInbox` against a mediator, and the wallet's
signing of the answer. The specification drafts were validated with `npm run validate` in
`dtgwg-trust-tasks-tf`; the library regeneration (`npm run regen`) and the links specification's
rendering were not run (see the report).

## Step 6: create in Rust

Re-read against `main` `982040c44`. Investigated in code: the VTA already admits the
agent client for `hcp/entries/create` 0.1 and 0.2 (`is_context_client_task`,
`vta-service/src/trust_tasks/hcp.rs`); the old `vta-hcp-client/CLAUDE.md` line saying
create was not admitted was stale and is replaced. Create is `Keyed` in
`vta_sdk::retry_safety`, and the VTA dedups on a top-level, signed `idempotencyKey`
document member (`vta-service/src/trust_tasks/idempotency.rs`). The harness is
`vta-mcp/src/hcp_e2e.rs` (a real VTA with `hcp`, an embedded mediator; run
`cargo test -p vta-mcp --features hcp-e2e -- hcp_e2e`), so no fake VTA stands in for
the acceptance test; the unit tests in `vta-hcp-client/src/client/tests.rs` use the
crate's scripted wire.

- **Assumption: version 0.2.** The client sends `hcp/entries/create/0.2` (required
  `purpose`, checked against the grant), not the superseded 0.1. Reason: 0.1 is
  deprecated and a client grant is purpose-bound. Fallback: send 0.1 (drop `purpose`).
- **Assumption: `scope-denied` is `permissionDenied` on the wire.** The plan says a
  write without the action is refused `scope-denied`. The VTA never emits HCP's
  `scope-denied` or `invalid-token`; it answers the declared `permissionDenied`
  (`vta-hcp` test `hcp_decision_20_...`). The test asserts `permissionDenied`, and
  the client returns it as `HcpError::Refused { operation: CreateEntry, code }`.
  Fallback: the client could map the code to a `scope-denied` name for the kit; not done,
  since a host words refusals itself.
- **Assumption: the key is a required argument.** `create_entry(handle, request,
  idempotency_key)`. Reason: the VTA ignores an unusable key and would then create a
  second entry on a retry, and the client must never resend itself. The client
  refuses a blank or over-255-character key and a key inside the request. Fallback: an
  `Option` key with a generated default, which gives no cross-attempt protection.
- **Finding, handled: a replay names the first attempt's thread.** The VTA replays a
  recorded answer verbatim, so a retry on a fresh thread was refused by the client as
  not answering its request (found by the e2e run). Every attempt under one key now rides
  one thread named by the key (`urn:hcp:idempotency:<base64url key>`). **Assumption:** the
  VTA accepts a caller-chosen `threadId` on a first request (the e2e shows it does).
  Fallback: the VTA re-threads a replay to the retry's id (a `vta-service` change).
- **Assumption: no client-side scope check.** The client does not test the grant's
  `write` action before sending; the VTA is authoritative and records the refusal in
  its audit log. Fallback: pre-check with `grant_covering`, which would hide the
  refusal from the audit trail.
- **Assumption: no MCP tool.** `vta-mcp` gets no `hcp_create_entry` tool in this
  step (a model-facing write needs its own review); the e2e reaches the library
  client through a test-only accessor. Fallback: add the tool, mapping errors in
  `vta-mcp/src/hcp.rs`.
- **Not run:** a real phone, a real mediator outside the in-process harness, and TSP
  with a non-harness VTA document beyond what `hcp_e2e` already does.

## Step 10: one scan (10a, 10b)

Built on the connect scan of step 3. `origin/main` was still `982040c44` when this
started. 10c (Keyring sends `fetch-request` 0.2) and 10d (the TypeScript library) are not part of
this section.

### Investigated

- **`fetch-request` 0.2 needs no change for a site that does not know the VTA.** Read in
  `dtgwg-trust-tasks-tf` at `origin/main` (`specs/hcp/grants/fetch-request/0.2/spec.md`; 0.2 only
  raises `sitePeerDid` to 4,096 characters). Leg B is the provider's fetch from the site
  (`issuer` = provider, `recipient` = site, payload `{ requestId }` only). The site's whole check
  is "a request I issued and have not handed over". It signs the request "with `recipient` set to
  the leg B `issuer`", so the VTA is learned from the fetch and nothing in the code, the payload
  or the fetched request names it beforehand. The site "hands it to no other provider" (marks it
  fetched): this is the first-fetch-wins rule. This closes the plan's assumption by reading.
- **The `hcp-fetch` flow registration is already drafted** in the links specification
  (VTI-LNK-132 to 139, now `dtgwg-vti-spec` PR 193). Not duplicated here.
- **The old client could not do R4 for four reasons**, all in code: `HcpConfig` needs
  `vta_did`; `unsigned()` and `read_reply` use it as `recipient` and sender; `read_leg_b` takes a
  fetch only from it; `SessionWire` fixed its peer and leg at construction from the VTA's
  document. R4 binds all four after the fetch (below) instead of rewriting them.
- **The existing one-scan reading is reused, not copied.** The open offer calls `read_leg_b`
  with the VTA taken from the fetch's `issuer`, so the type, recipient, proof, window and payload
  checks are the same ones a known-VTA client makes, then the bound client makes them again on
  the same document.

### 10a: what in-repo tests prove of the existing one-scan start

Known VTA, TSP, `HcpClient::offer_by_code`. Everything below runs over a scripted wire
(`FakeVta`) with real signatures (`did:key`, `did:peer` site), in `src/client/tests.rs` and
`src/one_scan/tests.rs`.

| Plan "Done when" | Proven by (existing tests) |
|---|---|
| Refusing to tell the site sends nothing | `a_fetch_hands_the_request_over_and_the_pushed_grant_is_acknowledged_and_used` (nothing sent or presented before the fetch); `a_fetch_for_another_request_is_refused_and_silence_expires_the_code` |
| A declined approval pushes no grant | `a_declined_fetch_pushes_nothing_and_the_wait_ends_not_approved`, `a_handed_over_offer_ends_when_no_push_comes_in_time` |
| A second fetch of one code gets nothing | `a_fetch_for_another_request_is_refused_...`, `a_fetch_after_the_code_expired_is_not_answered_once_handed_over`; a re-fetch by the same VTA while the code is valid is answered again (lost answer), see A10.4 |
| The request and grant are the VTA's, signed, on the right threads; the grant is recorded before it is acknowledged | `a_fetch_hands_the_request_over_...`, `a_failed_acknowledgement_keeps_the_grant_and_a_repush_is_acknowledged`, `a_stale_or_wrong_issuer_response_on_a_handed_over_thread_is_refused`, `a_push_for_no_request_of_ours_is_refused_and_not_used` |
| No token in any status, event or log | the same first test, and `the_observer_hears_decisions_and_directives_without_the_token` |

**Not run, and not claimed:** a live VTA, a live mediator, a phone. The three live questions the
crate docs already list stand: a mediator accepting a TSP sign-in from a `did:peer`; the TSP layer
accepting the VTA's relationship invite to a `did:peer`; the VTA resolving `did:peer:2` for TSP
and for proofs. 10a is therefore **not done on the plan's terms** ("against a live VTA and
mediator, and record the result"); what is done is the part in-repo tests can prove, and the lab
procedure below, which is what is left.

### Manual lab procedure (10a and 10b), exact steps to run

Needs: a VTA built with the `hcp` feature of `vta-service`, a mediator it uses, a second mediator
the site uses (or the same one, for the first pass), the Keyring build of step 10c or, until it
ships, the wallet's Requests screen with the typed-address fallback, and a phone. Record the
result against each step in a dated file under `/srv/dev/scratch/`.

1. Start the VTA with HCP enabled and a mediator; note the VTA DID, and that its document lists a
   `TSPTransport` (and, for pass B, only `DIDCommMessaging`) service naming that mediator.
   `curl` or `vta` shows the document; both mediator and VTA hosts must be public DNS names
   (VTI-LNK-060 refuses `localhost`, IP literals and ports, so a local lab needs a name that
   resolves, such as a tunnel).
2. **Pass A, known VTA (10a).** Run a site on `HcpClient::offer_by_code` with
   `ClientSecrets::mint_site_for(vta_did, None)`. Expect: `offer_by_code` returns a code, the log
   shows the session open, nothing is sent to the VTA.
3. Scan the code with a wallet whose VTA is that VTA, tell the site the VTA's address, approve.
   Expect in order: the VTA's fetch is logged as handed over (`HcpEvent::HandedOver`); the grant
   arrives (`wait_for_pushed_grant` returns `Granted`); the acknowledgement is logged; a `query`
   under the handle answers. If the fetch never arrives, check the three live questions above,
   in that order, in the VTA and mediator logs.
4. Repeat with "no" at the address question (nothing may reach the site; the wait ends
   `CodeExpired`), and with a decline at the approval (no push; `NoPush` after
   `HANDED_OVER_LIFETIME`, or stop the wait early).
5. Scan the same code again from a second wallet or VTA: it gets nothing (the first VTA's re-fetch
   while valid is answered again; any other sender is ignored).
6. Revoke in the wallet: the revocation notice ends the handle, `query` fails `GrantEnded`.
7. **Pass B, open offer (10b).** Run a site on `OpenOffer::connect(ClientSecrets::mint_site(site_mediator), site_mediator, ...)`
   with the site's own mediator, which differs from the VTA's. Repeat steps 3 to 6. Also check the
   `bind` log shows the leg the VTA's document chose (TSP, then repeat with a DIDComm-only VTA).
8. Record: VTA and mediator versions, the leg used, the elapsed time from scan to grant, and each
   expectation above as passed or failed.

### 10b: what was built

- `open_scan::OpenOffer`: `connect` (the site's session with its own mediator, receive only, plus
  the code), `wait`, `arrived`, `confirm`, `confirmed`, `shutdown`; `OpenRequest`, `OpenStatus`,
  `Arrived`.
- `connect_scan::check_vta_hosts` extracted (and now returns the chosen leg), shared with the
  connect scan.
- `HcpWire::bind_peer` (default no-op), `SessionWire` with a bindable peer and leg,
  `HcpClient::with_open_wire` and `adopt_offer` (crate-private), `HcpError::NotConfirmed`.

### Acceptance (plan step 10, the parts testable in Rust), and the test that holds each

All in `src/open_scan/tests.rs`.

| Plan bullet | Test |
|---|---|
| A code before a VTA is known, nothing sent | `a_code_is_made_before_any_vta_is_known_and_nothing_is_sent` |
| First fetch whose sender proves itself, over TSP or DIDComm | `the_first_provable_fetch_binds_the_offer_and_gets_the_request_over_tsp`, `a_didcomm_only_vta_is_bound_on_didcomm`, `a_vta_that_speaks_neither_transport_is_not_bound`, `a_fetch_that_does_not_prove_itself_is_ignored_and_does_not_count`, `a_stale_fetch_or_an_expired_code_binds_nothing` |
| VTI-LNK-060 applies before the site contacts the VTA | `a_vta_or_mediator_that_breaks_the_host_rules_is_not_contacted` |
| Push held to that VTA | `the_push_is_held_to_the_vta_that_fetched`, `a_revocation_notice_from_another_sender_is_ignored` |
| Refusing to tell the site sends nothing | `a_code_nobody_fetches_sends_nothing_and_expires` (and the first test) |
| A declined approval pushes no grant | `a_declined_approval_pushes_no_grant` |
| A second fetch of one code gets nothing | `a_second_fetch_of_one_code_from_another_sender_gets_nothing`, `two_fetches_at_once_give_one_winner` |
| The visitor confirms what arrived before it is used | `the_visitor_confirms_what_arrived_before_it_is_used_and_revoking_ends_it` |
| The connection is listed, revoking ends reads | the same test (`grants()` lists it; a verified notice ends it) |
| A relayed code stays a stated risk | documented in `open_scan` and note §3.3; no code can test it |

### Assumptions

**A10.1. The VTA is named by the fetch's `issuer`, and "proves itself" means its
`authentication` proof verifies as that DID.** Reason: this is what a known-VTA client already
requires of leg B, and the specification makes the site's only check the `requestId`. The
transport's own sender authentication (TSP, or DIDComm authcrypt) is not read: the document's
proof is, as for the connect scan's answer. Fallback: also require the transport sender to equal
the issuer, which needs the wire to expose the sender.

**A10.2. A fetch counts as the first only if it passes every check, including VTI-LNK-060 on the
VTA's document.** Reason: otherwise a stranger could use up the code with a fetch the site could
not answer (same reasoning as A3.5). Cost: a stranger who can prove a DID and has a reachable,
rule-abiding document can still win the race (the relayed-code risk, unchanged). Fallback: bind
on the first provable fetch whatever its hosts.

**A10.3. The host rules run in the order of the connect scan:** the DID's text before anything is
resolved (a `did:web` proof check resolves it, which is a contact), then the proof, then the
document, its mediators and endpoints, then the lock. The site's own mediator is the site's and
is not checked against the rules; only the hosts a VTA names are.

**A10.4. A second fetch of one code from the bound VTA while the code is valid is answered
again; from any other sender it gets nothing.** Reason: the known-VTA client answers a re-fetch on
the offer's thread because the answer may have been lost; the specification has the site hand the
request to no *other* provider. Nothing is signed twice for anyone else. Fallback: answer once,
which loses a lost answer.

**A10.5. The leg the site sends on is chosen from the VTA's document (TSP > DIDComm), once, at
binding;** receiving reads both legs. Reason: the site's session is one socket and the document is
authoritative for the VTA's protocols (workspace rule). Fallback: reply on the leg the fetch
arrived on, which needs the wire to report it.

**A10.6. "Confirms what arrived" is modelled as a gate on the client:** `OpenOffer::confirmed`
returns the client and handle only after `confirm`, which needs a held grant. What the visitor is
shown is the VTA's DID and the grant (without its token). Reason: the crate cannot own the page
that shows it, but it can refuse to hand over the means to read until the host says the visitor
confirmed. A host that reads the offer's status can still see the grant's description, which is
what the visitor is shown; it cannot read under the grant without `confirmed`. Fallback: the TypeScript library's confirm of §3.2, which is the same rule.

**A10.7. `HcpWire::bind_peer` is a defaulted trait method**, not a new trait, so existing
implementors compile. `HcpError::NotConfirmed` is a new variant of a `#[non_exhaustive]` enum.

**A10.8. The code is `_c=site` by default** (`shown_on_site`), as an open offer is for a website.
A terminal site uses `offer_by_code`. Fallback: a flag on `OpenRequest`.

**A10.9. The host passes what the client needs through `OpenHost`; the grant store is built when the
VTA is known (review of #3448).** `OpenOffer::connect` took only an observer, so a grant from an open
offer was never written (`grant_store` stayed `None`) and its notice log was the in-memory default.
`OpenHost` now carries the observer, a `NoticeLog` and a `GrantStoreFor` (`Fn(&str) -> GrantStore`),
because `GrantStore::new` takes the VTA's DID and an open offer learns it only from the first proven
fetch. The factory is called once, at that fetch. **Assumption:** after a restart the host rebuilds
an `HcpClient` itself over the same site identity and the VTA's DID (from `OpenOffer::bound_vta`,
kept by the host) and the same store, then calls `restore_grants`; the crate does not resume an
offer. `mint_site` holds the site's `did:peer` in memory only, so a host that keeps grants keeps the
bundle too. Reason: the client is the same one the bound flow uses, so restore has one path.
Fallback: `OpenOffer` keeps a host-supplied identity and a `resume` constructor.

### What was not run

A live VTA or mediator; the site's own mediator session (`OpenOffer::connect` is written and
type-checked and not run); a phone; DIDComm and TSP framing (the wire is scripted in tests, and
`SessionWire` is unchanged except for its bindable peer); the TSP relationship invite from the VTA
to the site's `did:peer`. The lab procedure above is the way to run them.

## Step 14: keep a connection (P2), the library half

What the step is: the Rust library asks with `grantType: persistent` and renews; the wallet's half (accept a persistent
request, send `hcp/grants/elect`) is Keyring's. New API in `vta-hcp-client`: `HcpClient::request_access_persistent` and
`request_access_persistent_on`, and `asking_persistence(payload)` for any other call site (a connect scan's
`request_access_via` takes its payload, so a host passes `asking_persistence(payload)?`).

**Fallback of the plan (in force whenever a person does not elect persistence, or the VTA is old):** temporary grants,
24 hours at most. Nothing in the library depends on persistence being available.

Investigated (read the code, not assumed):
- **The VTA already supports all of it; nothing was built on the VTA side.** `vta-hcp` has `elect_grant` and
  `renew_grant`, `vta-service` routes `hcp/grants/elect` (management client only) and `hcp/grants/renew`
  (`trust_tasks/hcp.rs`), a persistent-asking request is held after approval until `electBy`, and the 24-hour token,
  `renewableUntil`, `renewalLapsed` (grant stays active) and `grantRevoked` are covered by `vta-hcp/src/c9_tests.rs`.
- **The client already renewed, kept no token for a persistent record, and checked restored grants before use** (step 2).
  Step 14 added the asking API and the acceptance tests. Since then a renewal refused only for now no longer ends the
  handle (`HcpError::PutOff`); only a refusal that says the grant is gone does.
- A restored persistent grant is renewed by `restore_grants` (`check_restored`), or on its first use where the host does
  not call that.
- A grant counts as persistent from `election: persistent` or `grant.grantType: persistent`; one not elected comes back
  as `election: temporary` with a token and an `expiresAt`, and is kept, ended and restored as any temporary grant.

Tests (`vta-hcp-client/src/client/tests/persistent.rs`, fake VTA): the request carries the type and a conflicting
`grantType` is refused before anything is sent; a persistent grant whose token ran out is renewed, and after a restart
renewed again with no token in the raw store; not elected stays temporary and is never renewed; revocation (while
down, and by notice) ends it; a `renewalLapsed` refusal reads as `Ended`/`RenewalRefused`, is not kept, and sends
nothing more. Real VTA: `vta-mcp/src/hcp_e2e.rs` step 6 (election persistent and temporary, restart, revoke while down).

- **Assumption: the library does not wait for the election itself.** The VTA holds a persistent-asking request after
  approval until the person elects or `electBy` passes, answering the same next step as a plain hold; `wait_for_grant`
  and `access_status` already follow it, and a person who never elects gets the VTA's own outcome (a temporary grant, or
  the hold ending). Reason: the library has no more to decide than the VTA tells it. Fallback: a `HcpEvent` when the
  hold's `reason`/`hint.electBy` shows an election pending, for hosts that want to say so.
- **Assumption: a persistent request is made with `request_access_persistent`, not a new field on the payload type.**
  The payload is a JSON value validated against the request schema, so the helper only sets `grantType`. Fallback: a
  `RequestOptions` struct passed to `request_access`.
- **Assumption: the e2e proves election, restart and revocation on the real clock; it cannot show 24 hours or the
  renewal horizon.** `MockVta` runs on the real clock and the policy bounds (horizon at least 1 day) are checked when
  config loads. Those two are shown by `vta-hcp`'s clock-injected C9 tests (VTA side) and the fake-VTA tests (client
  side). Fallback: a policy override in `MockVta`, in a later step.
- **Not run:** a real phone or Keyring election, a hosted VTA, the e2e against the mediator over TSP in CI.

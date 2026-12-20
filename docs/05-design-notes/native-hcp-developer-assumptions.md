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
- **Assumption: any refusal other than a dead-token code during the check leaves the handle in place, unchecked**, with
  the error returned (a transient refusal must not destroy a valid grant); a dead-token code (`invalidToken`,
  `grantRevoked`) ends it. A transport failure likewise leaves it unchecked and unusable until the check succeeds.
  Fallback: end the handle on any refusal (fail closed, at the cost of the person connecting again).
- **Assumption: a persistent grant's record holds no token** (P2's rule, applied now since the record type is written
  once). On restore its token end is blank, so the existing fail-closed `runs_out_soon` renews it with the client's key
  before use; a renewal refused ends the handle. Fallback: not storing persistent grants at all until P2.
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

Specification drafts, not yet published: the task `hcp/grants/vta-answer/0.1` (a draft against
`dtgwg-trust-tasks-tf` `origin/main` `51283b1a7`) and the flows `vta-ask`, `hcp-connect` and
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
that fails when `vti_specs` pins it. Fallback: a rename is one constant.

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

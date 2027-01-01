# The Human Context Protocol in the VTA: design

**Status:** V0 is on `main` (tasks A1–A6, A8, A9, X0–X4 of
[hcp-tasks.md](hcp-tasks.md)); the provider answers every task from its own
modules (§2.1). V0's remaining exit item is the tunnelled lab run with the
client team's agent client and Keyring. Since V0, `main` serves 49 `hcp/*`
task versions (V1's, V2's tasks, C9, the Management Client tasks, the
one-scan start and context sources), keeps entries in the one store
([hcp-memory-one-store.md](hcp-memory-one-store.md)), and verifies VC
Evidence (H3, part); [hcp-tasks.md](hcp-tasks.md) "After V0" lists it, and
what is still open. The gate this note set,
no HCP code on `main` before the `hcp/*` suite's first release, is met: the
suite was released on 2026-11-27 (see below and [hcp-plan.md](hcp-plan.md) §5).
**Companion to:** [hcp-plan.md](hcp-plan.md) (the milestones and work
packages), [hcp-tasks.md](hcp-tasks.md) (the demo-milestone checklist) and
[tasks/hcp-demo-plan.md](../../tasks/hcp-demo-plan.md) (the demo week).
**Owner:** Brendan Miller, Alberto Leon
**Last updated:** 2026-12-06 (§4.3: the agent's `hcp/entries/create` under a write grant, and the per-client entry cap)

**Normative sources:**
- **HCP 2.0-draft-3**, the Human Context Protocol
  ([loyalagents/hcp-spec](https://github.com/loyalagents/hcp-spec)). Normative
  citations are to commit `b790561`,
  [`spec/2.0-draft-3/specification.md`](https://github.com/loyalagents/hcp-spec/blob/b790561/spec/2.0-draft-3/specification.md).
  Section numbers below written "HCP n.n" are HCP's.
- **The `hcp/*` Trust Task family**: 28 tasks at `0.1`, status `draft`,
  targeting framework `0.6.0`, that carry HCP's operations, from
  `hcp/grants/request` to `hcp/import`. They are merged on `main` of
  [trustoverip/dtgwg-trust-tasks-tf](https://github.com/trustoverip/dtgwg-trust-tasks-tf)
  under [`specs/hcp/`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/tree/main/specs/hcp)
  (#1380, with the declared unchecked rules in #1381 and the demos in
  `examples/hcp-demo{,-ts,-go,-dart}` in #1382), published at trusttasks.org,
  and released in `trust-tasks-rs` 0.42.0, `trust-tasks-build` 0.3.0 and
  `@openvtc/trust-tasks` 0.31.10. VTI pinned the 0.43 stack (#2849) and now
  pins `trust-tasks-*` 0.44 or later with `trust-tasks-build` 0.3.1; the
  library's replay exclusion (dtgwg-trust-tasks-tf #1423) acts only inside its
  own consume pipelines ([hcp-plan.md](hcp-plan.md) §5). A `draft` may change without a version bump,
  so V0 still pins the bundles by digest at X0 ([hcp-plan.md](hcp-plan.md)
  §3.1). Two shared documents state what every task relies on:
  [`specs/hcp/_shared/0.1/CONVENTIONS.md`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/blob/main/specs/hcp/_shared/0.1/CONVENTIONS.md)
  (the family error codes, §1) and
  [`specs/hcp/_shared/0.1/QUESTIONS.md`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/blob/main/specs/hcp/_shared/0.1/QUESTIONS.md)
  (the questions put to the HCP editors, each with the assumption the suite
  takes). "Question n" below is that file's numbering, and a task named
  `hcp/x/y` below means `specs/hcp/x/y/0.1/spec.md` there.
- **Framework and shared tasks:** `task-consent/request/0.1`,
  `task-consent/decision/0.2`, `trust-task-next-step/0.1`,
  `trust-task-discovery/0.4`.
- **Transport:** the Trust Tasks TSP binding `tsp/0.3`
  (`bindings/tsp/0.3/spec.md`), which requires TSP 1.0 (version code
  `YTSP-BAA`) and refuses a TSP draft. The VTA speaks TSP 1.0
  (`affinidi-tsp` 0.5) and pins `trust-tasks-tsp` 0.45 (first 0.43, #2849), whose binding
  refuses a draft as `tsp/0.3` §2.2 requires ([hcp-plan.md](hcp-plan.md) §5). An
  agent client on `@openvtc/trust-tasks-tsp` older than 0.2.0 speaks only the
  Rev 2 draft and cannot exchange a message with the VTA.
- **The VTI specification**: *Access control* (VTI-ACL-*), *Approvals*
  (VTI-APV-*), *Audit* (VTI-AUD-*), *Transports* (VTI-TRN-*) and *Operations*
  (VTI-OPS-*).

Where this note disagrees with any of them, the source is right and this note
is the defect.

---

## 1. What HCP is, and how VTI carries it

HCP is a protocol for a person's **context**: the facts, preferences and
history an AI agent needs to act for them. A **Provider** holds the person's
context as *entries* (HCP 4.2) and discloses them to *clients*, such as an
agent, only under a **grant** the person approved (HCP 6.1). Every disclosure
is bounded by category, purpose and quantity (HCP 7.1–7.2) and carries a
`useUntil` after which the client must not use its copy (HCP 7.6). Every act
is audited (HCP 8), and a revoked grant stops working at once, with a notice
to the client (HCP 6.2).

HCP has three layers (HCP 1.2): **Core** (the data model and rules), two
**Bindings** that put Core on a wire, HTTP (HCP 9) and MCP (HCP 10), and
**Profiles** that tighten Core for a posture or a domain (HCP 11–17). A
provider claims conformance by listing identifiers in `conformsTo` in its
discovery document, and claims a binding or profile whole or not at all
(HCP 18.1).

VTI carries HCP as **Trust Tasks**: each HCP operation is an `hcp/*` task
served by the VTA's existing spine, so it rides TSP, DIDComm or REST like any
other task, with a document proof by its issuer (VTI-OPS-020) under the same
document rules on every transport (VTI-OPS-021).
That carriage is not an HCP binding. HCP has no identifier for it and opens no
extension point for bindings (HCP A.1, A.3), and every `hcp/*` specification
says a provider MUST NOT claim the carriage in `conformsTo` and advertises the
tasks through `trust-task-discovery` instead (question 1). So the plan
builds the **HTTP Binding beside the Trust Task handlers**, over the same
handlers, and makes the conformance claim on the HTTP side. *(Dropped on
2026-12-01 with the client team's agreement, A10 and the full binding with
it: no client needs plain HTTP, and `hcp/*` over REST stays
`permissionDenied`; [hcp-plan.md](hcp-plan.md) §3.4.)*

The two paths share one set of handlers, one grant store and one audit trail;
read the diagram as "the claim attaches only to the right-hand side":

```text
  +------------------ one VTA: vta-hcp handlers, one grant store -------------------+
  |                                                                                 |
  |  Trust Task carriage                     HTTP Binding /v2/* and discovery       |
  |  (TSP, then DIDComm, then REST)          (HCP-Version, problem+json, Bearer)    |
  |  hcp/* tasks, trust-task-discovery                                              |
  |  never in conformsTo                     listed in conformsTo (from V2)         |
  |  used by: Keyring, the agent client      used by: the conformance suite, HTTP   |
  |                                          clients, an MCP bridge (HCP 10.5)      |
  |                                                                                 |
  +------- Core semantics, audit and revocation are identical on both paths --------+
```

Until the HTTP Binding is complete (V2 in [hcp-plan.md](hcp-plan.md)), the
VTA is an **HCP-aligned pilot**: it implements HCP's semantics, marks every
open reading "pending HCP confirmation", and lists **no** HCP identifier in
`conformsTo`. "Aligned" is our word, not HCP's; HCP has no partial
conformance (HCP 18.1).

## 2. Where the code stands

Read against `main` as of 2026-11-25; there is no HCP code in the workspace.

| Area | Today | What HCP needs from it |
|---|---|---|
| Someone-else-approves | `task-consent/request` + `decision` (`trust_tasks/task_consent.rs`, `consent_request.rs`): the VTA mints one signed request per approver, binds it to a salted digest of the payload, pushes it, and at threshold writes a single-use grant the requester's resubmit consumes (`policy_gate.rs`). `operations/vault/oob_sign_in.rs` `remote_approval` builds a pending consent for a request the policy engine did not raise, with a bound approver and its own digest. The policy gate raises consent only from the Policy Decision Point (a `requireConsent` rule), which is off by default (`[policy] enforcement = false`, `vta-config/src/lib.rs`), and no ACL entry field raises it; a `remote_approval`-style producer does not go through the PDP | The person's affirmative act for a grant (HCP 6.1.6), approved on Keyring. Reused as is, with a new producer, so HCP does not depend on enabling the PDP |
| Step-up | `auth/step-up/approve-request/0.5` (`trust_tasks/step_up.rs`) elevates the requester's own session; its approver is always the requester (`initiate_self_step_up`). An entry's stored `stepUp.require: self` gates its own requests (`trust_tasks/entry_step_up.rs`); `delegated` is refused, never satisfied by elevation, and `stepUp.approver` gates nothing | Not usable for a third party's request: elevating a session on someone else's approval is what VTI-APV-005 forbids; see §5.1 |
| Outbound push | `vti-common/src/trust_task_push.rs` (`push_trust_task`): one engine (TSP, then DIDComm, then REST); `PushReissuer` re-signs a document with a fresh `id` and `issuedAt` when a retry would fall outside its acceptance window; a `did:key` recipient is reached through the VTA's own mediator. No ACL entry is needed to send | The revocation notice (HCP 6.2.3), re-issued on every attempt (§8) |
| Inbound from a party with no ACL entry | `messaging/auth.rs` admits an ACL entry, a `PUBLIC_URIS` task (proof-optional, read-only), or a module's `is_counterparty_task`; `messaging/tsp_inbound.rs` refuses an unsolicited message from anyone else | The agent client has no ACL entry (§4.3) |
| Revocation | `consent/revoke` pushes nothing | Notice, retry, `revocation.notified` |
| Audit | The chained sink (`vta-audit`), `VtaOperation` dotted actions, the `audit_coverage` census | HCP's event vocabulary (HCP 8.1) |
| Rate limits | `operation_budget` and the REST limiters apply to every task | Revocation MUST NOT be rate-limited (HCP 6.2.1, 6.2.3) |

What is kept: the spine, the policy gate, task consent, the push engine, the
audit chain, key custody and the keyspace discipline. HCP adds a subsystem; it
changes none of them.

### 2.1 Where V0's invariants are held

The table above is the code this design read. What V0 built on it, by task,
and where each invariant lives. `vta-hcp/CLAUDE.md` keeps the provider's rows
in more detail; `vta-service/CLAUDE.md` ("HCP provider") keeps the spine's.

| Task | Invariant | Held in |
|---|---|---|
| A1 | The `hcp/*` bundles (V0's seven 0.1 bundles; 51 versions now) are pinned byte for byte, by digest | `vti-specs-hcp/trust-tasks.lock`; `trust-tasks -C vti-specs-hcp check`; the build checks every bundle against the lock |
| A2 | Only the per-request check builds a `VerifiedGrant`; its order is proof, token, grant, binding (client = sender = proven issuer), tombstone, expiry, scope (§4.2) | `vta-hcp/src/check.rs` (`verify_grant`, private fields, a `compile_fail` doctest) |
| A2 | Revoked, expired and unknown tokens answer `hcp:invalidToken`; outside the grant, `permissionDenied` with one fixed message; a wrong-VID token, `permissionDenied` and a security alert; never `scope-denied` or `invalid-token` (decision 20) | `vta-hcp/src/error.rs` (`HcpError::refusal`, `PERMISSION_DENIED_MESSAGE`); `tests::hcp_decision_20_*` |
| A2 | Tokens are 256-bit, stored only as SHA-256, `Zeroizing`, with a redacting `Debug`; `tokenExpiresAt` = the grant's `expiresAt` (decisions 5, 21) | `vta-hcp/src/token.rs`; `store::HcpStores::insert_token`; `provider::IssuedGrant` |
| A2 | The `subject.id` and `ref` secrets are reached only through key custody (§10) | `vta_hcp::ctx::HcpKeys`; `vta-service/src/operations/hcp.rs` (`CustodyHcpKeys`) over `vta_keys::custody::derive_instance_secret` (custody rule 8) |
| A2 | Audit before the state change, fail closed; revocation best-effort (§7, VTI-AUD-003) | `vta_hcp::events::{record, record_best_effort}`, the only writers of `hcp.*` rows |
| A2 | Backup keeps grants, clients, tombstones, entries and notices; drops token hashes, holds and the index (§10) | `vta-keyspaces` (`BACKED_UP`, `EXCLUDED_FROM_BACKUP`); `vta-backup`'s round-trip census; `events::rebuild_index` after a restore |
| A3 | A held request answers `trust-task-next-step` (`continuation: resubmit`, `hint.retryAfter`), never an error; the person is asked once per hold (§5.2, decision 4) | `vta_hcp::request::request_grant`; `trust_tasks::hcp::{raise_consent, held_next_step}` |
| A3 | The consent request is bound to the payload digest and the Management Client, single-use, with the six §5.1 effects and `parentThreadId` = the held `threadId` (decision 19, VTI-APV-004) | `trust_tasks::hcp::{consent_key, raise_consent, consent_status}` (`store_bound_pending`, `consume_grant`); `request::effects` |
| A3 | Another `issuer` on a thread is `permissionDenied`; a changed payload `malformedRequest`; decline, timeout and an ended thread one `permissionDenied`; a thread never reopens while it is remembered (decision 18) | `vta_hcp::request::request_grant` (`HoldState::Ended`) |
| A3 | An ended thread is remembered while a resubmission on it could be answered, then forgotten with its `consent:` row (§5.2, §10) | `vta_hcp::request::{remembered_until, sweep_ended_holds}`; `vta-service/src/operations/hcp.rs` (`sweep_loop`) |
| A3 | The person's approval is spent only by an issued grant, and every change to a hold or a notice is a compare-and-set, so racing requests issue one grant, ask the person once and record `revocation.notified` once (X4's review, M1 and L1–L4) | `vta_hcp::request::{first_submission, resubmission, issue}`; `vta_hcp::store::HcpStores::{insert_hold, replace_hold, replace_notice}`; `vta_hcp::notify`; `trust_tasks::hcp::handle_grants_request` (the approval put back after a failed issue) |
| A3 | The client is registered at approval, never from the request, its `issuer` VID the notice VID (decision 10, question 52) | `vta_hcp::request::record_decision`; `trust_tasks::hcp::consent_decided` |
| A5 | A revoke takes effect at once and is never charged, rate-limited or gated (decision 8, HCP 6.2.1); a repeat succeeds quietly, an unknown grant is `permissionDenied` | `vta_hcp::revoke::revoke_grant`; `trust_tasks::UNCONDITIONED_URIS` (`hcp_decision_8_unconditioned_census`) |
| A5 | A notice goes only to a client holding a disclosed entry, at its registered VID; a fresh document per attempt, one `noticeId`, one retry owner; delivered means acknowledged by that VID; nothing after 24 hours (§8) | `vta_hcp::revoke::holds_disclosed_entries`, `vta_hcp::notify`; `trust_tasks::hcp::{send_notice, requeue_notices, notice_still_owed, handle_notice_answer, notice_error, expire_notices}`; `messaging::push::push_trust_task_until_answered` |
| A8 | The agent client has no ACL entry and is admitted only to `grants/request`, `entries/query` and the notice acknowledgement, after the ACL refused it, on a zero-authority claim (§4.3, decision 6) | `trust_tasks::hcp::is_context_client_task`; `messaging/auth.rs` |
| A8 | Governance and a tokenless `entries/create` answer only a key on the Management Client list; a held request is put to its primary (§4.4, decision 7) | `trust_tasks::hcp::{management_authority, enrolled, management_client}`; `ManagementAuthority::from_listed_key` |
| A8 | `hcp/*` over REST is `permissionDenied`; a missing proof is refused before any HCP code (decision 5, question 53) | `trust_tasks::hcp::refuse_unbound`; the spine's specification-policy check |
| A8 | No token in the duplicate-execution record, the idempotency cache or a log | `trust_tasks::hcp::{response_carries_token, reissued_on_redelivery, carries_token}`; `vta_sdk::retry_safety`; `hcp_token_census` |
| A8 | Discovery lists the served tasks (six in V0, seven with A7's `directives/set`, 49 versions now) with the feature and none without; `vta_call` refuses `hcp/*` (§9.4) | `trust_tasks::hcp_tests::hcp_9_4_*`; `vti_mcp_common::guard::never_bridged` |
| entry governance | `hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes}` (pulled forward from V2) from the Management Client only, by `entryId`, in any status; a hard delete erases the entry and every version, never returned again, a second one the same `permissionDenied` as an unknown entry; confirm, set-categories and restrict-purposes make no new version, `hcp:versionConflict` on a stale `expectedVersion` after the authorization checks; the person's purpose narrowing honoured with the asserter's list by query and get; each event before the change, failing closed (HCP 5.4.2, 3.8, 4.2.1, 4.2.6) | `vta_hcp::entry_governance`; `trust_tasks::hcp::handle_entries_{hard_delete,confirm,set_categories,restrict_purposes}` |
| import | `hcp/import` (pulled forward from V2) from the Management Client only; the whole export read first (a rule with neither `operators` nor `requires` refuses it); one outcome per entry, never overwriting; provenance as exported; `categoryMap` replacements as `context.recategorized`; rules and directives applied as the person's own; `context.imported` and the rest before anything is written, failing closed; a dry run changes nothing (HCP 5.4.3) | `vta_hcp::import::import`; `trust_tasks::hcp::handle_import` |
| chunked export and import | `hcp/export/initiate`, `hcp/import/initiate`, `hcp/transfer/{get-chunk,put-chunk,end}`, `hcp/import/finalize` (trust-tasks-tf #1486): the backup family's chunks; the export's document and the import's run exactly those of `hcp/export` and `hcp/import`; bound to the opening VID and its authority (`notFound` to anyone else, `terminalState` once the authority ends); never backed up; ended by a hard delete of an entry its bytes name | `vti_common::backup_transfer::chunked`; `vta_hcp::export::export_document`; `trust_tasks::hcp::transfer` |
| export | `hcp/export` (pulled forward from V2) from the Management Client only (a Context Client's token refused, the agent refused at the ACL); every entry in every state with its `id`, `excludeDeleted`, superseded versions and the audit log only where asked (`options` always says which), the directives, the standing rules, and `delegations` `[]` (none held); one document under 14 MiB, else `hcp/export:tooLarge` with nothing recorded; `context.exported` with the options, before the answer, failing closed (HCP 5.4.1) | `vta_hcp::export::{export, export_within}`; `trust_tasks::hcp::handle_export` |
| lists | `hcp/grants/list` (pulled forward from V2): the Management Client is listed every grant by its status now, paged by a cursor bound to the status; a Context Client's own token lists its own grant alone, delegation withheld (question 19); no event. `hcp/directives/{list,remove}`: the Management Client only; the list is every directive held; a removal records `directive.removed` first, failing closed, never the `text`; an unknown or removed directive is `permissionDenied` (question 27) | `vta_hcp::grant_list::{list, list_own}`, `vta_hcp::directives::{list, remove}`; `trust_tasks::hcp::{handle_grants_list, handle_directives_list, handle_directives_remove}` |
| A7 | `hcp/directives/set` from the Management Client only; `directive.set` recorded first, failing closed, never the `text`; every query result carries the directives whose operators and categories apply (HCP 6.4) | `vta_hcp::directives::{set, for_client, operator_matches}`; `trust_tasks::hcp::handle_directives_set` |
| A9 | The demo end to end over real transports, and each refusal | `vta-service/tests/it/hcp_demo.rs`, its transcript `hcp_demo.transcript.golden.txt` |
| A4 | A query returns at most min(`maxEntries`, 20) of the grant's entries for its purpose, never padded, in lexical relevance order with recency breaking ties, each a `Disclosure` under a grant-scoped `ref` with its own `useUntil` = min(+1 h, the grant's `expiresAt`, the entry's `validUntil`, which applies first, HCP 7.6 item 1); `context.read` recorded first, failing closed (§6, question 58) | `vta_hcp::query::query`, `vta_hcp::refs::disclosure_ref`, `vta_hcp::entries::disclosure_use_until` |
| A4 | A create is `person-declared` only (`model-inferred` refused `malformedRequest`, HCP 15.1); under a token it needs `write` on every category and the grant's subject; with none it is stored, asserted and audited under the person's own id, the Management Client's pairwise id, whatever `subject.id` it carried (§4.4); no token is stored; a re-delivered document gets the original answer and no second `context.created` | `vta_hcp::entries::create`, `vta_hcp::refs::entry_id_for_write`; `trust_tasks::hcp::handle_entries_create` (the write check, `permittedPurposes`) |
| A6 | The audit log and the disclosure summary answer only the Management Client (a Context Client is refused both), are read from the HCP index (the chain's projection) and append no HCP event; the log is HCP 8.2 events, entries by id, references only; the summary is per client with the notice state from the client's last notice (question 59); paging by an opaque server-side cursor, absent on the last page (§7) | `vta_hcp::audit::read`, `vta_hcp::disclosures::summary`, `vta_hcp::cursor`; `trust_tasks::hcp::{governance, record_read}` |
| C9 | A persistent grant only by the person's election (`hcp/grants/elect`, governance), never pre-selected; `hcp/grants/renew` by the client's own proof, no token presented; a token-carrying response never recorded (§4.1) | `trust_tasks::hcp::{handle_grants_elect, handle_grants_renew}`, `RequestVersion`; `vta_hcp::request::elect`, `vta_hcp::renew::renew` |
| Management Client | `hcp/management-client/{get,set}`; a list of keys, any listed key governing, a held request put to the primary; removal of another key delayed (§4.4) | `trust_tasks::hcp::{handle_management_client_get, handle_management_client_set, enrolled, management_client}`; `vta_hcp::management_client` |
| one-scan | `hcp/grants/fetch-request` only from the Management Client in effect, over TSP or DIDComm; the fetched request verified as received and held as the site's; `hcp/grants/issued` pushed once per approval, no token kept (§5.3) | `trust_tasks::hcp_fetch`; `vta_hcp::model::FetchedRequest` |
| one store | `hcp/context-sources/{set,get}` by the Management Client; every entry read and write a memory item of the source with an `hcp*` sidecar, under the `vta/memory` namespace lock; `hcp_entries` migrated, never written ([hcp-memory-one-store.md](hcp-memory-one-store.md)) | `vta-service/src/operations/hcp_one_store.rs` (`OneStore`); `vta_hcp::context_sources`; `trust_tasks::hcp::handle_context_sources_{set,get}` |

## 3. Roles and components

| HCP role (HCP 3.2) | VTI component | Identity and keys | Notes |
|---|---|---|---|
| HCP Provider and Authorization Service (3.2.4, 3.2.5) | The VTA, with the `hcp` cargo feature: the `vta-hcp` subsystem crate behind `vta-service/src/trust_tasks/hcp.rs` | The VTA's DID; signs consent requests, notices and responses | One instance per VTA, so per person; trust contexts are partitions inside it |
| Provider Operator (3.2.8) | The person, when self-hosted; otherwise the host (a lab, a fleet, a Nitro deployment) | — | Recorded in VTA configuration |
| Management Client (HCP Client, 3.2.3), and the consent surface | **Keyring**, the VTA's admin app, over DIDComm v2 | The admin DID in the ACL; biometric or passcode on the decision | Governance tasks, and every approval |
| Context Client (HCP Client, 3.2.3) | **The agent client**: a CLI for the demo, then the agent plugin | Its own VID with a mailbox on a mediator; `client.id` is the `issuer` VID | **No ACL entry.** Its authority is the grant |
| Context Subject and Authorizing Principal (3.2.1, 3.2.2) | The VTA's person | No HCP key; `subject.id` is an HMAC of the client VID under a per-instance secret, so each client sees a different identifier | Delegates arrive with the Delegated Authorization Profile (V3) |
| Authorization Service under OAuth (13) | **The OAuth sidecar** (V3), a separate process | Its own TLS key only | §9 |

The architecture, with each trust boundary; read it as "everything that holds
authority is inside the VTA box, and everything around it either relays or
asks". The HTTP clients on the right include the conformance suite and, from
V3, third-party clients' resource requests, which never pass through the
sidecar:

```text
  person: scans the QR, types the number, approves with a biometric
        |
  +-----v--------------------+                        +---------------------------+
  | Keyring (phone)          |                        | Agent client: CLI, plugin |
  | Management Client and    |                        | Context Client; own VID,  |
  | consent surface          |                        | no ACL entry              |
  +-----------+--------------+                        +-------------+-------------+
              | DIDComm v2 authcrypt: admin DID,                    | TSP, sealed and signed:
              | document proof, ACL admin role                      | issuer proof, grant token
  +-----------v-----------------------------------------------------v-------------+
  | mediator: relays envelopes and holds mailboxes; reads no payload              |
  +---------------------------------------+---------------------------------------+
                                          |
  ==== enclave boundary (Nitro, optional) v========================================
  || VTA                                                                         ||
  ||  spine -> policy gate -> hcp handlers (vta-hcp, cargo feature `hcp`)        ||
  ||  grants, token hashes, tombstones, holds, entries, directives, notices      ||
  ||  audit chain (fails closed); signing keys and the subject.id secret,        ||
  ||  reached only through key custody                                           ||
  ||  HTTP Binding /v2/* (V1 parity, V2 full) <----------------------------------++--- HTTP clients
  ========================================^========================================
                                          | internal API: mTLS (over vsock under Nitro)
  +- - - - - - - - - - - - - - - - - - - -+- - - - - - - - - - - - - - - - - - - -+
  : OAuth sidecar (V3, optional; on the parent instance under Nitro):             :
  : authorize, PAR, token, metadata, registration.                                :
  : Holds no VTA key, no token and no grant.                                      :
  +- - - - - - - - - - - - - - - - - - - -^- - - - - - - - - - - - - - - - - - - -+
                                          | OAuth over HTTPS
                                  third-party clients
```

| Boundary | Protection (V0) | Later |
|---|---|---|
| Agent client → VTA | TSP 1.0 under binding `tsp/0.3`, sealed and signed with `VID_sndr` = `issuer`; a document proof by `issuer` (`proofPurpose: authentication`) is required on every `hcp/*` request (question 53); the token's client must equal `issuer`, else `permissionDenied` (the suite's token binding, question 22); admitted with no ACL entry only for the agent-sent `hcp/*` tasks (§4.3) | HTTP Bearer over the HTTP Binding (V1); OAuth (V3) |
| Keyring → VTA | DIDComm authcrypt from the admin DID, a required document proof by that DID, the ACL admin role; `accessToken` omitted, which the suite allows on the 18 governance requests and on `hcp/entries/create` (question 56): the VTA checks that the proven `issuer` is the enrolled admin DID (§4.4) | Dedicated management tokens (V1) |
| VTA → Keyring | A VTA-signed `task-consent/request` carrying the held request's HCP 6.1.6 items, with `parentThreadId` set to the held request's `threadId` (the suite's SHOULD, `hcp/grants/request`, "Holding while the person decides"; the VTA always sets it); Keyring accepts it only for the VID it scanned and when `parentThreadId` equals the `threadId` it scanned (§5.2) | Same |
| VTA → agent client | A VTA-signed notice (`hcp/grants/revoked`), a fresh document per attempt with a stable `noticeId`, pushed over TSP to the VID the client registered for notices (§8) | Security Event Tokens over RFC 8935 (V3) |
| REST `/trust-tasks` | `hcp/*` refused: REST carries no sender binding | Allowed, taking the required `issuer` proof (already checked as the session's subject) as the sender binding (V2+; no current client needs it) |
| Retained copies | A token is never logged; the accepted-document store keeps the request's digest and never a response carrying a token, the idempotency cache never keys `hcp/grants/request`, and a schema error never quotes a token-carrying payload; a proof is verified at receipt only. `hcp_token_census` (`vta-service/src/trust_tasks/hcp_tests.rs`) asserts it (A8) | Same |
| Model provider | The demo client answers deterministically from the entries; the token never enters a model's context or a tool result (HCP 10.5, §4.2) | Question 46 (N3), on which the suite takes no assumption yet; a dedicated `vta-mcp` HCP tool (V1, §9.4) |
| Enclave (Nitro) | The VTA runs inside; the sidecar, when there is one, outside on the parent | §9.3 |

## 4. Authority

### 4.1 Grants

A grant (HCP 6.1.5) names the client, the categories and actions, the
purposes, whether it is temporary or persistent, and when it expires.

- **Temporary by default**: a temporary grant lasts 4 hours unless the
  request says otherwise (`expiresIn` absent, in the `hcp/grants/request`
  specification), and none outlives 24 hours (HCP 6.1.3). A persistent grant is
  never pre-selected; it is its own act after the person confirms (C9, below).
- **Persistence by election (C9; the suite's `hcp/grants/elect` 0.1,
  `hcp/grants/request` 0.2).** A request with `grantType: persistent` is put to
  the person with an `electBy` instant: the hold's expiry plus
  the policy's `election_window` (5 minutes by default; `[hcp]
  election_window_secs`, 60..3600). The consent request carries it as
  `payload.ext["vnd.trusttasks.hcp-carriage"].electBy`, and the
  `hcpGrantTerm` effect says persistence will be asked separately
  (`persistenceOffered`, `electBy`). An approval issues nothing: the hold waits
  (`HoldState::AwaitingElection`, the approval kept in it) and a resubmission
  is held. The Management Client then sends `hcp/grants/elect` as a governance
  task: `persistent` issues the grant with `expiresAt: null`; `temporary`
  issues the temporary grant at once. With no election by `electBy`, the next
  resubmission or late election issues it temporary, and a late election is
  refused `electionClosed` naming the grant. A second election is
  `alreadyElected`; one for a request not awaiting it is `notAwaiting`.
  `grant.issued` records `election` (`persistent`, `declined`, `none`) and
  the election's modality (the approval's when none is given), and the 0.2
  response says `election` to the client.
- **Renewal (C9; `hcp/grants/renew` 0.1).** There is no refresh token: the
  client renews by naming `grantId`, signed by its own key (HCP 13.6's sender
  constraint, by construction). An unknown grant or another client's is the
  one `permissionDenied`; then `grantRevoked`, `grantExpired` (a temporary
  grant past `expiresAt`) or `renewalLapsed` (a persistent grant whose last
  token is older than the policy's `renewal_horizon`, 30 days by default;
  `[hcp] renewal_horizon_days`, 1..365, at most HCP 13.4's 1 year). The last renewal time is kept beside the grant
  (`issued:<grantId>` in `hcp_grants`, backed up), so a restore does not lapse
  a grant in use. Its response carries a token, so it is never recorded and a
  re-delivered copy is renewed again.
- **Purposes** (HCP 6.1.5.2): each purpose in a request's `access` detail
  carries a `code`, an absolute URI (here an IRI), and a `description`, both
  REQUIRED by `hcp/grants/request`; the VTA shows its own description where it
  has one for that code. A detail may name none; the person is then asked to
  choose. The IRIs are the Trust Over IP DTG registry's,
  `https://registry.trustoverip.org/dtg/purpose/<name>/<n>`; the demo uses the
  two draft entries proposed there, `task-execution/1` and `personalisation/1`,
  the absolute forms of VTI's `taskExecution` and `personalisation`
  (Appendix H). The VTA reads the IRIs from configuration, so a rename in the
  registry's review needs no code change (decision 9).
- **Widening** an existing grant needs a new affirmative act (HCP 6.1.6, last
  item). A client that needs more categories asks for a new grant.
- **Narrowing** at approval is not in V0. The suite allows it:
  `hcp/grants/request` returns `grant.access` as the person approved it, which
  may be narrower than asked, and the person may choose a shorter lifetime than
  `expiresIn`. The VTA does not offer it in V0 because
  `task-consent/decision` carries approve or deny and no choices, so the person
  approves the grant as asked or declines it; a client still reads what was
  granted from `grant.access`, never from its request. A narrower grant
  afterwards comes from governance tasks: in V0,
  revoke and let the client ask again for less; now also `hcp/rules/*` and
  `hcp/entries/restrict-purposes` (pulled forward from V2). Carrying choices in the decision would need
  a new `task-consent/decision` version, and none is planned.
- **A grant belongs to the client VID it was issued to.** A new identity is a
  new client, with a new grant. `acl/swap-key` moves an ACL entry to a new key
  and never moves a grant. Where an agent holds both a grant and an ACL entry
  (for example, one also connected on Keyring's base agent-connect path),
  disconnecting it in Keyring revokes both: the grant through
  `hcp/grants/revoke`, with its notice (§8), and the ACL entry.

### 4.2 Tokens and the per-request check

- **Opaque, 256-bit, hashed at rest.** The VTA keeps only SHA-256 of each
  token, never logs it, holds it in `Zeroizing` with a redacting `Debug`, and
  never restores a token hash from a backup.
- **One check, one door.** Every context operation runs the per-request check:
  grant status, tombstone, expiry, client VID equals the sender equals
  `issuer`, category and purpose. It returns a `VerifiedGrant`, a typestate
  with private fields that only the check can build; a handler that needs a
  grant takes one.
- **The token lives as long as the grant.** The response's `tokenExpiresAt`
  equals a temporary grant's `expiresAt` (4 hours by default), as
  `hcp/grants/request` ("Response") says it SHOULD. A shorter token would end
  in `hcp:invalidToken` under a grant that is still live. The same section sets
  two caps that take precedence: a persistent grant's token (its `expiresAt` is
  `null`) ends 24 hours after minting (HCP 13.4; `check::token_ends_at`), and
  the client renews it with `hcp/grants/renew`; and a token under a grant
  covering `health_context` SHOULD NOT last more than 1 hour (HCP 16.2), which
  the VTA does not yet apply.
- **Refusals use the suite's wire codes.** A revoked, expired or unknown token
  answers `hcp:invalidToken` (`retryable: false`), which the client reads as
  notice of revocation (HCP 6.2.2). A request outside the grant (a category or
  purpose it does not cover, or an entry that does not exist) answers
  `permissionDenied` with one fixed `message` whatever the reason (HCP 5.5).
  HCP's `invalid-token` and `scope-denied` are its Core error codes (HCP 5.5),
  sent over HTTP as problem details (HCP 9.7); they are not codes on this wire,
  and the VTA never sends them over the Trust Task carriage. The three family
  codes, `hcp:invalidToken`, `hcp:versionConflict` and `hcp:credentialInvalid`,
  are defined once in the suite's `CONVENTIONS.md` §1, each `retryable: false`;
  V0 reaches only the first. A code only one task can reach is namespaced under
  that task (`hcp/export:tooLarge`, served since export was pulled forward). Throttling answers `unavailable` with
  `retryAfter`, never on a revocation (§8). A token presented by the wrong VID
  answers `permissionDenied` (the suite's token binding, question 22). The
  binding is checked before the token's status and expiry, so the answer is the
  same whether the token is live, revoked or expired: the presenter learns
  nothing about whether a token it should not hold is still worth using, as the
  suite's reference providers do (trust-tasks-tf #1427). Only an unknown token
  answers `hcp:invalidToken` to anyone; question 49 (N6) is still open.
- **A proof on every token-carrying request.** The suite makes the request
  proof REQUIRED wherever a request carries `accessToken` (question 53), so the
  binding always applies: an unsigned request with a valid token is refused,
  where HCP's HTTP Binding would serve it. Every `hcp/*` document is signed for
  `proofPurpose: authentication`, the framework default, both what the VTA
  verifies and what it signs (next steps, responses, notices).
- **Out of the model's context** (HCP 10.5). An agent runtime holds the token
  in the component that builds and sends the document. The token never enters
  a model's context and is never returned as tool content, the rule
  `hcp/entries/query` ("The access token") states for every `hcp/*` task. The
  demo's client has no model in the loop (decision 15); `vta-mcp` needs a
  dedicated HCP tool
  for it, never the generic `vta_call` (§9.4).
- **Sender binding holds on TSP and DIDComm only**, which is why `hcp/*` is
  refused over REST on the transport alone (`refuse_unbound`). An HTTPS
  request to an HCP task already carries a required `issuer` proof, verified
  as the session's subject; serving REST means taking that proof as the sender
  binding the token check needs, and admitting a client with no ACL entry over
  HTTPS, which today cannot open a session. A V2+ item (decided 2026-12-07). No current client needs it: Keyring uses
  DIDComm, and `vta-hcp-client` uses TSP, then DIDComm.

### 4.3 Admitting a Context Client that has no ACL entry

The agent client is a third party. It must not hold an ACL entry: an entry
confers authority under VTI-ACL-001, and the client's authority is meant to
be the grant and nothing else.

`messaging/auth.rs` already admits parties with no entry in two ways, and
only one fits:

- **`PUBLIC_URIS` does not.** It is for proof-optional, read-only tasks, and a
  census holds it to that (`every_public_task_is_proof_optional_and_read_only`).
  The agent-sent `hcp/*` tasks mutate and require a proof.
- **A counterparty hook does.** Like `notifications::is_counterparty_task`, a
  new `hcp::is_context_client_task` admits only the agent-sent `hcp/*` URIs,
  and only after the ACL has refused the sender (`AppError::Forbidden`). It
  yields a **zero-authority** claim: the handler reads nothing authoritative
  from it, and authority comes from the grant token or the held request.

The same hook admits the client's acknowledgement of a revocation notice
(§8), which `tsp_inbound.rs` would otherwise refuse as unsolicited.

It also admits `hcp/entries/create` (0.1 and 0.2), so the agent writes under
a grant with no ACL entry: the suite's `hcp/entries/create` ("Authorization")
makes the grant the authority, each category written needing the grant's
`write` (HCP 5.2.3). Admission confers nothing. With no `accessToken` a
create is the Management Client's (§4.4), and a zero-authority sender is
refused `permissionDenied`; with one, the per-request check demands `write`
on every category, so a read-only grant is refused the same way. The write
rules are unchanged: a `model-inferred` create is refused (§6), so an agent's
own inferences still reach the person's context only through its folder and
`vta/memory` (hcp-memory-one-store.md §5), never over HCP.

A grant bounds what a client may write, not how much, and the only other
limits on a create were the operation budget and the 64 KiB per entry. So
the provider caps the **live entries one Context Client created in one
context** (neither withdrawn nor erased): `[hcp] max_entries_per_client`,
10000 unless configured (§4.5). A create under a grant past it is refused
`unavailable` with `retryAfter` one hour ahead, HCP 5.5's "rate limited" as
the `hcp/entries/create` specification's Errors table maps it, with a denied
`context.created` row and nothing stored. The count is the creator's (the
author of version 1), so a revision by anyone else does not move it, and a
withdrawal or a hard delete frees a slot. The Management Client's creates and
imports are not counted. The count is kept as a row per client and context in
the one store, changed in the batch of every write that makes such an entry
live or not, and read, audited and incremented under the namespace lock, so
concurrent creates cannot pass it (hcp-memory-one-store.md §10 item 23).

This is still a party acting on the VTA with no ACL entry, which VTI-ACL-001
does not contemplate. It is recorded as a divergence (§12).

### 4.4 The Management Client

Keyring holds no VTA session token on its DIDComm path: its identity is the
authcrypt sender plus a document proof on every task. So in V0 Keyring's
tasks, the governance tasks `hcp/grants/revoke`, `hcp/audit/read` and
`hcp/disclosures/summary`, and `hcp/entries/create` (a context operation, here
the person's own write under no grant), **omit `accessToken`**, and the VTA
checks that the
request's proven `issuer` is the **admin DID** the person enrolled as the
Management Client: authcrypt sender, a required document proof by that DID,
and the ACL admin role through `act_scope()` and `require_capability`. The
enrolled admin DID is the Management Client in effect, the one a held request
is put to (below, "Choosing and naming the Management Client"). Any other
issuer, another unrestricted admin included, is refused `permissionDenied`
with an audit row, and while there is none every issuer is. This is what every Keyring task
already does, it needs no token store, and the ACL can revoke it.

The suite states this rule in each of those specifications' "Authorization"
section, as a working assumption pending HCP confirmation: `accessToken` is
OPTIONAL on the 18 governance requests and on `hcp/entries/create`; where it is
absent, the provider authenticates the request's `issuer`, by the REQUIRED
request proof, as a Management Client the Authorizing Principal enrolled by
authenticating (HCP 3.2.3, "credentials"), and refuses any other issuer with
`permissionDenied` and the one fixed `message`; where a token is present, the
token rules apply as before, the binding included. A create with no token is
the Management Client's write for the person, under no grant. The suite asks
the HCP editors whether such a proof counts as those credentials (question 56,
one of the three it lists as most important, cross-referring questions 22, 37
and 53); question 37 asks whether governance may travel off HCP's HTTP Binding
at all. HCP otherwise reserves governance to a Management Client holding an HCP
credential (HCP 3.2.3, 5.4, 6.1.9). The VTA keeps the suite's assumption, and
adds dedicated management tokens beside it (below); the departure from HCP's
token model is recorded (§12).

**Choosing and naming the Management Client** (`hcp/management-client/{get,set}/0.1`
to `0.3`, dtgwg-trust-tasks-tf #1501 and #1505, the suite's questions 74 and 82;
`vta_hcp::management_client`). 0.2 bounds each DID at 4,096 characters rather
than 2,048 (trust-tasks-tf #1543), so an ML-DSA-65 or -87 `did:key` can be a
key; 0.3 bounds it at 8,192 (#1648), so the `did:peer:2` of a post-quantum
client can be one too, or be named as the administrator who added a key or
asked for a removal. The earlier versions are still answered, and refuse
(`taskFailed`, naming 0.3) to answer a list holding a DID they cannot carry
rather than leave the key out; a change asked at one stands. A
`removal-notice` goes at the earliest version that carries every DID it names. The Management Client is an **ordered list of
the person's keys**, one per device, at most `maxKeys` (8), one of them the
**primary**. Wherever a specification requires "the Management Client in
effect", any listed key qualifies: governance, a tokenless create, a
Management Client token, `hcp/grants/fetch-request`, and the
`task-consent/decision` on a held request. What the provider *puts* to the
Management Client (a held grant request's consent, the `tsp_reach` readiness
`get` reports) goes to the primary. The candidates are the admins
unrestricted in scope (through `act_scope()`) and unexpired. The list in
effect is, in order:

1. `config`: `[hcp] management_client` (§4.5), whatever was set, as a fixed
   one-key list;
2. `store`: the list kept in the `hcp_settings` keyspace through
   `hcp/management-client/set`, with the signed request of its last change,
   holding the keys still candidates; the primary is the stored one, else the
   first key kept;
3. `soleAdmin`: otherwise the only candidate;
4. `none`: no candidate, or several and none set. Never a pick among several.

A stored key that is no longer a candidate is not in effect. The mutating
paths (a grant request, governance) drop it, closing its period with no
remover, so it cannot return if the DID is made an admin again; `get` leaves
it in place. A record from before #1505 (one stored DID) is read as a one-key
list (`ManagementClientRecordWire`).

**A listed key that rotates** is followed, not dropped. `acl/swap-key` moves an
entry to a new key at its holder's own request: a change of name, not of
authority (VTI-CLT-025, VTI-ACL-074), so the new DID takes the old one's place
on the stored list, as the primary where it was the primary. Keyring does this
the first time it connects: the owner code it shows is a temporary `did:key`,
which it swaps for a key it keeps, and a list naming the owner code used to
name nobody from then on. Nothing is conferred that the old key could not do at
once by itself (`add` the new key, `remove` its own), and nothing it was under
is shed:

- Only a rotation counts, read from the ACL's own record of the move
  (`acl_move::rotated_to`, whose row is written in the move's batch): a new
  entry that replaces the old (`record_replacement`, a departure under
  VTI-ACL-052 item 1), a DID removed and granted again, and a move recorded
  before rotations were marked are not followed.
- The new DID must be a candidate, never marked compromised and with no mark
  pending. Otherwise the old key is dropped, as above.
- The old key's period closes with `removedBy` itself and the new one opens at
  that instant with `addedBy` the old (VTI-HCP-024); the person's anchor, and so
  their `subject.id`, stays.
- A removal pending against the old key is pending against the new one, with
  the same `effectiveAt`, and told to every key again as `requested`. One that
  marks it compromised applies to both keys; with no room to carry it
  (`maxPendingRemovals`) the rotation is not followed. Removals the old key
  asked for are the new one's.
- Under `config` nothing changes (VTI-HCP-023): a configured DID that rotates
  is a warning in the log, and the stored list follows once the configuration
  is gone.

The ACL and the list are separate keyspaces, with no transaction over both. The
swap handler has the list follow at once (`operations::hcp::after_rotation`),
and every path that writes the list does it first
(`operations::hcp::ListWrite::candidates`: a grant request, governance, `set`,
the minute's sweep and its pass at boot), so a process that ends between the two
loses nothing and no writer drops a key for having moved. That also covers the
rotation the VTA makes for a claim (`rotate_claim_onto`), at the next pass.

**The key history** (`ManagementClientRecord::history`, never deleted, not
even when the list empties) holds one period per time a key was on the list:
`from`, `until` (open while listed), `addedBy`, `removedBy` (null when it left
by replacement or by losing candidacy) and `compromisedSince`. It decides
provenance (question 82): a write by key K at time t is the person's while a
period of K covers t and that period is not marked compromised from at or
before t. A write that no longer is (an entry whose current version a
compromised key made, as the person or as an import) is **withheld from
Context Clients**, by query and by get, as `permissionDenied`, until the
person confirms it (`hcp/entries/confirm`) from a key that was listed and not
compromised when it confirmed (`ConfirmationRecord::confirmed_with`). It is
never deleted (`vta_hcp::management_client::withheld_by_compromise`). The
Management Client's own reads still return it.

- **`get`** is open to any admin, in any scope, with the issuer proven, over
  TSP or DIDComm. It answers the primary as `managementClient`, `keys` (each
  with `addedAt`/`addedBy`, null where the list is not stored), `maxKeys`,
  `removalDelaySeconds`, `maxPendingRemovals`, `pendingRemovals` (soonest
  first, each with `requestedBy`/`requestedAt`/`effectiveAt` and any mark),
  `formerKeys` (the closed periods, newest first, at most 64, with
  `compromised`/`compromisedSince`), its `source`, `hcpServed` (always true
  where it is answered) and `reachable`: one sighting per transport the VTA
  received an authenticated document on (`vti_common::tsp_reach::sightings`,
  30-day horizon), most recent first, truncated to the second so never later
  than the real one. `readiness` is `ready`, `notSeen` (in effect, not seen:
  still `ready: true`), `noCandidate` or `ambiguous`.
- **`set`** needs an admin unrestricted in scope, proven and the sender, and
  takes an `action` (default `set`). A member that does not belong to the
  action (`replace` without `set`, `compromised` without `remove`,
  `compromisedSince` without `compromised: true` or later than `issuedAt`) is
  `malformedRequest`. Then, in order: a configured value →
  `fixedByProvider` with `details.current`, nothing recorded; for `set`/`add`
  a DID that is not a candidate → `notEligible`; every change to a list in
  effect must come from a listed key, else `alreadySet` with
  `details.current` the primary; with no stored list in effect, `remove`,
  `primary` and `cancelRemoval` come only from the `soleAdmin` key (another
  admin → `alreadySet`), and under `none` (several candidates, none set) each
  is `notListed`, since no key is on a list to act (trust-tasks-tf #1511).
  Then the action:
  - `set` with no list sets `[did]`; the same `[did]` is unchanged
    (`changed: false`); anything else needs `replace: true`, and the old
    keys' periods close with `removedBy` null (`previous`, `removed`);
  - `add` with no list is a first set; an already listed key is unchanged; a
    full list → `tooManyKeys` with `details.maxKeys`; otherwise appended,
    not primary; `set` with `replace: true` while any key other than the
    issuer is listed → `otherKeysListed` (a replacement may not take other
    keys off past the delay), and a replacement clears every pending removal;
  - `remove` (trust-tasks-tf #1506): a key not listed → `notListed`, unless
    `compromised` and the key has history, which becomes a pending mark;
    leaving no key once every pending removal applied → `lastKey`; a removal
    already pending for the target → `removalPending` with
    `details.effectiveAt`; more than `maxPendingRemovals` (8) →
    `tooManyPendingRemovals` with `details.maxPendingRemovals`. A key
    **removing itself** leaves at once (`removedBy` itself, any mark applied
    now) and the removals it asked for lapse. Removing **another** key is a
    pending removal effective after the removal delay (`[hcp]
    management_client_removal_delay_secs`, default 86400, 3600..604800, else
    the config is refused at boot); the target stays listed and governs fully
    until then. At most one pending removal per target (the spec's rule).
    `compromised` marks the period from `compromisedSince` (default: when the
    period began), only ever earlier, never removed, applied when its removal
    is;
  - `cancelRemoval`: any listed key, the target included; nothing pending for
    the DID → `noPendingRemoval`;
  - `primary`: a key not listed → `notListed`; already primary → unchanged;
    immediate.

  A change is recorded by compare-and-set after a `management_client.set`
  audit row (`set`, `replaced`, `added`, `removed`, `primary`, `compromised`,
  `removalRequested`, `removalCancelled`, and `rotated` for a key's rotation,
  with the old key as its actor) that must land (VTI-AUD-003).
  **Due removals** are applied by `operations::hcp::sweep_holds` (every
  minute) through `management_client::apply_due`: one compare-and-set per
  pass, bounded retries, an audit row per removal (`removalApplied` with the
  requester as actor, or `removalLapsed`) written first, and a failure only
  logged, never ending the sweep. A due removal lapses when its requester is
  no longer listed (with no stored list, unless it is the sole candidate) or
  applying it would empty the list; otherwise the key leaves at
  `effectiveAt` with `removedBy` the requester and any mark applies from
  `compromisedSince`. A pending removal whose target leaves first ends unless
  it carries a mark, which then waits as a mark on the former key. Within
  one process a removal's audit row is written once (`LIST_WRITE` and the
  retry's audited set).
  **Held under config** (trust-tasks-tf #1511, Removal delay item 5): while
  `[hcp] management_client` names the Management Client, no pending removal
  takes effect, compromise marks on former keys included. The sweep marks
  each one held (`PendingRemovalRecord::held_since`, audit row
  `removalHeld`) and applies none; `get` still reports it in
  `pendingRemovals`, with `effectiveAt` as stored (not final), and the key
  history keeps deciding provenance. The configuration changes only across a
  restart, and the sweep's first pass runs at boot. The first pass with no
  configuration sets each held removal's `effectiveAt` to that time plus the
  removal delay and clears the mark (`removalResumed`), so a listed key can
  still cancel it; from then on it is any other pending removal.
  **Removal notices** (`hcp/management-client/removal-notice`,
  trust-tasks-tf #1512; Removal delay items 1 to 5): each removal requested,
  held, resumed, cancelled (by `cancelRemoval` or a replacement), applied or
  lapsed (`lapseReason` `requesterNotListed`, `lastKey` or `targetLeft`,
  including a plain removal ended by `drop_stale`) is one event
  (`management_client::RemovalEvent`), with one `noticeId`, told to every key
  on the list in effect, the stored list's keys under config, and the target.
  Each recipient gets a signed document on its own `threadId`, pushed until
  answered (TSP before DIDComm, the reconnect resend) for at most 24 hours;
  its delivery is a `mcnotice:<threadId>` row in `hcp_holds`, settled by that
  key's empty `#response` or signed, non-retryable `trust-task-error`, and swept an
  hour after it gives up (`operations::hcp::sweep_holds`). Best effort: the
  change is recorded first, its notices go out next, whatever becomes of the
  answer to the request, and a notice that cannot be signed or queued is
  logged and audited (`management_client.notice`, `notQueued`), never
  undoing the change; its delivery row is recorded first, so the push
  engine's sweep queues it again through the same engine
  (`operations::hcp::requeue_removal_notices`, as `requeue_notices` does for
  `hcp/grants/revoked`) until its 24 hours end.
- **No Management Client** refuses a grant request at 0.3 with
  `hcp/grants/request:managementClientNotConfigured`, `details.reason`
  `none` or `ambiguous` and `details.setWith` naming the set task's request
  URI; it is checked before a first submission is held, never on a
  resubmission to an existing hold. 0.1 and 0.2 still answer `unavailable`
  (HCP 5.5 `subject-unavailable`). The operator runs
  `pnm hcp management-client set <did>`, then `add`, `remove [--compromised
  [--since]]` (pending for another key), `cancel-removal` and `primary` for
  further keys.

**The person's own `subject.id`.** Each party sees the Context Subject only
through its own pseudonym (HCP 3.4), and the suite's `hcp/entries/create`
says a client-supplied `subject.id` "is the per-client pseudonym from its
grant". The Management Client holds no grant, so the VTA gives it the same
pairwise construction every client gets: the person's provider-side
`subject.id`, as the Management Client sees it, is
`HcpKeys::pairwise_subject_id` of the person's anchor, the first key ever
stored (`ManagementClientRecord::person`; with no stored list, the key in
effect) (`vta_hcp::entries::person_subject_id`). So it is one id whichever
listed key acts, and an entry any of the person's keys wrote shows it. It is
stable across restores (custody rule 8) and equal to no client's. On a tokenless `hcp/entries/create`:

- the entry is stored under that id, and `assertedBy` (the entry is
  `person-declared`) and the Management Client's `operator` are that id, never
  the admin DID;
- the request's own `subject.id` is **ignored**, not checked: it may carry that
  id or any value. Keyring cannot compute an HMAC under the VTA's secret, so an
  exact match would make its first create impossible; it learns and caches its
  id from the first create's answer, the whole `Entry`, whose `subject.id` is
  the stored value;
- the `context.created` row names the person by that id (`HcpEvent::subject`,
  answered by `hcp/audit/read` as `participants.authorizingPrincipal`). The
  admin DID stays the chain row's actor and the event's `initiator`, the
  Management Client that acted, never the person.

Wherever the provider answers a whole `Entry` to the Management Client its
`subject.id` is that id (`hcp/entries/query` is not open to it in V0). A
client's create under a grant is checked exactly as before: its `subject.id`
must equal the grant's pairwise subject, else `permissionDenied`. This is the
VTA's reading, pending HCP confirmation; the proposed suite question is in the
[demo contract](hcp-demo-contract.md) ("Questions to raise").

Keyring's own governance tasks are **never held** for consent in V0: each is
the person's own act, authenticated as above, and only `hcp/grants/request`
from a Context Client is held (§5).

**Management tokens (H0).** HCP makes the capacity "a property of the
credentials presented, not of the software" (HCP 3.2.3), and
`hcp/entries/{get,revise,withdraw}` REQUIRE `accessToken`: a Management Client
names an entry there by its `id` (HCP 5.2.2, 9.4.2), which it can do only by
presenting a Management Client's credential. So the VTA keeps a second kind of
token (`vta_hcp::management`):

- **Opaque and hashed** as a grant token is (decision 5): 256 bits, only the
  SHA-256 kept, in `hcp_tokens` under `mgmt:` (a `ManagementTokenRecord`:
  holder, minted, expires), excluded from backup, so never restored.
- **Minted only for the Management Client** (`management::issue` takes a
  `ManagementAuthority`, built only for the enrolled admin DID, proven), for
  `MANAGEMENT_TOKEN_LIFETIME` (one hour); swept with the grant tokens
  (`check::sweep_ended_tokens`).
- **Checked like a grant token** (`management::authority`): proof, token,
  binding (sender and proven `issuer` are the holder — another VID is
  `permissionDenied` and a security alert, whatever the token's state,
  question 49), expiry (`hcp:invalidToken`); then the holder must still be the
  resolved Management Client, and the spine also requires the admin role through
  `act_scope()` (`trust_tasks::hcp::management_by_token`). A grant token is
  never found as one, so it goes on to the per-request check; a management token
  is never found by the per-request check, so it is no Context Client's.
- **What it opens:** `hcp/entries/{get,revise,withdraw}` by `entryId`
  (`entry_ops::{get,revise,withdraw}_managed`): the entry in any state, the
  whole `Entry`, `directives` null, writes authored by the person under no
  grant, the same compare-and-set and audit as a client's (a get is a
  `context.read` for no client, so the disclosure summary never counts it); a
  `ref` from the Management Client is `permissionDenied`. Every governance
  task and `hcp/entries/create` accept it as well as the proof alone; a
  Context Client's token there is still refused (`ContextClientOnGovernance`).
  The provider's own check is `ManagementAuthority::by_management_token`.
- **Not yet issuable over the wire.** No suite task issues a Management
  Client token ("no HCP operation issues a Management Client token", question
  56), and the VTA does not invent one (§12); `management::issue` is reachable
  only from code.
- **Keyring's path is the proof alone** (`hcp/entries/{get,revise,withdraw}/0.2`,
  dtgwg-trust-tasks-tf #1468): with no `accessToken`, the request is the
  Management Client's, authenticated by its proof as the enrolled admin DID
  with the admin role (`trust_tasks::hcp::tokenless_management`, the same gate
  as the governance tasks), and must name the entry by `entryId` (a `ref` is
  `permissionDenied`); anyone else is `permissionDenied`. It reaches the same
  `entry_ops::{get,revise,withdraw}_managed`. With a token, 0.2 is 0.1. Both
  versions are served; 0.1 is superseded.
- **A Management Client's read names no purpose** (`hcp/entries/get/0.3`,
  dtgwg-trust-tasks-tf #1473, question 60): the person reads their own entry
  under no grant, so has no grant-approved purpose to state. With no token,
  `purpose` is optional: recorded on the `context.read` event where stated,
  never checked; where absent the event carries none. With a token it is still
  required — a token request without one is `malformedRequest` — and 0.3 is then
  0.1. This departs from HCP 5.2.2, which lists `purpose` as required on every
  get; the suite records the departure as question 60, still with the HCP
  editors. 0.1, 0.2 and 0.3 are all served; 0.1 and 0.2 are superseded.
- **A write states its purpose; a committed write may be answered by
  completion alone** (HCP 324c4ee, dtgwg-trust-tasks-tf #1492:
  `hcp/entries/create/0.2`, `hcp/entries/{revise,withdraw}/0.3`,
  `hcp/import/0.2`, served beside their superseded predecessors, which are
  unchanged). `purpose` is required on create, revise and withdraw and is
  recorded on `context.created`, `context.revised` and `context.withdrawn`. A
  Context Client's write is checked under it, as a read is (HCP 6.1.5.2:
  `check::Demand::write_for` on every category a create writes,
  `Demand::write_any_for` for a revise or withdraw; a purpose the grant does
  not approve is `permissionDenied`). The Management Client's — tokenless, or
  by a Management Client token — is recorded and not checked: it acts under
  no grant (question 70). Where the write committed but its ordinary result
  may no longer be released, the answer is the completion-only result
  (`{"completion":{"outcome":"committed","representation":"not-included"}}`,
  HCP 5.6, `entries::withheld`): the grant was revoked or expired by the
  commit, or the client holds no `read` on the entry's categories (a
  write-only grant); a withdrawal, which discloses nothing, is withheld only
  for the ended grant. Question 71: a re-delivered create 0.2 or revise 0.3
  whose saved response discloses the entry is never replayed at or after that
  disclosure's `useUntil` — create's own redelivery path
  (`entries::create_0_2`) and the spine's duplicate-execution record
  (`hcp::completion_on_replay`, consulted before a recorded response is
  replayed) both answer completion instead. A response with no `useUntil`
  (the Management Client's whole entry) is replayed as saved. An import is
  only the Management Client's, so import 0.2 is 0.1 read both ways; a
  chunked `hcp/import/finalize`, which now runs "exactly as" import 0.2,
  stages 0.1's `outcomes`, which is a valid 0.2 result. The provider methods
  (`create_entry_0_2`, `revise_entry_0_3`, `withdraw_entry_0_3` and their
  `_managed_0_3` forms) default to `internalError`, so no other implementation
  breaks.

### 4.5 Configuration (`[hcp]`)

The VTA's half of X5. Read only by a VTA built with the `hcp` feature:

```toml
[hcp]
# The purposes the VTA describes, by DTG registry IRI. A request naming one is
# shown and granted with this description; a detail naming none is granted the
# first. Default: the two registry drafts below.
purposes = [
  { code = "https://registry.trustoverip.org/dtg/purpose/task-execution/1",
    description = "Carry out a task you asked the agent to do" },
  { code = "https://registry.trustoverip.org/dtg/purpose/personalisation/1",
    description = "Tailor the agent's answers to your preferences" },
]
# The admin DID a held hcp/grants/request is put to (Keyring), and the only
# one governance and a tokenless hcp/entries/create are accepted from (§4.4).
# Set here, it is a fixed one-key list and wins over hcp/management-client/set,
# which then answers `fixedByProvider`. Unset: the keys listed with
# `pnm hcp management-client set|add|remove|primary`,
# else the one unrestricted admin ACL entry; with none, a request is refused
# and governance answers `permissionDenied`.
# Name the key Keyring keeps, not the owner code it first shows: a configured
# DID does not follow a key swap, a listed one does.
management_client = "did:key:z6Mk..."
# How long removing another Management Client key waits, during which any
# listed key may cancel it (trust-tasks-tf #1506). 3600..604800; default 86400.
# management_client_removal_delay_secs = 86400
# For a request asking for a persistent grant, how long after the hold's expiry
# the person's election (hcp/grants/elect) is accepted: `electBy`. 60..3600;
# default 300.
# election_window_secs = 300
# How long after its last token a persistent grant can still be renewed
# (hcp/grants/renew; HCP 13.4). 1..365; default 30.
# renewal_horizon_days = 30
# The most a VC Evidence credential's cached status list may age before the
# entry resting on it is withheld from Context Clients (HCP 14.7,
# `credential_status_interval`). 60..86400; default 3600.
# credential_status_interval_secs = 3600
# The most live entries (neither withdrawn nor erased) one Context Client may
# have created in one context through hcp/entries/create (§4.3); past it a
# create is refused `unavailable` with `retryAfter`. The Management Client's
# creates and imports are not counted. 1..1000000; default 10000.
# max_entries_per_client = 10000
# Each of the five is refused at boot outside its range, never clamped.

# The Client Operator recorded at registration (§5.2). Unset: the client's own
# VID, named as unconfigured; the consent summary then shows the request's own
# `requestingParty`, marked as stated by the agent and not verified, and
# records nothing from it.
[hcp.client_operator]
id = "https://operator.example"
name = "Example Operator"
```

The lifetimes are the provider's own, not settings: a 300-second hold, a
one-hour resubmission window, a 4-hour grant, a 5-second `retryAfter`.

## 5. Consent through task-consent

### 5.1 Why task-consent, not step-up

HCP 6.1.6 requires an affirmative act by the person, distinct from
authentication, after they have been told what is asked. The VTA has two
signed approval paths. Step-up (`auth/step-up/approve-request`) elevates the
requester's own session and is self-approve only: its approver is always the
requester (`initiate_self_step_up`), and the ACL's `stepUp.approver` is stored
but gates nothing. Someone else approving is the consent flow's job, and
using step-up for a third party's request would be exactly what VTI-APV-005 forbids ("MUST NOT
implement a consent requirement by elevating the requester's session on the
strength of another party's approval"). Task-consent is the path built for
"someone else approves":

- the approval is bound to a salted digest of the exact payload and is
  single-use (VTI-APV-004);
- the request expires (VTI-APV-008);
- what the approver sees is written by the VTA into the request's `effects`
  and covered by the same signature (VTI-APV-011), derived from the same
  octets as the digest (VTI-APV-013);
- Keyring already receives it, checks it, gates the decision on the owner's
  biometric or passcode, and signs `task-consent/decision`. The VTA accepts a
  decision (`task-consent/decision/0.2`) only with a proof made for
  `assertionMethod`, by a key listed under the approver's `assertionMethod`,
  and refuses one made for `authentication`, so the admin DID needs an
  `assertionMethod` verification method, beside the `authentication` one its
  `hcp/*` governance requests are signed under (§4.2);
- the operation is re-checked when it executes (VTI-APV-017).

The HCP 6.1.6 items need no specification change: the shared `Effect` has an
open `kind`, a `summary` and a free `detail`, so the VTA writes one effect per
item (categories and their descriptions, actions, purposes, the longest
`useUntil`, temporary or persistent, the expiry, the client and its Client
Operator, whether directives are followed). The Client Operator comes from the
registration, never from the request; a request's free text is untrusted.

The effect kinds are published here so that Keyring can render a structured
checklist rather than only each `summary`. Every effect still carries a
`summary` a surface must show, so a kind Keyring does not know degrades to its
text. The kinds and `detail` shapes are the V0 contract between A3 and Keyring's
C1 ([hcp-plan.md](hcp-plan.md) §4):

| `kind` | One per | `detail` |
|---|---|---|
| `hcpClient` | request | `clientId` (the client VID), `name` (as the person will confirm it), `operator` (from VTA configuration); when the request names one, `requestingParty` (as the client stated it) with `requestingPartyVerified: false`. With no Client Operator configured, the summary names that party in the operator's place, marked as the agent's unverified statement |
| `hcpCategory` | requested category | `category` (slug or URI), `description`, `actions` (the HCP actions asked for it) |
| `hcpPurpose` | requested purpose; one with `choose: true` when the request names none | `purpose` (the IRI), `description` |
| `hcpUseUntil` | request | `maxUseSeconds` (the longest `useUntil` a disclosure may carry) |
| `hcpGrantTerm` | request | `persistence` (`temporary` in V0), `expiresAt` (RFC 3339) |
| `hcpDirectives` | request | `followsDirectives` (boolean) |

The approval binds to the payload digest, not to these members: they describe
the request, and a surface that ignores `detail` loses only structure.

### 5.2 The approval and grant flow

Read the diagram as two halves: steps 1–7 hold the request and ask the person;
steps 8–13 turn the person's decision into a grant the client can use.

```mermaid
sequenceDiagram
    autonumber
    participant C as Agent client
    participant P as Person
    participant K as Keyring
    participant V as VTA (vta-hcp)
    C->>P: QR (client VID, threadId, VTA DID) and a four-digit number
    P->>K: scans the QR and types the number
    C->>V: hcp/grants/request over TSP, proof by issuer
    Note over V: admitted with no ACL entry, zero authority (§4.3)
    V->>V: pending task-consent: request digest, bound approver,<br/>6.1.6 items as effects
    V-->>C: trust-task-next-step, continuation resubmit, hint.retryAfter (never an error)
    V->>K: task-consent/request, VTA-signed, parentThreadId = held threadId,<br/>push engine: TSP, then DIDComm, then REST, via Keyring's mediator
    Note over V,K: doorbell once: the DeviceBinding gateway (push/wake),<br/>else the mediator wake; no route: nothing is sent
    K->>P: checklist, if the VID and parentThreadId match the scan
    P->>K: approves with a biometric
    K->>V: task-consent/decision, proof by the admin DID (assertionMethod)
    V->>V: verify; record the client registration; single-use consent grant
    C->>V: resubmits hcp/grants/request (same threadId)
    V->>V: audit grant.issued (modality, acr), then grant (4 h) and token hash
    V-->>C: grant and token, tokenExpiresAt = grant expiresAt
```

- **The hold is a next step, never an error.** HCP 6.1.7 leaves the shape of
  the request to the authorization profile and requires only the 6.1.6
  outcome; `hcp/grants/request` ("Holding while the person decides", rule 1)
  answers a pending request with `trust-task-next-step`, `expects` naming the
  request's Type URI, and `continuation: resubmit`. The policy gate's
  `auth:consent_required` refusal is the form to avoid.
- **The next step says when to come back.** The VTA sets
  `expects[].hint.retryAfter`, a whole number of seconds from 1 to 3600
  counted from receipt (the suite's `$defs.NextStepHint`, rule 5), not
  `trust-task-error`'s RFC 3339 `retryAfter`; the client validates the hint
  and does not resubmit sooner.
- **Rules for a resubmission** (rules 2 to 4). It is a new document with a
  fresh `id` and the same `threadId`, `issuer` and payload. One whose payload
  differs is refused `malformedRequest`; a document on a held or approved
  thread from another `issuer` is refused `permissionDenied`, gets no next
  step and no token, and leaves the hold as it was. The person is never asked
  twice for one thread. Every next step and the response go to the held
  request's `issuer`.
- **The person is the VTA's.** One VTA serves one person, so it ignores
  `subjectHint` (`hcp/grants/request`, "Finding the person").
- **How the request reaches Keyring.** `push_to_device` decides the route
  (`approver_mediator`): a `did:key` approver through the VTA's configured
  `[messaging] mediator_did`, any other through the mediator its DID document
  advertises. With no route, nothing is sent and only the relay copy exists,
  which a CLI requester cannot pass on. Otherwise the push engine queues it
  durably over the transports both sides speak, TSP, then DIDComm, then REST,
  escalating when an attempt shows no evidence of collection, and rings the
  doorbell once: a `push/wake` to the gateway in Keyring's ACL `DeviceBinding`
  where one is set, else `messaging/wake/request/0.1` to Keyring's mediator. A
  mediator that does not serve that task ignores it, and the device collects on
  its next connection; whether the starter's pinned mediator serves it is not
  verified. The push fires only when the pending is newly raised, so a
  resubmission never re-rings the phone. The demo keeps Keyring in the
  foreground, so it does not depend on the wake.
- **Holds are keyed by (`threadId`, `issuer`).** After approval, a
  resubmission on the thread within an hour of the first response gets a
  response for the same grant, the same `grantId` and no second `grant.issued`
  (`hcp/grants/request`, "After approval", question 39). The suite lets the
  provider repeat the token or mint a new one under the same grant; the VTA
  keeps only token hashes, so it mints a new one, ending with the grant. A
  resubmission after that hour, or after the grant was revoked or expired, is
  refused `permissionDenied`. A re-delivered copy with the same `id` is
  answered from the duplicate-execution record, which holds no token (§3
  "Retained copies"), so it too is answered with a newly minted token for the
  same grant; see §12 for how that reads against SPEC §7.2 item 11.
- **Four timers, each stated on its own.** The hold's 300 seconds is the HCP
  producer's own `expiresAt`, set the way `remote_approval` sets its window;
  it does not inherit the policy gate's 900-second pending lifetime
  (`CONSENT_PENDING_TTL_SECS`). The push engine's 300-second `deliver_by`
  (`CONSENT_PUSH_DELIVER_BY_SECS`) bounds retries of the push hop only, not the
  request's validity. The single-use consent grant an approval writes lasts 600
  seconds (`task_consent.rs`); the client's resubmission consumes it, and the
  HCP grant it then issues lasts 4 hours (§4.1).
- **A hold ends once, and its thread is never reopened.** A decline answers
  `permissionDenied`: `hcp/grants/request` issues a grant rather than
  producing a decision, so the framework's rule for a declined referral applies
  (SPEC §4.13.3 rule 2). A hold not approved within 300 seconds (how long to
  hold is provider policy) is **denied, not reopened** (the suite's "expired
  hold", rule 6): the policy denies, and the next resubmission on that thread
  gets the same `permissionDenied`, with the same fixed message, as a decline
  and an unknown person (SPEC §4.13.3 rule 5). The VTA never abandons a hold
  as `cancelled`, which a client could tell from a decline. A new ask needs a
  new request on a new thread. The VTA remembers an ended thread (declined,
  timed out, or approved and past its hour) for at least as long as it would
  accept a resubmission on it. One visible end per
  hold also stops a client telling an abandoned hold from an unknown person.
- **The consent request names the held thread.** The VTA sets the envelope's
  `parentThreadId` on `task-consent/request` to the held request's `threadId`
  (SPEC §4.9.2, §4.13.3 rule 3), and Keyring accepts the request only when it
  equals the `threadId` it scanned. `hcp/grants/request` says the nested
  exchange's documents SHOULD carry it; the VTA always sets it on the
  request. `parentThreadId` is an envelope member, so no schema changes:
  `consent_request::mint_signed_requests` sets it under the signature (A3).
  Keyring keeps only the payload today (its C1).
- **Registration at first approval: a declared divergence from the suite.**
  HCP requires a registered client, and `hcp/grants/request`
  ("Authorization") says the provider MUST refuse a request whose `issuer` is
  not a registered client with `permissionDenied`. The VTA departs from that
  MUST in V0: it holds a request from an unregistered `issuer` and records
  the registration when the person approves, with the name they confirm and
  the operator from VTA configuration; nothing the request supplies becomes the
  registered name. The registration also records the `issuer` VID as the VID
  the client receives notices at, which `hcp/grants/revoked` ("Parties")
  requires a registration to name. The suite records this divergence as the
  demo's in question 52 (N9) and keeps its rule until the HCP editors answer;
  no new wire specification is needed.
- **The number** is the first four decimal digits of SHA-256 over the
  `threadId` and the client VID, so a person who types it has bound the
  phone's approval to the client they are looking at.

### 5.3 The one-scan start (`hcp/grants/fetch-request`, `hcp/grants/issued`)

A site shows a code carrying its DID (`sitePeerDid`) and a `requestId`. The
person scans it with the Management Client, which sends
`hcp/grants/fetch-request/0.2` (leg A; 0.1, whose `sitePeerDid` is bounded at
2,048 characters rather than 4,096, is still served) to the VTA. Leg B, to the
site, stays at 0.1. Only the Management Client
in effect may ask, over TSP or DIDComm; with several candidates and none
named, a candidate is told `managementClientNotConfigured` (`ambiguous`).

The VTA sends leg B — the same task, `requestId` only, the site as
`recipient` — through the outbound path every peer push uses (TSP, then
DIDComm, then REST under the endpoint policy, each with a finite timeout),
within a 30-second bound. The site answers with its signed
`hcp/grants/request`, which the VTA verifies over the document as received:
the answer and the request proven by the site's DID, the request addressed to
this VTA, of a served version, inside the acceptance window, with a fresh
`threadId` and a schema-valid payload. A site that does not answer, refuses,
or whose key cannot be retrieved is `notFetched` (one answer for every cause);
anything else wrong is `invalidRequest`. Nothing is held and nobody is asked
in either case.

The verified request is then held as if the site had sent it (§5.2), and leg A
answers its `threadId` (`requestThreadId`), which is the consent request's
`parentThreadId`. When the person approves, the VTA collects the grant as a
resubmission would and pushes the signed response, whole, to the site as
`hcp/grants/issued/0.1`, through the same push engine as a revocation notice
(§8): one push per approval, each attempt a fresh document carrying a newly
minted token for the same grant, until the site acknowledges it naming the
`grantId`, refuses it, or the resubmission hour ends. A finished push record
keeps no token. A decline pushes nothing. The VTA never serves leg B: it is
the provider, not a site.

## 6. Enforcement

- **`hcp/entries/query`** returns at most the lesser of `maxEntries`
  (default 5) and 20 entries, never padded (HCP 7.2), in relevance order
  (HCP 7.3), each a `Disclosure` with a grant-scoped `ref` (an HMAC, so two
  grants cannot correlate entries) and a `useUntil` (HCP 7.6), with a
  minimisation report (HCP 7.5) whose `method` names the relevance method that
  ordered them. Recency alone is not a relevance method, so V0 orders by a
  lexical match on the query text, reported as `lexical`, one of the values
  `hcp/entries/query` names, with recency only to break ties.
  HCP has the provider declare that method in its discovery document (HCP 7.3,
  19.3), which V0 does not publish (§9.4); see §12. A client with no
  notification endpoint gets at most 1 hour (HCP 6.2.3, 7.6); in V0 every
  client has one, the VID recorded at registration (§5.2). The response may be
  up to 12 MiB under the task's `maxDocumentBytes`, but a mediator may cap a
  message lower, so V0's entries are kept small.
- **`hcp/entries/create`** accepts `person-declared` entries and, under the
  VC Evidence Profile (H3, below), `issuer-attested` ones whose content is a
  verified credential. Accepting `model-inferred` ones obliges the provider to
  claim the Memory Manager Profile (HCP 4.7, 15.1), so the VTA refuses them
  until that profile lands (V3).
- **VC Evidence** (HCP 14, H3; `vta_hcp::vc_evidence`). `hcp/entries/create`
  and `hcp/entries/revise` accept `evidence`. A credential that is the
  entry's content (`content.profile` the VC Evidence Profile, naming its
  item) makes the entry `issuer-attested`, and is accepted only from a
  Context Client whose authenticated VID is the credential's `issuer`
  (HCP 3.7, 14.6; the person's Management Client is not the issuer, so it is
  refused `permissionDenied`); attestation authorizations (HCP 14.10) are
  not built. The credential must verify, else `hcp:credentialInvalid`
  naming the check (credential form, credential context, securing
  mechanism, proof, verification method, validity period, status) and
  nothing is stored: an embedded `DataIntegrityProof`, cryptosuite
  `eddsa-rdfc-2022` only (HCP 14.5's MUST; JCS, `ecdsa-sd-2023`, proof sets
  and enveloped credentials are mechanisms this VTA does not verify), purpose
  `assertionMethod`, by a key under the issuer DID that the VTA's DID
  resolver finds authorized for `assertionMethod` (VTI-KEY-022), Ed25519;
  JSON-LD contexts pinned to VC Data Model 2.0 and Data Integrity 2.0, both
  bundled in `affinidi-rdf-encoding`, safe-mode expansion, never a context
  fetched, and `@context` only at the top and in the proof (a nested one,
  inside `credentialSubject` say, is refused); what the checks read held to
  what the proof covers: every key at every depth a plain term or `@id`,
  `@type`, `@value`, never an absolute or compact IRI, another keyword, a
  `null` or an empty array (an IRI key canonicalizes like its term, so it
  would hide `validUntil` or `credentialStatus` from a JSON read while the
  proof still verified); `validFrom`/`validUntil` holding; a `credentialStatus`, where
  present, a Bitstring Status List entry (`revocation` or `suspension`),
  the list fetched whole through the vault's status-list resolver (the
  hardened foreign-fetch client: HTTPS, public addresses, no redirects, a
  finite timeout, a capped body), its own proof verified and its issuer the
  credential's, and the bit clear. `credentialSubject.id` must be the entry's
  `subject.id` (HCP 14.2), `assertedBy.id`, if given, the issuer (it is set
  from the issuer otherwise, HCP 14.6), and `assertion.validUntil` no later
  than the credential's, each else `malformedRequest`. A `supports`
  credential is verified the same way and kept whatever the outcome
  (HCP 14.8). One write's verification is bounded (`vc_evidence::Budget`):
  15 seconds in all, at most 4 status-list fetches (each URL once) and 4
  distinct verification methods resolved, the content credential first;
  whatever is over budget fails, a supporting credential kept as `failed`.
  Only its issuer revises an `issuer-attested` entry (HCP 3.7, 4.2.6):
  another Context Client, or the person, is refused `permissionDenied`
  (`NotIssuer`); the person withdraws it instead. A revision replaces
  `evidence` whole (HCP 5.2.4: omitted means none), so a client that
  revises without resending its `supports` items drops them. The provider sets each item's `verification`
  (`result`, `at`, `by: provider`) and never takes one from a request
  (HCP 4.2.2); a verified content credential records the entry
  `cryptographically-verified` (HCP 3.6, 14.6), shown as `standing.assurance`
  and `assertedBy.assurance`, and the Management Client sees the issuer as
  `assertedBy.id`. `evidence` is disclosed as stored, `verification`
  included, to the Management Client and to a Context Client the grant lets
  read the entry (HCP 7.4, 14.5, 14.9: an `eddsa-rdfc-2022` credential is
  disclosed whole). An entry is not a query result after its credential's
  `validUntil`, and its `useUntil` never passes it (HCP 14.6). A revision
  replaces `evidence` whole, omitted meaning none (HCP 5.2.4), and re-verifies.
  **Status after ingest** (HCP 14.7; `vta_hcp::vc_status`): every list a
  credential names is kept in one process-wide cache
  (`vc_evidence::StatusCache`, at most `MAX_CACHED_LISTS`, filled at ingest
  and by the sweep, not persisted). A disclosure to a Context Client (query
  and get) reads the cache only, never fetching, and withholds an entry
  whose content credential's lists are not all cached within
  `credential_status_interval` and clear (`[hcp]
  credential_status_interval_secs`, 60 to 86400, unset 3600; out of range
  refuses to start); a get answers `permissionDenied`
  (`OutsideGrantCause::CredentialStatus`). The HCP sweep (every minute,
  `operations::hcp::sweep_holds`) re-reads each list in use once it is half
  the interval old (`vc_status::refresh_statuses`, as the provider): a
  revoked content credential moves the entry to `revoked` (left only by the
  issuer's revision carrying a new credential), a suspended one to
  `suspended` (back to `active` when lifted, or by such a revision), and a
  revoked or suspended supporting credential has its `verification` set
  `failed`; each change records `context.credentialStatus` (`evidence`,
  `role`, `status`, `entryStatus`; never the list or the index) before it is
  stored, failing closed. A list that cannot be fetched changes nothing and
  ages out, withholding its entries until it can; after a restart the cache
  is empty, so they are withheld until the first sweep. An `active` entry
  whose credential's `validUntil` has passed reads `expired` to the
  Management Client and is disclosed by neither query nor get
  (`OutsideGrantCause::Expired`). A withdrawal sets the entry `deleted`
  whatever its status was. The sweep first carries through, once per store,
  each recorded withdrawal whose entry is not `deleted`
  (`vta_hcp::withdrawals`, mark `done:withdrawals` in `hcp_entries`), under a
  `context.withdrawn` event of the provider whose `reason` says so. An entry
  confirmed since is left; one with a version recorded since is left and
  logged by its id. The vault's status-list resolver refuses a
  list credential outside its own validity period (`validFrom`,
  `validUntil`, `expirationDate`). **Import** re-verifies every credential
  an entry carries (`vc_evidence::reverify_imported`, the write's budget):
  a content credential that fails is `rejected` with the reason
  `entry not accepted: credential invalid`, supports are stamped `verified`
  or `failed`; no issuer rule and no subject binding (the export is the
  person's own, its `subject.id` pairwise to the exporter). Not yet built,
  and so the profile is not claimed: attestation authorizations (HCP
  14.10); `vc_securing` in a discovery document (HCP 14.5, 19), which the
  VTA does not publish (§9.4). A credential needing any other JSON-LD context
  (Open Badges 3.0, for one) is refused until that context is bundled
  upstream.
- **Directives** (HCP 6.4) are set with `hcp/directives/set` (A7, pulled
  forward from V1) and delivered with every query result they apply to; the
  client applies them in code, never in a model's context. "Answers other
  people" has no HCP action, so its custom action URI is on a domain the
  Keyring team controls, read from configuration like the purposes
  (decision 16); whether such a URI is an extension point is question N8.
- **Standing rules** (HCP 6.3) are set, listed and removed with
  `hcp/rules/*` (pulled forward from V2), by the Management Client only, and
  bind from the moment each is set: the per-request check refuses a named
  category a rule denies the grant's Client Operator and drops it from a query
  naming none; an entry any category of which is denied is withheld from every
  read and write; a live grant every category of which is denied is revoked,
  with its notice; a new grant never reaches a denied category, and the
  consent checklist marks each excluded one (HCP 6.1.6). Two readings, both
  narrowings: the VTA records no client conformance claim (HCP 18.1), so a rule
  with `requires` denies every client of its operators; and it issues no
  access detail carrying `onwardSharing`, so there is no `notTo` for a rule to
  extend. Removing a rule restores nothing a rule already ended.
- **Export** (HCP 5.4.1) is served with `hcp/export`, pulled forward from V2
  so a Management Client can find every entry's `id` (an `hcp/entries/query`
  stays a Context Client's operation, HCP 5.1). It holds every entry in every
  state, the directives, the standing rules, and empty `delegations` (the
  VTA holds none yet); superseded versions and the audit log only where asked. The
  export's own `context.exported` is recorded after it is built, so it is not
  in the `audit` it carries.
- **Import** (HCP 5.4.3) is served with `hcp/import`, pulled forward from V2
  beside export, for the Management Client only. The whole export is read
  before anything is written (a standing rule with neither `operators` nor
  `requires` refuses it, `malformedRequest`); then one outcome per entry, in
  the export's order: `skipped` for a `deleted` entry (omitted, never
  reinstated) and for an exact duplicate of one held; `rejected` for an `id`
  held with other content (never overwritten, and the `reason` says only
  that) and for an entry this VTA does not accept (entry 2.0 only, so no v1
  conversion and never `converted`; `person-declared`, or `issuer-attested`
  with a content credential, which is verified again (VC Evidence, above;
  HCP 5.4.3); no relationships; a record that would not render as a complete
  `Entry`; and, under the one store, an entry with no context source set or
  content it cannot hold); `imported` otherwise.
  An imported entry keeps its version, assertion and exported provenance,
  confirmation records included (`EntryAuthorRecord::Imported`); its
  `subject` is the person as this Management Client sees them, and an
  export's `classification.permittedPurposes` becomes the person's narrowing.
  The VTA declares no category list, so `categoryMap` only replaces what it
  names, each change a `context.recategorized`. Standing rules and directives
  are applied as the person's own (`rule.set`, `directive.set`), each under
  its own id, never over one held, and a rule may end a grant as
  `hcp/rules/set` does; delegations are not established, and an export's
  audit log and superseded versions are not loaded. `context.imported`,
  listing each entry's `id` and outcome, and the other events are recorded
  before anything is written, failing closed; a dry run records nothing.
  The task's 16 MiB request bound is above what the VTA's transports carry
  today (the REST body cap is 1 MB, and a mediator caps a message), so a large
  export is refused before it reaches the provider; it goes by the chunked
  import below instead.
- **Chunked export and import** (trust-tasks-tf #1486) move an export or an
  import too large for one document: `hcp/export/initiate`,
  `hcp/import/initiate`, `hcp/transfer/{get-chunk,put-chunk,end}` and
  `hcp/import/finalize`, all 0.1, the backup family's `chunkedTrustTask`
  algorithm unchanged (`vti_common::backup_transfer::chunked`: the manifest,
  262144-byte chunks at most and 16384 at least, 4096 chunks, a sliding
  expiry under a one-hour ceiling, the digest checks). `export/initiate` is
  authorized as `hcp/export` and stages exactly the document `hcp/export`
  answers as `export` (`vta_hcp::export::export_document`), recording one
  `context.exported` before anything is staged; an export over the
  transfer's 64 MiB bound is `tooLarge` and records nothing.
  `import/initiate` is authorized as `hcp/import` and commits the upload's
  digest, size and per-chunk digests, with `dryRun` and `categoryMap`, before
  any chunk moves; `finalize` assembles and verifies the upload, runs
  exactly `hcp/import`'s import on it (all or nothing, its outcomes and
  events, an erased entry never reinstated), discards the upload, and stages
  that task's response as a result transfer; a second finalize is
  `terminalState`. A transfer belongs to the VID that opened it: every other
  caller, and a transfer of the wrong kind for the task, is the task's
  `notFound`. The opener's authority is held for the transfer's life — still
  the enrolled Management Client, proven on every request, and a management
  token's expiry where one opened it — and once it ends the transfer is
  ended and answered `terminalState`. No token or token hash is kept: the
  binding records the token's expiry. A hard delete ends every export or
  result transfer whose bytes name the erased entry
  (`trust_tasks::hcp::transfer::end_transfers_holding`); a chunk is never
  kept in the duplicate-execution record (`get-chunk` is classified
  `Secret`).
- **Entry governance** (HCP 5.4.2, 3.8, 4.2.1, 4.2.6) is served with
  `hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes}`,
  pulled forward from V2, for the Management Client only. A hard delete
  removes the entry and every version from the one store in one batch (its
  memory item and sidecar rows, leaving an `hcperased:<entryId>` marker;
  [hcp-memory-one-store.md](hcp-memory-one-store.md) §10 item 11), then
  any copy `hcp_entries` still holds from before the migration; no
  other row holds its content (a `ref` is derived, audit rows name it
  by id). Confirmations are kept per version and reset by a revision; the
  person's purpose narrowing is kept on the entry, applied with the
  asserter's list wherever an entry is disclosed, and kept by a revision. The
  VTA holds no conflicts (person-declared entries only, no relationships), so
  HCP 4.7.3's other-entry transitions and `conflict.resolved` never arise.
- **`vta/memory/*` is the one content store, and HCP the access layer over
  it** (decided 2026-12-05, [hcp-memory-one-store.md](hcp-memory-one-store.md)),
  built through its phase 3: HCP reads and writes the person's context
  source (#3051), `hcp_entries` is migrated into it and never written
  (#3054), and VC Evidence entries are held there too (#3104); removing
  `hcp_entries` (phase 4) waits a named release. The note sets the data model (HCP's metadata in a side record beside each
  memory item), the provenance rule (only the Management Client's writes are
  `person-declared`), the single write path and the migration of
  `hcp_entries`.
- **Same handlers on every path.** HTTP routes and Trust Task handlers call one
  `vta-hcp` operation each, so parity is by construction and a parity test
  proves it (V1). *(No HTTP routes are built: A10 was dropped, §1.)*

## 7. Audit

HCP 8.1 names the events: `grant.issued` (carrying the `modality` and `acr`
that HCP 6.1.6 requires, and `requestThreadId`, ours under HCP 8.2: the held
request's `threadId`, which is the consent request's `parentThreadId`, so the
Management Client matches each approval to the grant it produced instead of
guessing by client and time; the grant itself carries the same thread as the
shared `Grant`'s optional `requestThreadId`, so `hcp/grants/list`,
`hcp/grants/read-own` and the `hcp/grants/request` response name it too, taken
from the stored hold so grants issued before the member existed carry it;
suite question 63, trust-tasks-tf #1487),
`context.read` (with what was disclosed and its `useUntil`),
`context.created`, `context.shared`, `grant.revoked`, `revocation.notified`,
`directive.set`.

- They are recorded as `VtaOperation` dotted actions (`hcp.grant.issued`, …)
  in the existing chained sink, not as new `VtaAuditEvent` variants, with an
  HCP index for `hcp/audit/read` and `hcp/disclosures/summary`.
- **Audit before the state change, and fail closed.** If the row cannot be
  written, the operation answers `unavailable` (VTI-AUD-003).
  The one exception is revocation and its notices: a revocation must never be
  refused for want of an audit row (HCP 6.2.1, 6.2.3), so it records best-effort,
  never `let _ =`.
- **Refusals are audited too** (VTI-AUD-003). A refusal an honest client never
  triggers, such as a token presented by the wrong VID, also logs
  `security_alert = true`.
- **Integrity.** The trail is hash-chained, the tamper evidence VTI-AUD-004
  asks for, and the chain's head is signed at intervals (`[audit]
  checkpoint_interval_secs`, default 15 minutes): `vta_audit::checkpoint`
  commits to the head and the number of entries behind it with the VTA's own
  authentication key, so a log shortened or rewritten below a signed checkpoint
  is detectable by anyone holding the VTA's DID, which an unkeyed chain alone
  cannot give against an operator with store access. That is HCP 8.7's
  `signed-checkpoints` level. `audit/verify` reports it under
  `ext["org.openvtc.vta"].checkpoints` (`pnm audit verify` prints it). HCP has
  the level declared as `audit_integrity` in its discovery document (19.3),
  which a provider reached only over the Trust Task carriage cannot publish
  (questions 1 and 36), so the declaration waits on that; and HCP leaves the
  checkpoint format open (8.7), so this one is the VTI's, not a common one.
- **Personal data** in a row is referenced, not embedded (VTI-AUD-005);
  reading the trail is itself authorized and audited (VTI-AUD-006).

## 8. Revocation and notices

Revocation takes effect at the VTA immediately and does not wait for the
notice (HCP 6.2.2, 6.2.3).

- **Immediate.** `hcp/grants/revoke` writes a tombstone and the per-request
  check refuses the grant from then on; the `grant.revoked` event is appended
  within 60 seconds (HCP 6.2.2).
- **Repeats and unknown grants** (`hcp/grants/revoke`, "Repeated requests",
  question 15). Revoking an already-revoked or expired grant succeeds with the
  empty response, appends no second event and sends no second notice; an
  unknown `grantId`, or one the caller may not see, is refused
  `permissionDenied` with the one fixed message. A Context Client's token is
  refused whatever grant it names; a client gives up its own grant with
  `hcp/grants/relinquish` (V1), which sends no notice.
- **Who is told** (`hcp/grants/revoked`, "Delivery rules carried from HCP").
  A notice goes only to a client that holds entries disclosed under the grant
  and registered a notification endpoint, here the VID recorded at
  registration (§5.2). A client that never queried is not told; there is
  nothing for it to stop using.
- **Never rate-limited.** HCP forbids rate-limiting revocation (HCP 6.2.1)
  and limiting, delaying or conditioning it (HCP 6.2.3). `hcp/grants/revoke` is on a code-level
  exempt-URI list (`trust_tasks::UNCONDITIONED_URIS`), never a setting, with a
  census test (`hcp_decision_8_unconditioned_census`): the operation budget
  never charges it to a client with standing, and the policy gate never
  evaluates it, whatever an operator's rules or Rego policies say. A sender
  without standing is still charged to the unauthenticated budget, so the list
  is no way past it, and `hcp/*` over REST is refused before any limiter
  matters. VTI-TRN-029 requires a node to bound what any
  one subject can consume; this exemption is recorded as a divergence (§12).
- **One retry owner.** The notice `hcp/grants/revoked` goes out through
  `push_trust_task_until_answered`, the push engine's schedule for a document
  the recipient must answer: delivery evidence does not settle it, and each
  settled attempt is followed by another after a backoff doubling from one
  minute (`answer_backoff`: about 0, 1, 3, 7, 15, 31 and 63 minutes, capped at
  4 hours) until `PushReissuer::still_owed` says the notice is answered or the
  24 hours pass. There is no second retry loop (see
  [retry-and-idempotency.md](retry-and-idempotency.md)); the provider's
  `notify::expire_due`, run on the engine's sweep, only records the end. A
  first attempt that could not be queued (no VTA DID yet, a signing failure,
  no transport) is queued again by that sweep through the same engine: a
  notice still pending inside its 24 hours that no unsettled push carries
  (`notify::unsent`, `trust_tasks::hcp::requeue_notices`); the 24 hours still
  run from the first attempt. The engine runs such a push in rounds of
  `answer_backoff`, every attempt of a round fitting inside it, and plans
  each by the transport the client last spoke (TSP first when that was TSP);
  a TSP attempt handed off with no evidence is resent once when its
  recipient comes back on TSP (#3025, #3032).
- **Fresh document per attempt, stable `noticeId`.** Each attempt is re-signed
  with a new `id` and `issuedAt` (`PushReissuer`, on every scheduled attempt
  of such a push, not only past the acceptance window), so the
  replay and acceptance-window rules (VTI-OPS-024, VTI-OPS-026) and HCP's
  300-second `iat` check hold; the `threadId` and payload stay the same, and
  the client de-duplicates on `noticeId`, keeping each for at least 25 hours.
  At least 5 attempts over at least an hour, with exponential backoff
  (HCP 9.9), and none more than 24 hours after the first. HCP 9.9 resends the
  same SET; the fresh document and the 24-hour cap are the suite's declared
  departure, question 16 (N10). The notice is signed for `authentication` with
  a key the VTA's DID document authorizes; with no HCP discovery document
  (§9.4) there is no JWKS for it to appear in.
- **Delivered means acknowledged.** A push that returns `Ok` is only queued,
  and a mediator handoff is not delivery; nor is a `tsp/0.3` delivery receipt
  (`messaging/receipt`), which says the client's endpoint holds the message,
  not that the client accepted the notice. The notice counts as delivered when
  the client's acknowledgement (the empty `#response`, its proof RECOMMENDED)
  arrives, from any attempt; the VTA then records `revocation.notified`. A
  non-retryable error the client signed ends delivery as abandoned, as does the
  24-hour limit (an error without its proof is logged and ends nothing), and the VTA records `revocation.notified` with that outcome
  and meets HCP 6.2.4's duties. The event's `data` carries `outcome`,
  `attempts` and `lastUseUntil`, the latest `useUntil` disclosed under the
  grant (HCP 8.2, 6.2.4), so a person's app reads this grant's notice outcome
  from `hcp/audit/read` (suite question 59). A client answering `unavailable`
  is retried.
- **The person is told** (HCP 6.2.4). `hcp/disclosures/summary` carries, per
  client that received context, `notification` (`delivered`, `abandoned` or
  `none`, for the most recent notice) and `usableUntil` (the delivery time
  once delivered). Keyring polls it while the revoke screen is open and shows
  "Telling…" while the revoked grant's client still reads `none`, then "was
  told at <time>" on `delivered`, or that the client was not told and when the
  last copy stops being usable on `abandoned`. HCP's values have no "in
  progress" state, so "Telling…" is Keyring's reading of `none` after its own
  revoke; see §12. At 0.2 (dtgwg-trust-tasks-tf #1501, question 76) each
  revoked grant also carries `notice`: `status` (`pending`, `acknowledged`,
  `abandoned`, or `notOwed` where no notice was planned), `attempts`,
  `lastAttemptAt` and `lastOutcome`. The push engine reports each settled
  attempt of the notice (`PushReissuer::attempt_settled`): a receipt from the
  agent's delivery layer or a REST reply is `delivered`, collection from the
  VTA's mediator `collected`, a relay with no evidence path `unconfirmable`,
  and an attempt that settled with nothing, or is still in flight, `none`.
  0.1 is served unchanged, without `notice`.
- **The operator is told too** (HCP 6.2.4). A notice that ends abandoned —
  refused by the client, or unanswered for 24 hours — raises one alert, from
  whichever end reached it first (`vta_hcp::notify`): a `warn!` with
  `hcp_alert = "notice_abandoned"`, its `cause` (`refused` | `unanswered`),
  the notice, grant, client, attempts and `last_use_until` (until when the
  client's last copy is usable), and the counter
  `hcp_notices_abandoned_total{cause}`. Neither carries a token or an entry's
  content. A delivered notice raises nothing.

Read the diagram as the person's view (Keyring, top) and the client's view
(the notice loop) running side by side after one revoke:

```mermaid
sequenceDiagram
    autonumber
    participant P as Person
    participant K as Keyring
    participant V as VTA (vta-hcp)
    participant C as Agent client
    P->>K: Revoke
    K->>V: hcp/grants/revoke (admin DID, proof, ACL role)
    V->>V: audit grant.revoked (best effort), tombstone; exempt from rate limits
    V-->>K: revoked
    loop until acknowledged: at least 5 attempts over at least 1 h, none after 24 h
        V->>C: hcp/grants/revoked, a fresh signed document, same noticeId
    end
    C-->>V: acknowledgement (admitted with no ACL entry)
    V->>V: audit revocation.notified (delivered)
    loop while the revoke screen is open
        K->>V: hcp/disclosures/summary
        V-->>K: notification: delivered at <time>
    end
    C->>V: hcp/entries/query with the old token
    V-->>C: hcp:invalidToken
```

## 9. Keep the VTA lightweight: the OAuth sidecar

### 9.1 The rule

The VTA is the trust anchor: keys, authority, enforcement and audit. A large
or fast-changing protocol surface that is not core to that goes in a
**sidecar**: a separate process, off by default, enabled per deployment, and
never compiled into the VTA. The first case is HCP's OAuth Interop Profile
(HCP 13). HCP already separates the roles: the Authorization Service "MAY be
deployed within the HCP Provider" (HCP 3.2.5), so it may also be deployed
beside it.

Why: it keeps the VTA's attack surface, dependency graph and enclave image
small; deployments that do not accept third-party clients carry none of it;
and the sidecar can adopt a mature OAuth library, or be replaced, without
touching the trust anchor. The costs: one more image, an internal API with
its own authentication, versioning and tests, and a test that the VTA works
with the sidecar absent.

| | OAuth sidecar | VTA |
|---|---|---|
| Owns | The OAuth surface: `/authorize` with PKCE, PAR (required for the RAR `context-access` type), `resource`, RFC 9207 `iss`; `/token`; RFC 8414 and 9728 metadata, with values the VTA supplies; client registration (client ID metadata documents first; a DID `client_id` as an extension); `private_key_jwt` with a `jti` replay cache; RFC 7009 revocation; device authorization and its pages; browser login | Grants, the person's consent (through Keyring), the token store (hashes only) and every mint, refresh rotation bound to the grant, the per-request check on every resource request, audit, revocation, tombstones, notices and SETs |
| Holds | Short-lived protocol state: authorization codes bound to a PKCE challenge and a mint ticket, PAR `request_uri`s, device codes, registrations, the `jti` cache, its own TLS key | Every key and secret that grants or protects context |
| Never | Stores a token, a token hash or a grant; decides consent; signs as the VTA; writes a VTA keyspace | Speaks OAuth on its own public interface |

### 9.2 The ticket flow

The VTA is the **sole owner of the token store**: the sidecar asks it to mint
each token against a one-time ticket that only a real consent produces. Read
the diagram for where the plaintext token exists: it is minted in the VTA
(step 11) and passes through the sidecar once (steps 12–13), and resource
requests never touch the sidecar (step 14).

```mermaid
sequenceDiagram
    autonumber
    participant Cl as Third-party client
    participant S as OAuth sidecar
    participant V as VTA
    participant K as Keyring
    Cl->>S: PAR (RAR context-access, resource), then /authorize with PKCE
    S->>V: consent.open(client, request, purposes, modality), over mTLS
    V->>K: task-consent/request with the 6.1.6 items
    K->>V: task-consent/decision, after the person's biometric
    S->>V: consent.await(handle), a bounded wait
    V->>V: audit grant.issued (modality oauth), create the grant
    V-->>S: one-time mint ticket bound to the grant and the PKCE challenge
    S-->>Cl: authorization code and iss
    Cl->>S: /token (code, code_verifier, private_key_jwt)
    S->>V: token.mint(ticket)
    V->>V: mint access and refresh tokens, store their hashes, audit
    V-->>S: the plaintext, once
    S-->>Cl: access and refresh tokens
    Cl->>V: resource request with the Bearer token, straight to the HTTP Binding
```

The internal API is enumerated: `consent.open`, `consent.await`,
`token.mint`, `token.refresh`, `token.check` (only for the sidecar's own
endpoints that receive a token, such as RFC 7009 and device polling) and
`grant.revoke`. Each call is authorized and audited by the VTA like any other
caller's.

Why not a shared token store, or introspection: a shared store saves one hop
at issuance only, but gives the sidecar write access to VTA state and copies
the backup rule (tokens never restored) into a second place; introspection the
other way round makes the sidecar the token owner and puts a hop on every
resource request. With the VTA as owner, a compromised sidecar cannot mint a
token without a fresh consent, cannot read existing tokens, and cannot revive a
revoked grant. It does see each token once, in transit, because it terminates
the client's TLS.

### 9.3 Channel and Nitro

- **Mutually authenticated TLS on a private network**, with per-deployment
  pinned certificates and the sidecar's identity checked on every call; the
  internal API is never bound to a public interface. A Unix socket with peer
  credentials is acceptable for a single-host developer setup.
- **Under Nitro**, the VTA runs in the enclave and the sidecar outside it, on
  the parent, as the internet-facing endpoint. The mTLS session terminates
  inside the enclave, so the parent cannot read consent requests or minted
  tokens on the vsock. A sidecar inside the enclave would still need an
  ingress proxy outside and would grow the enclave image. The trade-off: a
  minted token leaves the enclave to reach its client, and the parent sees it
  only if the sidecar host is compromised. See
  [../02-vta/tee-architecture.md](../02-vta/tee-architecture.md).

### 9.4 Other surfaces

The same question applies to every non-core surface. Only OAuth is decided;
these are recommendations:

| Surface | Recommendation, and why |
|---|---|
| HTTP Binding | **Keep in the VTA, behind its own feature.** It is the resource-server surface the conformance claim rests on, and every request needs the per-request check against VTA state; a façade would only proxy |
| MCP over Streamable HTTP | **Extend the separate `vta-mcp` process; nothing in the VTA.** HCP 10.5 already makes a bridge a client of the provider |
| `vta-mcp` today (stdio) | **A client bridge, not a provider front end** (HCP 10.5; question 44, N1, on which the suite takes no assumption yet). Work listed for V1 ([hcp-plan.md](hcp-plan.md) §3.4): `vta-sdk` handles held replies (it sets a `threadId`, never returns a `trust-task-next-step` as the result, and resubmits per its continuation or gives up); `vta-mcp`'s dedicated HCP tools (the `hcp_*` tools, built on the published `vta-hcp-client` crate; docs/02-vta/vta-mcp.md §1.2) hold the token in the bridge under an HCP client identity of its own, over TSP > DIDComm as the VTA's document advertises, and `vta_call` still refuses `hcp/*` |
| SETs over RFC 8935 | **Keep in the VTA as another `PushReissuer` channel**: one retry owner, and the SET is signed with VTA keys. Needs an SSRF guard on outbound HTTP |
| Discovery | **The `hcp/*` tasks through `trust-task-discovery/0.4` from V0**, reflecting the served, feature-gated tasks, never in an HCP `conformsTo`. The agent client holds no ACL entry, so discovery 0.4 is admitted for it beside the context-client tasks (`hcp::is_context_client_discovery`, on the same zero-authority claim), and a caller the ACL does not know is told only the `hcp/*` tasks, discovery and the public tasks (`hcp::stranger_may_invoke`); an ACL holder is told every served task (H0). **No HCP discovery document until V2**: HCP's schema needs at least one HCP binding in `conformsTo`, which the carriage cannot be (questions 1, 36), so until the HTTP Binding is claimed a client's trust anchor for the VTA is the VID it got from the person's pairing (the QR), as every `hcp/*` specification's "Parties" rule allows. From V2 the HCP discovery document is **in the VTA**, and the VTA's DID document lists it as a service, or the document names the VID, the binding those rules require a client to check. **OAuth metadata in the sidecar**, with a census over both |
| Device and login pages | **In the sidecar; consent stays in Keyring** |

## 10. State and backup

Each keyspace is a `const` in `vta-keyspaces`, in `ALL`, and in exactly one of
`BACKED_UP` or `EXCLUDED_FROM_BACKUP` with a reason, with its context-deletion
purge declared. No bare keyspace literals.

| Keyspace | Holds | Backup |
|---|---|---|
| `hcp_grants` | Grants (HCP 6.1.5): status, client, purposes, expiry | Backed up; a restored grant comes back **ended**: no token hash or hold is restored with it, and the restore tombstones every grant it brings back live (`vta_hcp::revoke::end_restored_grants`, `operations::hcp::end_grants_after_restore`); the client asks again |
| `hcp_clients` | Client registrations made at the person's first approval (§5.2): the confirmed name, the Client Operator, the notice VID | Backed up |
| `hcp_tokens` | SHA-256 of each token → grant, until the grant ends (revoked, or past `expiresAt`), when the VTA's sweep forgets it (`vta_hcp::check::sweep_ended_tokens`, `operations::hcp::sweep_loop`); a forgotten token answers `hcp:invalidToken` as an unknown one does | Excluded: never restored |
| `hcp_tombstones` | Revoked grant ids; never removed within one store | Backed up. A revocation made after the backup was taken survives its restore: the restore tombstones every restored grant not already tombstoned or expired, naming `urn:openvtc:hcp:restore` as the revoker, with no notice (it is not the person's act). The first boot with an audit sink records one `grant.revoked` per grant it ended, as the VTA, so `hcp/audit/read` and `hcp/disclosures/summary` show the client disconnected (`vta_hcp::revoke::record_restore_revocations`); a failed row is retried on the next boot, never recorded twice |
| `hcp_holds` | Held `grants/request` by (`threadId`, `issuer`), with a `fetched:` row beside each request the provider fetched for the Management Client (§5.3: its push state, forgotten with its hold), and ended threads for as long as a resubmission on them would be accepted (§5.2): until the hold's 300 seconds, the approval's 600-second collection window and the one-hour resubmission window have passed (`vta_hcp::request::remembered_until`), when the VTA's sweep forgets the hold and its `consent:` row (`operations::hcp::sweep_loop`); a request on the thread after that is a new request. Also the `mcnotice:` delivery rows of removal notices (§4.4), forgotten an hour after their 24 hours | Excluded |
| `hcp_entries` | Entries written before the one store, with linear versions: migrated into the person's context source (`memory`, with `hcp*` sidecar rows) and never written again; removed in the one store's phase 4 ([hcp-memory-one-store.md](hcp-memory-one-store.md) §9) | Backed up |
| `hcp_directives` | Directives (A7) | Backed up |
| `hcp_notices` | The notice schedule per `noticeId`, with its delivery (attempts, the last attempt's time and settled evidence) for `hcp/disclosures/summary` 0.2 | Backed up |
| `hcp_settings` | The Management Client list kept through `hcp/management-client/set` (§4.4): the keys with who added each and when, the primary, the person's anchor, the key history with compromise marks (never deleted), the pending removals, and the signed request of the last change | Backed up: a restored value is used only while it is still a candidate |
| `hcp_audit_index` | The HCP read index over the `hcp.*` audit rows (§7) | Excluded: rebuilt from the audit chain after a restore |
| `hcp_transfers` | Chunked export and import transfers (§6): bundle records, chunk plans and each transfer's binding (owner, the opening token's expiry, the import options, the entry ids its bytes name); the bytes themselves in `<data_dir>/hcp-transfers`. Swept by `operations::hcp::sweep_loop` with the backup family's sweeper | Excluded: a staged export is a copy of the whole context, and a transfer outlives no restart of its authority |

HCP is one instance per VTA and the keyspaces above carry no context id, so a
context deletion leaves each of them as it is (`Unrelated` in `vta-keyspaces`).
The entries themselves live in the one store's context source, so deleting a
context that holds any (a source of the setting in effect, or one with any
sidecar head) is refused `permissionDenied` unless the caller is a key on the
Management Client list in effect (#3127; [hcp-memory-one-store.md](hcp-memory-one-store.md)
§6). The rows name client VIDs, never a DID the VTA holds keys for, so a DID
deletion leaves them as they are too (`Unrelated`). The `subject.id` and disclosure-`ref` keys are instance
secrets derived from the seed at a fixed node in the reserved `m/26'/10'`
subtree (`vta_keys::custody::derive_instance_secret`, custody rule 8), so they
need no stored secret and survive a restore.

`storage_encryption` is declared `server`. Custody of the keys is VTI's
argument ([key-custody.md](key-custody.md)), not something HCP 4.8 is asked to
cover.

## 11. Decisions

Each was taken with the reason shown; the plan records which milestone
carries it.

| # | Decision | Reason |
|---|---|---|
| 1 | HCP lives **in the VTA**, as the `vta-hcp` subsystem crate behind the `hcp` feature, off by default; wire types from a `vti-specs-hcp` crate | The VTA already holds the person's context, keys, ACL and audit; a separate provider would duplicate all of them. A subsystem crate is inside the line [vta-service-decomposition.md](vta-service-decomposition.md) draws |
| 2 | **One instance per VTA**, so per person; trust contexts are partitions; `subject.id` pairwise per client | HCP's Context Subject is one person; pairwise identifiers stop two clients correlating them |
| 3 | **Consent through task-consent** (`request/0.1`, `decision/0.2`), from a `remote_approval`-style producer with a bound approver | §5.1: the only path built for someone else approving, already in Keyring, bound to the payload digest |
| 4 | **The hold is `trust-task-next-step`**, never an error | HCP treats a pending request as a state, not a failure |
| 5 | **Opaque, hashed, sender-bound tokens**; `hcp/*` refused over REST on the transport alone, until the HCP checks take REST's required `issuer` proof as the sender binding (V2+, decided 2026-12-07; no current client needs it) | Sender binding holds only where the transport authenticates the sender |
| 6 | **No-ACL admission through a counterparty hook**, never `PUBLIC_URIS` | §4.3 |
| 7 | **Management by DID-proven request** in V0: no `accessToken`, the proven `issuer` must be the enrolled admin DID; management tokens beside it from H0 (§4.4), not yet issuable over the wire | §4.4: there is no session token on Keyring's path to reuse; `accessToken` is OPTIONAL on the 18 governance requests and `hcp/entries/create`, the suite's working assumption, pending HCP confirmation (question 56) |
| 8 | **Revocation exempt from rate limits**, as a code-level list with a census | HCP's MUST protects the person; a hidden exception would be worse than a recorded one |
| 9 | **Purpose IRIs in the Trust Over IP DTG registry** (`trustoverip/dtgwg-vsc-registry`), at `https://registry.trustoverip.org/dtg/purpose/<name>/<n>`; the entries are drafts in the registry's review; the VTA reads them from configuration | A shared, governed vocabulary beside the registry's `/dtg/vsc/`; a rename in review is a configuration change |
| 10 | **Register the client at the person's first approval**; operator from VTA configuration; the `issuer` VID recorded as its notice VID | The smallest reading that keeps the agent out of the ACL; no new wire specification. It departs from `hcp/grants/request`'s MUST refuse an unregistered `issuer`, a divergence the suite records as the demo's (question 52) |
| 11 | **`person-declared` entries only** until the Memory Manager Profile | Accepting `model-inferred` obliges the profile (HCP 15.1) |
| 12 | **The HTTP Binding beside the handlers from V1**, the full binding and the First-Party claim in V2. *Dropped 2026-12-01 with the client team's agreement ([hcp-plan.md](hcp-plan.md) §3.4)* | The carriage cannot be claimed (§1); building HTTP beside each handler costs less than a retrofit |
| 13 | **MCP is not a shortcut** | HCP 10.5 makes a stdio bridge such as `vta-mcp` a client, and MCP over Streamable HTTP maps onto OAuth (HCP 10.1) |
| 14 | **The OAuth Authorization Service is a sidecar** (V3); the VTA is the sole owner of the token store and mints each token against a one-time ticket; mTLS between them | §9 |
| 15 | **The demo's client answers deterministically**, citing entries and purposes | Repeatable, and no disclosure to a model provider |
| 16 | **The directive action URI for "answers other people" is on a domain the Keyring team controls**, read from configuration | HCP 6.4 allows an absolute URI; no registry home fits yet, since a shared action list would mix acting as oneself with acting in the person's name (question 51, N8) |
| 17 | **The demo runs on openvti-starter's MODE=tunnel** | A phone cannot reach MODE=local, which binds loopback, uses `localhost` DIDs and runs no mediator ([tasks/hcp-demo-plan.md](../../tasks/hcp-demo-plan.md)) |
| 18 | **An expired hold is denied, never reopened**; decline, timeout and unknown person answer the same `permissionDenied` | §5.2: one end per hold, and no probe |
| 19 | **The consent request carries `parentThreadId`** equal to the held request's `threadId` | The framework's carrier for a nested exchange (SPEC §4.13.3 rule 3); no schema change |
| 20 | **The suite's wire codes**: `hcp:invalidToken` for a revoked, expired or unknown token, `permissionDenied` outside the grant, the family codes as `CONVENTIONS.md` §1 defines them | §4.2: `scope-denied` is HCP's Core name, sent over HTTP, not a code on this wire |
| 21 | **The token expires with its grant** (`tokenExpiresAt` = grant `expiresAt`) | The suite's `0.1` has no refresh |
| 22 | **No narrowing at approval in V0**: approve as asked, then narrow with governance tasks | §4.1: `task-consent/decision` carries no choices; the suite allows a narrower grant, V0 does not offer one |
| 23 | **A key swap never moves a grant; disconnect revokes both grant and ACL entry** | §4.1: a new identity is a new client |
| 24 | **`vta/memory/*` is the one content store; HCP is the access layer** (superseding "stays beside HCP in V0; a bridge is deferred", 2026-12-05) | §6, [hcp-memory-one-store.md](hcp-memory-one-store.md) |
| 25 | **`vta-mcp` is a client bridge**; Keyring's governance tasks are never held in V0 | §9.4, §4.4 |
| 26 | **No HCP discovery document before V2**; the `hcp/*` tasks are advertised through `trust-task-discovery/0.4`, and a client anchors on the VID from the pairing | §9.4: a valid HCP discovery document needs an HCP binding in `conformsTo`; the suite's anchor rule (question 36) covers a provider with none |
| 27 | **Query results in relevance order**, `lexical`, recency breaking ties | §6: HCP 7.3 and `hcp/entries/query` order by relevance |

Open: whether the sidecar is our own small binary or embeds a mature
authorization server (a Rust library survey decides it, before V3); and the
placements in §9.4.

## 12. Divergences, and where each is recorded

A divergence is recorded, not hidden, and recording it is not an exemption.
Three registers hold them:

- **Divergences** from a VTI requirement, or from an HCP rule the VTA departs
  from for a stated reason, go to Appendix F of the VTI specification, as a
  dtgwg-vti-spec PR, separate from any change proposal.
- **Proposed VTI changes** go to dtgwg-vti-spec as change proposals of their
  own: the new requirements for HCP (`VTI-HCP-*`), and an Appendix H change
  that lists each purpose's DTG registry IRI as its canonical identifier, with
  the bare name (`taskExecution`, `personalisation`, …) kept as a deprecated
  alias that a verifier maps to the IRI before the exact comparison
  (VTI-ACL-109). Without it, a grant naming the IRI and an ACL or credential
  naming the bare name are two strings for one purpose.
- **Readings of HCP** that HCP leaves open are marked "pending HCP
  confirmation" in the `hcp/*` specifications and sent to the HCP editors as
  questions, with the working demo.

| Divergence | From | Recorded in |
|---|---|---|
| No HCP `conformsTo` until V2: an aligned pilot | HCP 18.1 (posture, not a breach) | This note §1; `trust-task-discovery` (no HCP discovery document until V2, §9.4) |
| A Context Client acts with no ACL entry, through a zero-authority hook | VTI-ACL-001 | Appendix F |
| `hcp/grants/revoke` exempt from the operation budget | VTI-TRN-029 | Appendix F |
| `hcp/grants/relinquish` exempt from the budget shared by senders without standing: one whose token verifies for the grant it names is charged to a bucket of its own per grant (a client's share as quota), never the shared one, so it is never refused `unavailable` for another sender's load; one whose token does not verify is charged to the shared budget as before | VTI-TRN-029 | This note (H1); the suite's question 62 (trust-tasks-tf #1481), `hcp/grants/relinquish` 0.1 Errors (MUST NOT refuse it for throttling) |
| Management by DID-proven request, not an HCP token (V0) | HCP 1.6, 5.4 | Appendix F; the suite's working assumption, questions 56 and 37 |
| `hcp/*` refused over REST (V0), so the decision depends on the transport | VTI-TRN-002, VTI-OPS-092 | Appendix F |
| A token is bound to the `issuer` VID, and every token-carrying request needs a proof | HCP 9.3, a plain Bearer token (stricter) | Suite carriage rule; questions 22 and 53 |
| A fresh notice document per attempt; nothing after 24 hours | HCP 9.9 (same SET resent) | Suite carriage rule, its declared departure; question 16 (N10) |
| A wrong-VID token answers `permissionDenied`, not `hcp:invalidToken` | HCP 9.7 (an oracle) | Suite rule; question 49 (N6) |
| The client is registered at the person's first approval, and a request from an unregistered `issuer` is held, not refused | `hcp/grants/request` 0.1, Authorization (MUST refuse); HCP 6.1.7 leaves when to the profile | The VTA's divergence from the suite; question 52 (N9), which records it as the demo's |
| A custom directive action URI for "answers other people", on a Keyring-controlled domain | HCP 6.4, A.3 | Question 51 (N8) |
| A demo-only pairing (QR and number) | Keyring's agent-connect pairing | The Keyring companion plan; merged in V1 |
| A backup taken before a hard delete still holds the entry. Restoring it does not bring the entry back: the delete leaves an `erased:<entryId>` marker beside the entries (id only), a restore carries every marker id across its wipe in `bootstrap` and erases each restored entry again before the store is read (`operations::hcp::{carry_erased_across_restore, erase_entries_after_restore}`). The backup file itself, held elsewhere, still holds the content until it is destroyed: the VTA does not encrypt entries under per-entry keys, so it cannot reach copies outside its store | HCP 5.4.2 (every copy, backups included) | Not Appendix F: a departure from HCP, not from a VTI requirement (VTI-HCP-067 of dtgwg-vti-spec #183 holds only that a restore cannot undo a hard delete, which the VTA meets). Only copies outside the VTA's store remain |
| A redelivery inside the acceptance window of a document answered before a hard delete is absorbed with no body: the delete strips every stored `hcp/*` response that names the entry, and every stored `hcp/entries/query` response (which names entries only by a grant-scoped `ref`), from the duplicate-execution record (`trust_tasks::hcp::forget_disclosures_of`). This includes `hcp/export`, whose *Repeated requests* section otherwise answers a redelivery with the original response: erasure wins over it | HCP 5.4.2 against hcp/export/0.1 *Repeated requests* | Raise with the suite: a hard delete should release a provider from answering a redelivery with a response that carried the erased entry |

Editor questions raised by this work. Each is now in the suite's
`QUESTIONS.md` under its own number, which is the one to cite; N1–N10 are kept
only as this note's earlier names. They are sent with the working demo.

| # | Suite question | Question | Suite's assumption |
|---|---|---|---|
| N1 | 44 | May an HCP 10.5 bridge reach the provider over a recognised non-HTTP carriage (TSP or DIDComm Trust Tasks)? | None yet |
| N2 | 45 | Who is the Client Operator when a person runs a published agent plugin inside a commercial agent host? | The plugin's publisher |
| N3 | 46 | Is sending disclosed context to a model API run by another organisation onward disclosure (HCP 3.12) or processing under the client? | None yet; one of the three most important |
| N4 | 47 | May MCP over Streamable HTTP be used under First-Party without OAuth (HCP 10.1 against 12.2)? | None needed: not offered |
| N5 | 48 | Where is the HCP 20.2 test hook defined, and is there a published suite? | None yet |
| N6 | 49 | Should a wrong-VID token answer `hcp:invalidToken` like an unknown one, since `permissionDenied` confirms the token is live? | `permissionDenied`, the one fixed message |
| N7 | 50 | Is a person in a data room (a group conversation) "a party operated by a different organization" for `onwardSharing.domains`? | A person other than the Context Subject is such a party: sharing only under `onwardSharing`, elected by a separate act, each share reported |
| N8 | 51 | Is a custom directive action URI an extension point, and who registers it? | An absolute URI under a domain its definer controls, `deny` or `permit`, applied in code, never in a model's context |
| N9 | 52 | May a provider register a client at the person's first approval of its grant request? | The suite keeps its refusal; the demo's departure is declared |
| N10 | 16 | May a carriage resend a revocation notice as a fresh signed document with a stable notice id, and stop after 24 hours, where HCP 9.9 resends the same SET? | Yes: the suite's declared departure |

The suite's other questions this design relies on: 1 (no `conformsTo` claim
for the carriage), 2 (a revoked grant's token is `hcp:invalidToken`), 15
(revoking a revoked, expired or unknown grant), 21 to 25 and 39 (the grant
request, the client's VID as its identifier, the token in a Trust Task
response, collecting a held request's outcome), 22 and 53 (token binding and a
proof on every token-carrying request), 36 (the trust anchor with no HCP
discovery document), and 37 and 56 (governance over the carriage, and a
Management Client authenticated by its proof). An answer that differs changes
the suite, and this design with it.

### Where V0 differs from, or narrows, the `hcp/*` specifications

The suite governs the wire. Where V0 does less than a specification allows,
or departs from it, the relationship is stated here:

| Point | The suite | V0 | Kind |
|---|---|---|---|
| Unregistered `issuer` on `hcp/grants/request` | MUST refuse `permissionDenied` | Held, registered at approval (§5.2) | Divergence, question 52 |
| Narrowing at approval | `grant.access` may be narrower than asked; a shorter lifetime may be chosen | Approve as asked or decline (§4.1) | Narrower: allowed |
| `parentThreadId` on the nested consent exchange | SHOULD | Always set (§5.2) | Stricter: allowed |
| Purposes | `code` and `description` from the request | The VTA's description where it has one for the code | As the suite says |
| Repeat after approval | Same grant; token repeated or new | A new token under the same grant (§5.2) | A choice the suite allows |
| A same-`id` re-delivery of an approved request | Answered as the first delivery was (SPEC §7.2 item 11) | A new token for the same grant; no token is kept to repeat (§5.2) | Reading to confirm with the suite's editors |
| Governance by proof alone | `accessToken` OPTIONAL, question 56 | No token in V0; management tokens in V1 | As the suite says |
| `model-inferred` entries | Allowed, with the Memory Manager Profile | Refused until H3 (§6) | Narrower: allowed |
| HCP discovery document | Optional for a carriage-only provider; binding rule when present | None until V2 (§9.4) | As the suite says |
| Query ordering method | Relevance, declared in the discovery document | `lexical`, reported in the minimisation report; no discovery document to declare it in (§6) | Gap in the suite, see below |
| Who is told of a revocation | Clients holding disclosed entries, at their registered VID | The same; the `issuer` VID is the registered one (§8) | As the suite says |

Two points read awkwardly against the suite and are raised with its editors,
not decided here: how a provider that keeps no token in its duplicate-execution
record answers a same-`id` re-delivery of an approved `hcp/grants/request`;
and where a carriage-only provider declares its relevance method (HCP 7.3,
19.3) when it publishes no HCP discovery document. Separately,
`hcp/disclosures/summary`'s `notification` has no "in progress" value, so a
surface infers it (§8).

## 13. Conformance

| Rung | What is built | Claim | Milestone |
|---|---|---|---|
| Aligned pilot | `vta-hcp` behind the Trust Task carriage | None | V0, V1 |
| **First-Party package** (HCP 18.2) | Core, General Context (HCP 11), the whole HTTP Binding (HCP 9.5–9.9), discovery (HCP 19), First-Party Authorization (HCP 12), the HCP 20.2 test hook on lab builds only | Listed on one deployment whose operator also runs Keyring and the agent client (HCP 12.1) | V2 |
| Add-ons | Delegated Authorization (HCP 17), VC Evidence (HCP 14; ingest, disclosure-time status, resting states and import built, §6; attestation authorizations not yet), Memory Manager (HCP 15) | Each, once built | V3 (H3) |
| **Provider Interop** | OAuth Interop (HCP 13) through the sidecar; First-Party dropped, since the two exclude each other (HCP 12.2) | Required once another organisation's clients connect (HCP 18.3) | V3 (H4) |
| **Agent Interop** | MCP over Streamable HTTP from `vta-mcp`, MCP authorization onto HCP 13.5 | | V3 (H5) |

HCP calls First-Party "not a durable end state" (HCP 12.3); Provider Interop is
where this ends.

## 14. Not verified

- That `trust-tasks-build` 0.3.0 generates every `hcp/*` bundle the VTA pins
  (checked when the crate is pinned, [hcp-plan.md](hcp-plan.md) A1). The
  suite's Rust demo (`examples/hcp-demo`) generates four of them,
  `hcp/grants/{request,revoke,revoked}` and `hcp/entries/query`, in
  dtgwg-trust-tasks-tf's CI; `hcp/entries/create`, `hcp/audit/read` and
  `hcp/disclosures/summary` are not exercised there.
- This note was checked against the `hcp/*` specifications on
  dtgwg-trust-tasks-tf `main` as of 2026-11-26 (#1380–#1382). They are
  drafts and may change in place; X0 records the digests V0 pins.
- What the policy gate's consent path answers while a request is pending: A3
  does not use it. A held request raises its own bound consent
  (`trust_tasks::hcp::raise_consent`, `remote_approval`'s pattern) and answers
  `trust-task-next-step`; the gate's `auth:consent_required` is never sent for
  it.
- The phone leg of the tunnelled demo environment, and the agent client's
  mediator receive loop, are reasoned from the code, not run.
- The Rust OAuth libraries' maturity (V3). The OAuth RFCs cited in §9 (7009,
  8414, 8935, 9207, 9700, 9728) were not re-read against their texts for this
  note.

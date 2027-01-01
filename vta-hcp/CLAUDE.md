# CLAUDE.md — vta-hcp

The VTA's Human Context Protocol provider: the VTA as HCP Provider and
Authorization Service, behind `vta-service`'s `hcp` feature (off by default).
Design: `docs/05-design-notes/hcp.md`. Tasks: `docs/05-design-notes/hcp-tasks.md`.

This crate must never depend on `vta-service`, which depends on it
(`docs/05-design-notes/vta-service-decomposition.md`).

## Where each invariant is held

| Invariant | Held in |
|---|---|
| Only the per-request check builds a `VerifiedGrant` (hcp.md §4.2) | `src/check.rs`: private fields, built only in `verify_grant`; a `compile_fail` doctest pins it |
| The check's order: proof, token, grant, binding (client == sender == proven issuer), tombstone, expiry, scope — the binding before status and expiry, so another VID gets `permissionDenied` whatever state the token is in (question 49, trust-tasks-tf #1427) | `check::verify_grant` |
| A token-carrying request with no proof is refused (question 53) | `check::verify_grant` step 1 → `HcpError::ProofRequired` |
| Revoked, expired and unknown tokens answer `hcp:invalidToken`, `retryable: false` | `check::verify_grant` → `HcpError::InvalidToken`; `HcpError::refusal` takes the code from the answered task's generated `ERROR_CODES`, never a literal |
| Outside the grant answers `permissionDenied` with one fixed message (HCP 5.5) | `error::PERMISSION_DENIED_MESSAGE`; every message is a `&'static str` chosen in `error.rs` |
| A wrong-VID token answers `permissionDenied`, revealing nothing else, and is a security alert whose row names the grant whose token leaked (review I1) | `HcpError::WrongClient` → `HcpRefusal::security_alert`; `HcpEvent::denied` sets `security_alert`, and `events` logs it with `security_alert = true`; `check::denied_event` adds the token's grant to the row, never to the refusal |
| `scope-denied` and `invalid-token` are never sent on this wire | `error.rs` has no path to them; `tests::hcp_decision_20_*` holds every error against every task |
| Tokens: 256 bits, only SHA-256 stored, `Zeroizing`, redacting `Debug`, no `Display`/`Serialize` | `src/token.rs`; `store::HcpStores::insert_token` keys by hash; `EntryRecord::new` drops a create's `accessToken` |
| A token hash is kept only while its grant lives: tombstoned, not active, past `expiresAt` (a persistent grant's token past its own 24 hours) or unstored, it is forgotten, and a forgotten token answers `hcp:invalidToken` as an unknown one does (review I2) | `check::sweep_ended_tokens` (the check's own `revoked` and `token_ends_at`); run by `vta-service`'s `operations::hcp::sweep_loop`, the only remover of a token row |
| `tokenExpiresAt` equals the grant's `expiresAt` (decision 21) | `provider::IssuedGrant`; the stub sets both from one value, in whole seconds |
| The `subject.id` and `ref` secrets are reached only through key custody | `ctx::HcpKeys` (a port: this crate never sees a secret); `vta-service/src/operations/hcp.rs` implements it over `vta_keys::custody::derive_instance_secret` (custody rule 8) |
| Audit before the state change, fail closed; revocation best-effort (VTI-AUD-003, HCP 6.2.1) | `events::record` (→ `AuditUnavailable`) and `events::record_best_effort`, the only writers of `hcp.*` rows |
| Every HCP event is an `hcp.*` `VtaOperation` dotted action, from one vocabulary | `events::HcpEventKind` (`ALL`, `action`, `hcp_name`) |
| The read index says only what the chain says; rebuilt after a restore | `events::rebuild_index`; `vta-service/src/restore.rs` calls it through `operations::hcp::rebuild_index_after_restore` |
| A tombstone is never removed within one store; the first stands | `store::HcpStores::insert_tombstone` (`insert_if_absent`, no remove) |
| Keyspaces by const only; backup, DID-deletion and context-deletion classified | `store::HcpStores::open_with` (`vta_keyspaces::HCP_*`); `vta-keyspaces` (`ALL`, `BACKED_UP`, `EXCLUDED_FROM_BACKUP`, `Unrelated` for both deletions) |
| A backup keeps tombstones and drops token hashes, holds and the index | `vta-keyspaces` (`hcp_10_backup_keeps_tombstones_and_drops_token_hashes`); `vta-backup`'s round-trip census |
| A held request answers a next step, never an error; the person is asked once per hold | `request::request_grant` (`GrantRequestOutcome::Held`, `ask` only when newly held or never raised); the spine's `trust_tasks::hcp::raise_consent` (`store_bound_pending`, raised once) |
| Another `issuer` on a held thread is `permissionDenied` and leaves the hold; a changed payload is `malformedRequest` | `request::request_grant`, before any state is read for the decision |
| Decline, timeout and an ended thread answer one `permissionDenied`; a thread never reopens | `request::request_grant` (`HoldState::Ended`, kept in `hcp_holds`) |
| An ended thread is remembered while a resubmission on it could be answered, then forgotten with its `consent:` row (hcp.md §5.2, §10) | `request::remembered_until` (hold expiry + `policy::APPROVAL_COLLECT_WINDOW` + the resubmission window), `request::sweep_ended_holds`; run by `vta-service`'s `operations::hcp::sweep_loop` |
| Governance answers only a key on the Management Client list (a held request is put to its primary), by its proof or by a Management Client token minted for it; the person's `subject.id` derives from the list's anchor, one id whichever key acts | `ManagementAuthority::from_listed_key`, given `management_client::Enrolled` by `vta-service`'s `trust_tasks::hcp::{management_authority, enrolled}`; `management::authority` (through `trust_tasks::hcp::management_by_token`) |
| The Management Client in effect is config (a fixed one-key list), else the stored list's keys still candidates, else the sole candidate, else none — never a pick among several; a stale stored key is dropped only on a mutating path, its period closed; one whose holder rotated it (VTI-CLT-025) is replaced in place by its new DID instead, never under config, carrying its role, any pending removal and any pending mark, and never onto a key marked compromised (the spine establishes the rotation); `set` applies malformed → fixedByProvider → notEligible → alreadySet unless a listed key changes it → the action's rules (#1505), auditing before the compare-and-set write; the key history is never deleted and decides provenance (a compromised key's writes withheld from Context Clients until confirmed from a sound key). Removing another key, or marking a former one, is pending for the policy's removal delay (#1506): any listed key cancels it, self-removal is immediate and lapses the remover's requests, a target leaving first ends it unless it carries a mark, and only `apply_due` (the spine's HCP sweep, audit row first, bounded compare-and-set) applies or lapses a due one, holding every one while `[hcp] management_client` names the Management Client and resetting each held one to a fresh delay once it no longer does (#1511); every recorded change to a pending removal is returned as a `RemovalEvent` (requested, held, resumed, cancelled, applied, lapsed with its reason) with its recipients — the keys in effect, the stored keys under config, and the target — for the service to send as `hcp/management-client/removal-notice`, whose per-recipient delivery rows (`mcnotice:` in `hcp_holds`) only that recipient settles; under `none`, `remove`/`primary`/`cancelRemoval` are `notListed`; every in-process writer of the list holds `LIST_WRITE`, and a retry never re-audits a removal already audited with the same outcome, so a due removal's row is written once; the key history is never pruned (a period may decide a stored write's provenance; see `ManagementClientRecord::history`) | `management_client::{resolve, drop_stale, drop_stale_with_events, follow_rotation, settle_departed, set, remove_key, request_removal, cancel_removal, apply_due, apply_due_with_events, removal_notice_owed, removal_notice_answered, sweep_removal_notices, withheld_by_compromise}`; `store::HcpStores::set_management_client` (`hcp_settings`) |
| A notice's delivery (`attempts`, `last_attempt_at`, `last_outcome`) is counted on each signed attempt and settled from the push engine's evidence; summary 0.2 reports `notOwed` where no notice was planned | `notify::{attempted, attempt_settled}`; `disclosures::notice_delivery` |
| Every change to a hold or a notice is a compare-and-set against the row read; a new hold is stored only if none exists, and withdrawn if another issuer took the thread meanwhile | `store::HcpStores::{insert_hold, replace_hold, replace_notice}`; `request::{first_submission, resubmission, issue, end}`; `notify::{attempted, end, notice_answered, expire_due}` |
| The person's approval is spent only by a grant that is issued: a failed issue puts the hold back to pending (and the spine puts the approval back); a consent read as spent while the hold is live is held, not ended | `request::issue` (claim the hold, then audit and store, undo the claim on failure); `request::resubmission` (`ConsentStatus::Expired` before `expires_at`); `vta-service`'s `trust_tasks::hcp::handle_grants_request` |
| A fetched request (`hcp/grants/fetch-request`) is a hold like any other plus a `fetched:` row beside it, changed only by compare-and-set (one approval, one push), never read as a hold, and forgotten with its hold | `model::{FetchedRequest, FetchedDelivery}`; `store::HcpStores::{put_fetched, replace_fetched, fetched_requests}`; `request::sweep_ended_holds`; the spine's `trust_tasks::hcp::fetch` |
| The client is registered at approval, never from the request, its `issuer` VID the notice VID (question 52) | `request::record_decision`; `request::shown_client_name`, `request::operator` |
| With no Client Operator configured, the consent's `hcpClient` summary names the request's `requestingParty` in the operator's place, marked as the agent's unverified statement (`requestingPartyVerified: false` in `detail`); the operator recorded stays the placeholder, never the request's party | `request::effects`, `request::UNCONFIGURED_OPERATOR_NAME` |
| The person is shown the six §5.1 effect kinds, each with a `summary` | `request::effects`, `request::EFFECT_KINDS` |
| Within the hour, the same grant and a new token, no second `grant.issued` | `request::request_grant` (`HoldState::Approved`) |
| `grant.issued` names the held request's `threadId` (`requestThreadId` in `hcp/audit/read`'s `data`), the consent request's `parentThreadId`, so an approval is matched to its grant exactly; the grant carries it too as the shared `Grant`'s `requestThreadId` (trust-tasks-tf #1487), on `grants/list`, `grants/read-own` and the `grants/request` response, from the stored hold (never `""`) | `request::issue` (`with_request_thread`); `audit` (`GrantIssued` data); `GrantRecord::wire_grant` |
| A revoke takes effect at once and records one `grant.revoked`, best effort; a repeat or an expired grant succeeds quietly, an unknown one is `permissionDenied` | `revoke::revoke_grant` (tombstone first, `insert_if_absent`) |
| A site's `hcp/grants/issued:unknownRequest` ends the push and the provider revokes the grant (the spec's SHOULD), through the one revocation path (`end_grant`: tombstone, best-effort `grant.revoked` with the provider as actor, notice owed), only the refusing site's own grant and only one it has not used | `revoke::revoke_unused_push`; `vta-service`'s `trust_tasks::hcp::fetch::error` |
| A notice goes only to a client holding an entry disclosed under the grant, at its registered VID | `revoke::holds_disclosed_entries`, `notify::plan_notice` |
| A query returns at most min(`maxEntries` (default 5), 20) entries, never padded, only from the grant's categories and purpose, ordered by a lexical match on the query text with recency breaking ties (ordering, never filtering), `minimization.method` `lexical` (HCP 7.2, 7.3, question 58) | `query::query`, `query::score`, `policy::MAX_ENTRIES_CAP` |
| Each disclosure carries a grant-scoped `ref` and its own `useUntil` = min(retrieval + 1 h, the grant's `expiresAt`, the entry's `assertion.validUntil`, which applies first even below the hour, HCP 7.6 item 1); `directives` is a list for a Context Client (HCP 7.4, 7.6, 6.4) | `refs::disclosure_ref` (over `HcpKeys::disclosure_ref`), `entries::disclosure_use_until` (every disclosure, create's and revise's copies included), `entries::disclosure_json` |
| `context.read` is recorded before anything is disclosed, failing closed, with each entry's id, version and `useUntil`, the `ref`s, the `retrievalId`, the `maxEntries` asked for and the `directiveId` of each directive carried, never the query text (HCP 8.1, 8.2); the response is built before the row is written, so the log holds no disclosure that could not be sent | `query::query`, `entry_ops::get` through `events::record`; `events::DisclosedEntry`, `HcpEvent::{max_entries, directive_ids}` |
| A Context Client's `person-declared` write is recorded `unverified`, the person's own `authenticated`, an import's as exported (HCP 3.7, 5.4.3) | `entries::assurance`, used by `entries::disclosure_json` (`standing`) and `entries::entry_json` (`assertedBy`) |
| VC Evidence (HCP 14): a content credential makes the entry `issuer-attested` and is accepted only from a Context Client whose VID is its issuer (else `NotPermitted(NotIssuer)`), only once verified (`eddsa-rdfc-2022` only, pinned bundled contexts, never a context fetched, the issuer DID's `assertionMethod` key, validity, Bitstring Status List through the vault's hardened resolver), else `hcp:credentialInvalid` naming the check and nothing stored; a supporting credential is verified and kept, `verified` or `failed`; the provider sets every `verification` and strips a request's; a verified content credential records `cryptographically-verified` and `assertedBy.id` the issuer; `evidence` is disclosed as stored; a credential past `validUntil` is not a query result | `vc_evidence::{shape, verify_evidence, verify_credential}`, called from `entries::create_at` and `entry_ops::{revise_at, revise_managed_at}`; `entries::{assurance, effective_valid_until, disclosure_json, entry_json}`; `HcpCtx::with_credentials`, which `vta-service`'s `trust_tasks::hcp::ctx` gives `operations::hcp::credential_sources` (the DID resolver and `VaultStatusLists`); without it a credential fails closed |
| A client's create records the `useUntil` of the copy it is answered with on `context.created`, so `lastUseUntil` and the summary count it | `entries::create_at` |
| A Context Client's create past `HcpPolicy::max_entries_per_client` live entries it created in the context is refused `unavailable` with `retryAfter` (HCP 5.5 "rate limited", as `hcp/entries/create` maps it), a denied row and nothing stored; the count, the success row and the store happen under one backend lock; the Management Client's creates and imports are never counted | `entries::create_at` → `HcpStores::insert_client_entry` (`EntryBackend::insert_client_entry`, the audit write passed as an `AuditStep`); `HcpError::EntryLimitReached`, `HcpRefusal::retry_after`; without a backend nothing is counted |
| `person-declared` entries, and `issuer-attested` only with a content credential (`vc_evidence::ISSUER_ATTESTED_NEEDS_CREDENTIAL`): `model-inferred` is `malformedRequest` naming HCP 15.1; `confidence` and relationships are refused; an import's credentials are re-verified (`vc_evidence::reverify_imported`), a failed content credential `rejected`; `classification.permittedPurposes` is refused by the spine on the document as received | `entries::check_write_with_evidence` (`MODEL_INFERRED_REFUSED`, `PERSON_DECLARED_ONLY`); `vta-service`'s `trust_tasks::hcp::handle_entries_create` (`PERMITTED_PURPOSES_REFUSED`) |
| A client's create needs `write` on every category (the spine's check) and the grant's subject; the Management Client gets the whole `Entry`, a Context Client a `Disclosure` | `entries::create`, `entries::entry_json` |
| The person's own `subject.id` is `HcpKeys::pairwise_subject_id` of the Management Client's DID (HCP 3.4, hcp.md §4.4): a tokenless create is stored, asserted (`assertedBy`, the operator) and audited (`HcpEvent::subject`, `participants.authorizingPrincipal`) under it whatever `subject.id` it carried (ignored, not checked, so Keyring learns it from the first answer); never the admin DID, which is only the actor | `entries::person_subject_id`, `entries::create` (substituted before the re-delivery comparison), `entries::entry_json`, `audit::event_json` |
| A re-delivered create (same document `id`) gets the original `ref`/`id` and `version` and no second `context.created`; other content under the same `id` is `idConflict` | `refs::entry_id_for_write` (the id derived from author and document), `entries::create` |
| The audit log and the summary answer only the Management Client (a `ManagementAuthority`; the spine refuses a Context Client both); neither appends an HCP event (HCP 8.3, 8.6, 6.1.9) | `audit::read`, `disclosures::summary`; `vta-service`'s `trust_tasks::hcp::governance` (and `record_read`, the VTI-AUD-006 `audit.read` VTA row) |
| `hcp/audit/read` answers each HCP event in the HCP 8.2 shape, oldest first, entries by id, references only (`purposeDescription` null, no content or query text, a grant's purposes by code only); a `denied` row is chain evidence, not an event of the person's log; every event concerning a grant names `authorizingPrincipal` and `requestingParty` from the grant (HCP 3.9); `data` carries HCP 8.2's members per event type (`context.created` `version`, `context.read` `maxEntries`/`categoriesSearched`/`directives`, `grant.issued` `access`/`grantType`/`expiresAt`, `context.shared` `entries`/`purpose`, `context.imported` `outcomes`); a row whose actor a redaction erased keeps its initiator's role from the event and the id `redacted`, never shown as the provider's act (`HcpEvent::relinquished` tells a client's relinquishment from the person's revoke) | `audit::event_json`, `audit::matches`, `audit::initiator` |
| The summary is per client, computed from `context.read` events that disclosed something: grants with status, categories, purposes, distinct entries, retrievals, `firstAt`/`lastAt`; `usableUntil` per grant (each grant's latest `useUntil`, reads' and its client's own writes' copies, cut to the delivery of that grant's own notice), the latest over the client's grants (HCP 6.2.4, 7.6, 8.6); `notification` from the client's most recent `NoticeRecord.state` (`none` while retried, question 59) | `disclosures::tallies`, `disclosures::summary_json`, `disclosures::notification` |
| Paging by an opaque server-side cursor, valid 15 minutes, bound to its task, filters and caller; absent on the last page; any other cursor `malformedRequest` (HCP 9.5, question 3) | `cursor::{issue, resume}` (`cur:` rows beside the index, swept when lapsed) |
| A notice ends once — acknowledged by the VID it went to, refused for good, or 24 hours unanswered — recording `revocation.notified` once, with the attempts it took and the latest `useUntil` disclosed under the grant (`attempts`, `lastUseUntil`: HCP 8.2, 6.2.4, question 59) | `notify::notice_answered` (sender checked), `notify::expire_due`, `notify::still_owed` (what the push engine asks before each attempt); `notify::end` (the row), `revoke::last_use_until`, `audit::event_json` (its `data`) |
| A pending notice no push carries (its first attempt never queued) is queued again through the same push engine, after `policy::NOTICE_REQUEUE_AFTER`, until 24 hours after its first attempt; never a second retry loop (review L5) | `notify::unsent` (each plan's `gives_up_at` from `first_attempt_at`); `vta-service`'s `trust_tasks::hcp::requeue_notices`, on the push sweep, which skips a thread `vti_common::trust_task_push::unsettled_threads` lists |

A7's invariants: a directive is set only by the Management Client (the
spine's `governance`, and `directives::set` refuses a token itself); its
`directiveId`, `setBy` and `createdAt` are the provider's; `directive.set` is
recorded before it is stored, failing closed, and never carries the `text`
(`events::DirectiveFacts`); every query result carries the directives whose
operators match the client's Client Operator and whose categories include a
disclosed entry's (`directives::for_client`, `directives::operator_matches`).
`HcpProvider::set_directive` has a default (`internalError`), so adding it
broke no other implementation.

H1's invariants (the context plane's six tasks): a Context Client names an
entry only by a `ref` disclosed to it under the same grant
(`refs::resolve_disclosed`, held to the HCP index), never by `entryId` (every
caller here holds a Context Client's token); a missing, foreign, withdrawn or
unknown-version entry answers the one `permissionDenied`; revise and withdraw
need `write` on every category of the entry (`check::Demand::write_any`,
`entry_ops::writable`); a revision is a compare-and-set that writes the next
version and keeps the replaced one whole under `version:<id>\0<n>`
(`HcpStores::revise_entry`), refuses a stale `expectedVersion` with
`hcp:versionConflict` only after the authorization checks, and never changes
`schema`, `subject` or `classification`; a withdrawal sets `deleted` (never a
hard delete) and every query, get and revision skips it. A hard delete
(`entry_governance::hard_delete`) removes the entry and every version and, in
the same batch, writes an `erased:<entryId>` marker (id only, never content):
`HcpStores::erased_ids` lists them and `HcpStores::erase_restored` erases a
restored copy again, so never remove a marker and never write entry content
into it; `context.read`,
`context.revised` and `context.withdrawn` are recorded before the act, failing
closed, the latter two with the client's `reason`; read-own and relinquish and
shares/report take `check::Demand::grant_only` (the grant itself is the
authority); a relinquishment tombstones only the token's own grant and sends
no notice; `context.shared` is recorded with `permitted` whether or not the
grant allowed the share, as a `success` row, and a disallowed one is then
`permissionDenied` (`shares::detail_allows`). The H1 provider methods have
defaults (`internalError`). Adding `HcpEventKind::{ContextRevised,
ContextWithdrawn}` changed the type of `HcpEventKind::ALL`, and
`EntryRecord` gained `status` and `version_recorded_at`, so H1 is a breaking
change to `vta-hcp`.

Management tokens' invariants (H0, hcp.md §4.4): a Management Client token is
minted only for a `ManagementAuthority` (`management::issue`), stored only as
its hash under `mgmt:` in `hcp_tokens` (never restored), and honoured only by
`management::authority` — proof, token, binding (holder == sender == proven
issuer, before expiry, so another VID is `permissionDenied` whatever the
token's state), expiry (`hcp:invalidToken`), then the holder still the
enrolled Management Client; `check::sweep_ended_tokens` forgets expired ones
too. A grant token is never found as one and the reverse, so the two
capacities never mix (HCP 6.1.9). Only `ManagementAuthority::by_management_token`
lets a governance request carry `accessToken` (`revoke`, `directives`). The
Management Client's entry operations (`entry_ops::{get,revise,withdraw}_managed`,
on the 0.2 payloads, and `get_managed` on the 0.3 payload, which a 0.1 or 0.2
payload always fits, `purpose` optional and only recorded; the spine reaches them
by a management token or, at 0.2 and 0.3, by the proof alone) name entries by `entryId` only (a `ref` is `RefFromManagementClient`), see
every state, answer the whole `Entry` and `directives: null`, author writes as
the person, and record a get as a `context.read` with no client, so the
disclosure summary never counts it. The `*_managed` provider methods have
defaults; `ManagementTokenRecord` and `NotPermittedCause::RefFromManagementClient`
are additions (the cause enum is `#[non_exhaustive]`).

Export's invariants (`hcp/export`, HCP 5.4.1): only the Management Client
exports (`export::export` takes a `ManagementAuthority` and refuses a
Context Client's token itself); every entry the VTA holds, in every state,
with its `id`, oldest first; `excludeDeleted`, superseded versions and the
audit log only where asked, `options` always naming `includeVersions` and
`includeAudit`; the directives, the standing rules, and `delegations` `[]` (none held);
one document under `export::EXPORT_BYTES`, else `HcpError::ExportTooLarge`
(`hcp/export:tooLarge`), never truncated, recording nothing; otherwise
`context.exported` (`events::ExportFacts`, the options only) recorded before
the answer, failing closed, so the export's own event is not in its `audit`.
Adding `HcpEventKind::ContextExported` changed the type of
`HcpEventKind::ALL`, so this is a breaking change to `vta-hcp`;
`HcpProvider::export` has a default, `HcpEvent::export` is a new field of a
`#[non_exhaustive]` struct. `export::export_document` is the same export
bounded at a chunked transfer's size rather than one response: the spine's
`hcp/export/initiate` stages exactly its bytes (trust-tasks-tf #1486). Keep
the two one code path — never build a second export document for transfers.

HCP 324c4ee's writes (`entries::create_0_2`, `entry_ops::{revise,withdraw}_0_3`
and their `_managed_0_3` forms) run the earlier version's one code path
(`create_at`, `revise_at`, `withdraw_at` and the managed `_at`s), the payload
read down with `entries::without_purpose` and `purpose` passed in to be
recorded on the event — never a second write path per version. Whether the
ordinary result is released is `entries::withheld` alone: the grant ended
(tombstone or expiry), no `read` on the entry's categories, or a re-delivered
copy at or after its `useUntil` (question 71). The Management Client is never
withheld. `purpose` is checked against a grant only by the caller's
`Demand::write_for`/`write_any_for` (HCP 6.1.5.2), never here, so the
Management Client's stays unchecked (question 70). The new provider methods
default to `internalError` — adding them broke no implementation.

Entry governance's invariants (`hcp/entries/{hard-delete,confirm,
set-categories,restrict-purposes}`, pulled forward from V2): only the
Management Client acts (`entry_governance` takes a `ManagementAuthority` and
refuses a Context Client's token itself), by `entryId`, in any status; an
unknown entry, a hard-deleted one included, is the one `permissionDenied`; a
stale `expectedVersion` is `hcp:versionConflict` only after that check. A hard
delete removes `entry:<id>` and every `version:<id>\0…` row in one
compare-and-set batch (`HcpStores::hard_delete_entry`) and nothing else holds
the content. Confirm, set-categories and restrict-purposes make no new
version: each is a compare-and-set of the current row (`entry_governance::apply`).
A confirmation record names the person by their own `subject.id`, belongs to
its version (`EntryRecord::confirmations`) and is reset by a revision
(`EntryRecord::next_version`); `rejected` sets `deleted`, `confirmed` sets
`active`. The person's purpose narrowing (`EntryRecord::restricted_purposes`,
`classification.permittedPurposes`) is kept across revisions and honoured with
the asserter's list wherever an entry is disclosed
(`EntryRecord::permits_purpose`, used by `query` and `entry_ops::get`). Each
records `context.hardDeleted`, `context.confirmed` (`disposition`, `version`),
`context.recategorized` or `context.restricted` (`from`/`to`,
`events::ChangeFacts`) before the change, failing closed. The four
`HcpEventKind` variants change the type of `HcpEventKind::ALL`, and
`EntryRecord` gained two fields, so this is a breaking change to `vta-hcp`;
the provider methods have defaults.

The lists' invariants (`hcp/grants/list`, `hcp/directives/{list,remove}`,
pulled forward from V2): a grant is listed with its status now
(`grant_list::status_now`: tombstoned or stored as not active is `revoked`,
past `expiresAt` is `expired`), never the `active` it was issued with; the
Management Client's list pages by a `cursor::Pager::Grants` cursor bound to
the status asked; a Context Client's own token (checked by the spine with
`Demand::grant_only`) lists its own grant alone, `nextCursor` never present
and `authorizingPrincipal.delegation` withheld (`grant_list::list_own`,
question 19); no list records an event. `directives::remove` refuses a
Context Client's token itself, answers an unknown or already-removed
`directiveId` with `NotPermittedCause::UnknownDirective` (question 27), and
records `directive.removed` (`DirectiveFacts`, never the `text`) before
`HcpStores::remove_directive`, failing closed. The provider methods have
defaults; adding `HcpEventKind::DirectiveRemoved` changed the type of
`HcpEventKind::ALL`, so this is a breaking change to `vta-hcp`.

Standing rules' invariants (`hcp/rules/*`, HCP 6.3): only the Management
Client sets, lists or removes a rule (`rules::{set,list,remove}` take a
`ManagementAuthority` and refuse a Context Client's token themselves);
`ruleId`, `effect`, `setBy` and `createdAt` are the provider's; `rule.set` and
`rule.removed` (`events::RuleFacts`) are recorded before the change, failing
closed; an unknown or removed `ruleId` is `NotPermitted(UnknownRule)`. A rule
binds from the moment it is set, through one `check::Denial` per Client
Operator (`rules::denial_for_operator`, matching operators as directives do):
`check::verify_grant` step 8 refuses a named denied category
(`OutsideGrant(StandingRule)`) and drops denied ones from a query naming none;
`VerifiedGrant::withholds` keeps an entry with any denied category out of
query, get, revise and withdraw; `rules::end_covered_grants` revokes a live
grant every category of which is denied and plans its notice;
`request::{ask_for, build_grant, issue}` mark excluded categories on the
consent checklist, never issue them, and end a hold every requested category
of which is denied (`NotPermitted(StandingRule)`). Rules live in
`hcp_directives` under `rule:`. `requires` applies to every client (no
conformance claim is recorded). Adding `HcpEventKind::{RuleSet,RuleRemoved}`
changed the type of `HcpEventKind::ALL`, so this is a breaking change.

Import's invariants (`hcp/import`, HCP 5.4.3): only the Management Client
imports (`import::import` takes a `ManagementAuthority` and refuses a Context
Client's token itself); the export is read from the payload as received,
never a generated type; the whole export is read before anything is written
(a rule with neither `operators` nor `requires` is `malformedRequest`);
nothing held is ever overwritten (an exact duplicate is `skipped`, other
content under the `id` `rejected` with a `reason` that says only that); a
`deleted` entry is never reinstated (`skipped`); only an entry `check_write_with_evidence`
accepts, whose record renders as a valid `Entry` (`import::answerable`), is
held; an imported entry keeps its exported provenance in
`EntryAuthorRecord::Imported`, which `entries::entry_json` shows unchanged
(any confirmation made here appended); `context.imported`
(`events::ImportedEntryFacts`, ids and outcomes only), `context.recategorized`,
`rule.set` and `directive.set` are recorded before anything is written,
failing closed; a dry run records and writes nothing. Adding
`HcpEventKind::ContextImported` changed the type of `HcpEventKind::ALL`, so
this is a breaking change to `vta-hcp`; `HcpProvider::import` has a default.

C9's invariants (persistent grants; the suite's `hcp/grants/elect` 0.1,
`hcp/grants/renew` 0.1 and `hcp/grants/request` 0.2): persistence is only
ever the person's separate election (HCP 6.1.4). A request asking for it gets
`HoldRecord::elect_by` when first held (hold expiry + `election_window`),
told to the spine as `ConsentAsk::elect_by`. An approval moves the hold to
`HoldState::AwaitingElection`, keeping the approval, and issues nothing
(`request::await_election`, and `record_decision` by compare-and-set); a
resubmission is held until `electBy`, then the grant is issued temporary with
`ElectionOutcome::None`. `request::elect` issues the grant once with the type
elected (`issue_grant`, the one issue path, `election` on the `GrantRecord`
and on `grant.issued`); a late election issues temporary and refuses
`ElectionClosed`, a second `AlreadyElected`, anything else `ElectNotAwaiting`.
A persistent grant has `expiresAt: null`, its tokens end 24 hours after minting
(`check::token_ends_at`, the one rule `mint` and the check share), and the
Approved resubmission branch never treats a missing expiry as ended.
`renew::renew` checks the proven issuer against `grant.client` before
anything else (unknown and foreign are the one `permissionDenied`), then
revoked, expired, lapsed, in that order; the last renewal is
`issued:<grantId>` in `hcp_grants` (backed up, outside the `grant:` prefix),
recorded before the token is minted. `GrantRecord::election`,
`HoldRecord::elect_by`, `IssuedGrant::election`, `HcpPolicy`'s two fields and
the new `HcpError`/`HoldState` variants make C9 a breaking change; the
provider methods have defaults.

Context sources' invariants (`hcp/context-sources/{set,get}/0.1`,
`context_sources`; design `docs/05-design-notes/hcp-memory-one-store.md`):
`check_sources` refuses in the spec's order (tooManySources, unknownContext,
invalidMap: duplicatePrefix, prefixExcluded, fallbackExcluded, then
categoryNotAccepted), with `excludedPrefix`/`excludedBy` on an exclusion,
`provider` where both apply; `classify` takes the longest mapped prefix byte
for byte and applies `PROVIDER_EXCLUDED_PREFIXES` (`credential/`) first,
failing closed, whatever the setting; no provider exclusion is `hcp/` or a
prefix of it (a test holds it), and `created_key` never yields a key under
one; `provenance` judges a version by the Management Client key history at
its write time: a listed key's write, not after a compromise mark reaching
back to it, is the person's (an unknown writer, an agent, an admin never
listed and a key after it left are model-inferred). The setting is one `ctxsrc:setting` row in
`hcp_directives` (`HcpStores::{context_sources,put_context_sources}`). The
four `HcpError` variants are additions to a `#[non_exhaustive]` enum.

VC Evidence's invariants (HCP 14, H3, `vc_evidence`): the verifier fetches
no JSON-LD context (only `PINNED_CONTEXTS`, bundled in
`affinidi-rdf-encoding`, safe-mode expansion) and opens no HTTP client of its
own: DID resolution is the spine's `PurposeVmResolver` and status lists come
through `StatusLists`, which `vta-service` implements over `vta-vault`'s
hardened resolver. Never accept a second cryptosuite for a content credential
without adding it to the discovery declaration HCP 14.5 requires; never take
`verification` from a request; never let a `supports` credential raise
assurance; a failure's detail is `Failure::detail`, never a status-list URL or
index. Input is bounded (`MAX_EVIDENCE_ITEMS`, `MAX_CREDENTIAL_BYTES`,
`MAX_DEPTH`, `MAX_STATUS_LIST_BITS`), and so is one write's outbound work
(`Budget`: `WRITE_VERIFICATION_DEADLINE`, `MAX_STATUS_FETCHES_PER_WRITE`,
`MAX_RESOLUTIONS_PER_WRITE`): never verify a write's credentials outside
one shared `Budget`. The proof covers the RDF dataset and the checks read
JSON members, so `check_terms` refuses any key that is not a plain term or
`@id`/`@type`/`@value` (an IRI key would hide `validUntil` or
`credentialStatus`), any `null`, any empty array and any nested `@context`:
never loosen it without reading the members from the canonical dataset
instead. Only the recorded issuer revises an `issuer-attested` entry
(`check_reviser`, HCP 3.7, 4.2.6).

VC Evidence status after ingest (HCP 14.7, `vc_status`): a disclosure to a
Context Client (`query`, `entry_ops::get`) reads the status cache only
(`vc_status::disclosable` over `vc_evidence::status_established`), never
fetching, so no fetch is timed to a disclosure; never add a fetch on that
path. Only `vc_status::refresh_statuses` (the spine's HCP sweep, as the
provider) fetches after ingest, re-reading a list once it is half the
policy's `credential_status_interval` old, and it records
`context.credentialStatus` before the compare-and-set that changes an
entry's status or a supporting credential's `verification`. `revoked` is
terminal for the sweep; a revision leaves `revoked` or `suspended` only with
a content credential that verified now (`REVOKED_NEEDS_CREDENTIAL`).
`expired` is shown, never stored (`entries::entry_json`). The cache
(`StatusCache`) is bounded, holds its lock across no await, and is one per
process (`vta-service`'s `operations::hcp::status_cache`). The vault's
resolver refuses a list credential outside its own validity period. Adding
`HcpEventKind::ContextCredentialStatus` changed the type of
`HcpEventKind::ALL`, so this is a breaking change to `vta-hcp`;
`EntryStatus::{Revoked, Suspended, Expired}`,
`OutsideGrantCause::{CredentialStatus, Expired}`, `HcpEvent::credential_status`
and `HcpPolicy::credential_status_interval` are additions to
`#[non_exhaustive]` types. `NotPermittedCause::NotIssuer` is an addition to a
`#[non_exhaustive]` enum and `HcpCtx::with_credentials` a new method over a
private field, so the profile is not a breaking change.

## The contract other tasks build on

`HcpProvider` (`src/provider.rs`), `HcpCtx` (`src/ctx.rs`), `HcpError`
(`src/error.rs`), `VerifiedGrant` (`src/check.rs`), the stores and the
`events` module. A3 (`request`), A4 (`entries`, `query`, `refs`), A5
(`revoke`, `notify`) and A6 (`audit`, `disclosures`) are leaf modules that
implement provider methods with only those.

## The real provider

`VtaHcp` (`src/vta_provider.rs`) is the provider `vta-service` installs. Each
method calls its task module; none delegates to `StubHcp` (`src/stub.rs`):

| Methods | Module | Task |
|---|---|---|
| `request_grant`, `record_decision` | `request` | A3 |
| `revoke_grant`, `notice_answered` | `revoke`, `notify` | A5 |
| `query_entries`, `create_entry` | `query`, `entries`, `refs` | A4 |
| `read_audit`, `disclosures_summary` | `audit`, `disclosures`, `cursor` | A6 |
| `set_directive` | `directives` | A7 |
| `get_entry`, `revise_entry`, `withdraw_entry` | `entry_ops` | H1 |
| `get_entry_managed`, `revise_entry_managed`, `withdraw_entry_managed` | `entry_ops` (with `management`) | H0, management tokens |
| `read_own_grant`, `relinquish_grant` | `own_grant` | H1 |
| `report_share` | `shares` | H1 |
| `export` | `export` | export, pulled forward from V2 |
| `import` | `import` | import, pulled forward from V2 |
| `hard_delete_entry`, `confirm_entry`, `set_entry_categories`, `restrict_entry_purposes` | `entry_governance` | entry governance, pulled forward from V2 |
| `list_grants`, `list_own_grant` | `grant_list`, `cursor` | grants/list, pulled forward from V2 |
| `list_directives`, `remove_directive` | `directives` | directives/{list,remove}, pulled forward from V2 |
| `set_rule`, `list_rules`, `remove_rule` | `rules` | standing rules, pulled forward from V2 |
| `elect_grant` | `request` (`elect`) | C9 persistent grants |
| `renew_grant` | `renew` | C9 persistent grants |

`StubHcp` stays, unchanged, as the clients' fakes and for tests (its fixtures
are validated against the pinned schemas in `src/tests.rs`); nothing installs
it in a VTA.

## The spine's half, and the demo

What `vta-service` holds (admission, the Management Client, REST refusal, the
no-token-retained census, the consent request and the notice's delivery) is
listed in `vta-service/CLAUDE.md` ("HCP provider") and, task by task, in
`docs/05-design-notes/hcp.md` §2.1. The V0 demo end to end over real
transports is `vta-service/tests/it/hcp_demo.rs` (A9), with its transcript.

## Tests

`cargo nextest run -p vta-hcp --locked` and `cargo test -p vta-hcp --doc`.
Test names carry the requirement (`hcp_6_2_2_…`, `vti_aud_003_…`); every
refusal test asserts the wire code, the typed error and the audit row. A3's
are in `src/request_tests.rs`, A4's in `src/entries_tests.rs`, A5's in
`src/revoke_tests.rs` and A6's in `src/audit_tests.rs`, on the harness in
`src/tests.rs`.

The one store's invariants (`docs/05-design-notes/hcp-memory-one-store.md`
§9 phase 2): with an `EntryBackend` installed
(`HcpStores::with_entry_backend`, `vta-service`'s `OneStore`), every entry
read and write of `HcpStores` goes through it; without one, `hcp_entries` as
before (every test in this crate). `entry`, `entries`, `entry_version` and
`entry_versions` return only what a Context Client may be disclosed (never an
`EntryAuthorRecord::Memory` version, the `model-inferred` write of a
non-person through `vta/memory`); the Management Client's paths use
`entry_managed` / `entries_managed` (`entry_ops::{get,revise,withdraw}_managed`,
the import's collision check), and its get marks a withheld entry in
`record.metadata.hiddenFromContextClients` (`entries::managed_entry_json`);
export never carries one. `HcpStores::check_entry_write` is called before the
audit row on every create, revise and import, so no source
(`NotPermittedCause::NoContextSource`, `permissionDenied`) and content with no
memory form (`malformedRequest`) never leave a success row behind.
`EntryAuthorRecord::Memory` and `NotPermittedCause::NoContextSource` are
additions to `#[non_exhaustive]` enums.

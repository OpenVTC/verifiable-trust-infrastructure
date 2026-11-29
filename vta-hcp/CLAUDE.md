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
| The check's order: proof, token, grant, tombstone, expiry, binding (client == sender == proven issuer), scope | `check::verify_grant` |
| A token-carrying request with no proof is refused (question 53) | `check::verify_grant` step 1 → `HcpError::ProofRequired` |
| Revoked, expired and unknown tokens answer `hcp:invalidToken`, `retryable: false` | `check::verify_grant` → `HcpError::InvalidToken`; `HcpError::refusal` takes the code from the answered task's generated `ERROR_CODES`, never a literal |
| Outside the grant answers `permissionDenied` with one fixed message (HCP 5.5) | `error::PERMISSION_DENIED_MESSAGE`; every message is a `&'static str` chosen in `error.rs` |
| A wrong-VID token answers `permissionDenied`, revealing nothing else, and is a security alert | `HcpError::WrongClient` → `HcpRefusal::security_alert`; `HcpEvent::denied` sets `security_alert`, and `events` logs it with `security_alert = true` |
| `scope-denied` and `invalid-token` are never sent on this wire | `error.rs` has no path to them; `tests::hcp_decision_20_*` holds every error against every task |
| Tokens: 256 bits, only SHA-256 stored, `Zeroizing`, redacting `Debug`, no `Display`/`Serialize` | `src/token.rs`; `store::HcpStores::insert_token` keys by hash; `EntryRecord::new` drops a create's `accessToken` |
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
| Governance answers only the enrolled admin DID, the same one a held request is put to | `ManagementAuthority::from_enrolled_admin`, given the resolved Management Client by `vta-service`'s `trust_tasks::hcp::management_authority` |
| Every change to a hold or a notice is a compare-and-set against the row read; a new hold is stored only if none exists, and withdrawn if another issuer took the thread meanwhile | `store::HcpStores::{insert_hold, replace_hold, replace_notice}`; `request::{first_submission, resubmission, issue, end}`; `notify::{attempted, end, notice_answered, expire_due}` |
| The person's approval is spent only by a grant that is issued: a failed issue puts the hold back to pending (and the spine puts the approval back); a consent read as spent while the hold is live is held, not ended | `request::issue` (claim the hold, then audit and store, undo the claim on failure); `request::resubmission` (`ConsentStatus::Expired` before `expires_at`); `vta-service`'s `trust_tasks::hcp::handle_grants_request` |
| The client is registered at approval, never from the request, its `issuer` VID the notice VID (question 52) | `request::record_decision`; `request::shown_client_name`, `request::operator` |
| The person is shown the six §5.1 effect kinds, each with a `summary` | `request::effects`, `request::EFFECT_KINDS` |
| Within the hour, the same grant and a new token, no second `grant.issued` | `request::request_grant` (`HoldState::Approved`) |
| A revoke takes effect at once and records one `grant.revoked`, best effort; a repeat or an expired grant succeeds quietly, an unknown one is `permissionDenied` | `revoke::revoke_grant` (tombstone first, `insert_if_absent`) |
| A notice goes only to a client holding an entry disclosed under the grant, at its registered VID | `revoke::holds_disclosed_entries`, `notify::plan_notice` |
| A notice ends once — acknowledged by the VID it went to, refused for good, or 24 hours unanswered — recording `revocation.notified` once | `notify::notice_answered` (sender checked), `notify::expire_due`, `notify::still_owed` (what the push engine asks before each attempt) |

## The contract other tasks build on

`HcpProvider` (`src/provider.rs`), `HcpCtx` (`src/ctx.rs`), `HcpError`
(`src/error.rs`), `VerifiedGrant` (`src/check.rs`), the stores and the
`events` module. A3 (`request`), A4 (`entries`, `query`, `refs`), A5
(`revoke`, `notify`) and A6 (`audit`, `disclosures`) are leaf modules that
implement provider methods with only those.

## The real provider, and where A4–A6 drop in

`VtaHcp` (`src/vta_provider.rs`) is the provider `vta-service` installs. Each
method calls its task module; a method whose task has not landed delegates to
`StubHcp` (`src/stub.rs`), keeping the stub's fixture behaviour exactly:

| Methods | Today | Replaced by |
|---|---|---|
| `request_grant`, `record_decision` | `request` (A3) | — |
| `revoke_grant`, `notice_answered` | `revoke`, `notify` (A5) | — |
| `query_entries`, `create_entry` | `StubHcp` | A4's `entries` |
| `read_audit`, `disclosures_summary` | `StubHcp` | A6's `audit`, `disclosures` |

To land a task: add its module, replace that method's one-line delegation in
`VtaHcp`, and leave `StubHcp` itself unchanged (its fixtures are the clients'
fakes, validated against the pinned schemas in `src/tests.rs`).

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
are in `src/request_tests.rs`, on the harness in `src/tests.rs`.

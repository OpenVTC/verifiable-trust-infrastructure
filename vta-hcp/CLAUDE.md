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

## The contract other tasks build on

`HcpProvider` (`src/provider.rs`), `HcpCtx` (`src/ctx.rs`), `HcpError`
(`src/error.rs`), `VerifiedGrant` (`src/check.rs`), the stores and the
`events` module. A3 (`request`), A4 (`entries`, `query`, `refs`), A5
(`revoke`, `notify`) and A6 (`audit`, `disclosures`) are leaf modules that
implement provider methods with only those. `StubHcp` (`src/stub.rs`)
answers every method from fixtures until they land; its fixtures are
validated against the pinned schemas in `src/tests.rs`.

## Tests

`cargo nextest run -p vta-hcp --locked` and `cargo test -p vta-hcp --doc`.
Test names carry the requirement (`hcp_6_2_2_…`, `vti_aud_003_…`); every
refusal test asserts the wire code, the typed error and the audit row.

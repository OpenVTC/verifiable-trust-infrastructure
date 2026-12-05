# CLAUDE.md — vti-common

## Purpose

`vti-common` is the **shared foundation crate** for the Verifiable Trust
Infrastructure (VTI) workspace. It provides types and implementations used
by both `vta-service` (VTA) and `vtc-service` (VTC).

## What belongs in vti-common

- **Store abstraction** — `Store`, `KeyspaceHandle` (enum dispatch to local
  fjall or vsock-proxied backends), `VsockStore`, encryption layer
- **Auth infrastructure** — JWT encoding/decoding, session management,
  auth extractors (axum `FromRequestParts` implementations)
- **ACL** — `AclEntry`, `Role`, CRUD operations, validation
- **Error types** — `AppError` enum used across all services
- **Config types** — `AuthConfig`, `LogConfig`, `StoreConfig`,
  `MessagingConfig`, `AuditConfig` (shared config shapes)
- **Backup transfer** (`backup_transfer`) — the node-neutral half of moving a
  backup bundle: the bundle store and its state machine, the `chunkedTrustTask`
  staging/serving/accepting and finalize checks, and the sweeper. Shared by the
  VTA (`vta-backup`) and the VTC for the `backup/*` family. What a bundle
  *contains* — serializing a node's state, applying one — stays with the node.
- **Task consent** (`task_consent`) — the node-neutral data layer of the DTTE
  ceremony: the payload and wire digests, pending requests, grants and their
  single-use consume. Shared by the VTA's policy gate (re-exported as
  `vta_policy::consent`) and the VTC's unrestricted-admin gate (VTI-APV-014).
  What a node gates on, who its approvers are and how it pushes a request stay
  with the node.
- **Trust Task push** (`trust_task_push`) — pushing a signed Trust Task to a
  peer over TSP > DIDComm > REST by what its DID document advertises: a durable
  record per push, one outbox attempt per transport, evidence-based settlement
  and escalation (VTI-TRN-030/-040/-041/-042). Every DIDComm/TSP attempt asks
  for a delivery receipt under its outbox key; a relayed attempt to a recipient
  not known to send receipts finishes `unconfirmable`, not escalated
  (VTI-TRN-042 as amended, VTI-TRN-060 – 064). The node lends its keyspace,
  outbox, resolver and messaging through a `PushContext`. What a node pushes,
  and when, stay with the node. `push_trust_task_until_answered` is the same
  engine for a document the recipient must answer (an HCP revocation notice):
  delivery evidence does not settle it; each settled attempt is followed by a
  fresh, re-signed document after `answer_backoff`, until the node's
  `PushReissuer::still_owed` turns false or the deadline passes.
  `PushReissuer::attempt_settled` hears each settled attempt's evidence
  (`AttemptEvidence`; a receipt on a relayed entry is `Receipt`), before the
  next is scheduled; a plain push is never reported.
  `PushReissuer::redact_settled` lets the node strip what it must not keep
  (an HCP access token) from a push's document as it settles, before the
  finished record is kept for its retention.
  **Resend on reconnect**: a TSP attempt at such a push that is handed off
  (`Sent`) with no evidence is sent again at once, on TSP, when its recipient
  sends this node a TSP frame at least `RESEND_AFTER_RECONNECT` (5 s) after it
  was queued — the first sign of a session newer than the one the copy may
  have been lost on (the recipient's own mediator session is not visible).
  Once per attempt (`resent_on_reconnect`), as a fresh re-signed document on
  the same thread inside the attempt's window, never extending the round; a
  DIDComm attempt is left to `replan_on_sighting`. Plain pushes are not
  resent: their document is unchanged across copies and their recipients have
  no per-thread tolerance for a second one, so they keep their window and
  escalation. The sweep keeps `TspReachability`'s watched set (recipients of
  such an unsettled TSP attempt; `watch` at queueing, `set_watched` each pass),
  and a TSP frame from one wakes `watched_seen`, which the VTA's sweep loop
  waits on beside its timer (woken passes at least 2 s apart).
  `unsettled_threads` lists the `threadId`s the engine still owns, so a node
  re-pushing a thread whose first push was never queued never doubles one.
  Such a push runs in **rounds** of `answer_backoff` (1, 2, 4 … minutes, at
  least `MIN_ANSWER_ROUND`): every attempt of a round, escalations included,
  fits inside it, and the next round starts when it ends, so a silent last
  transport never holds the schedule for the whole deadline (HCP 9.9).
- **Transport sightings** (`tsp_reach`) — which transport each peer last sent
  on, TSP (proven by unpack) or DIDComm (proven by authcrypt). *Fresh* (a TSP
  frame within 300 s) puts TSP first for any push to a peer advertising
  nothing; *last seen* (within 30 days) does so only for a push that repeats
  until answered, and puts TSP behind DIDComm when the peer spoke TSP before
  but DIDComm since. A DIDComm attempt moves to TSP when its recipient is seen
  on TSP after it was queued (`REPLAN_AFTER`). The sweep persists sightings in
  the push-records keyspace under a digest of the DID (`restore` at startup);
  freshness is never restored, so a plain push after a restart still waits for
  the device to re-announce. Bounded at `MAX_SIGHTINGS`.
- **Cryptographic primitives with no service-specific policy** — the HMAC
  pagination tokens, the audit-checkpoint signatures, and `slip10` (SLIP-0010
  Ed25519 derivation). See the note below on where the line falls.

## What does NOT belong here

- VTA-specific business logic (the key *hierarchy* — path allocation, context
  base paths, seed storage and rotation — plus DID operations and credentials).
  Note the distinction from `slip10`: the **algorithm** (seed + path → key) is a
  spec-frozen primitive and lives here; **which path means what**, who allocates
  it, and where the seed is stored are VTA policy and live in `vta-keys`. If you
  are adding something that needs to know what `m/26'/2'/…` *means*, it does not
  belong here.
- VTC-specific logic (community management)
- CLI commands
- TEE bootstrap code (KMS, mnemonic guard)
- Route handlers

## Feature flags

| Feature | Purpose |
|---------|---------|
| `encryption` | AES-256-GCM encryption for `KeyspaceHandle.with_encryption()` |
| `vsock-store` | `VsockStore` + `VsockKeyspaceHandle` (Linux only — requires `tokio-vsock`) |
| `host-session` | `host_session` — a host service identity's mediator session, its supervisor (self-resolution gate, jittered backoff, teardown) and the TSP/DIDComm Trust Task carriage, behind a `Responder` the service implements. Used by `vti-witness` and `vti-voting-service`. Implies `tsp`. |
| `policy` | `policy_engine` — the bounded regorus (Rego) engine: `CompiledPolicy<Id>`, `compile`, `evaluate` with the input-size cap and CPU-time budget. Shared by `vta-policy` and `vtc-service::policy` (#2577); each keeps its own input/verdict mapping on top. Change a bound here, once. |
| `tsp` | `relationship_store` — the durable TSP relationship store (`KeyspaceRelationshipKv` + `maintenance_loop`) shared by the VTA and VTC for Rev 3 §7.2.2 recovery. Pulls `affinidi-messaging-sdk`, so only the TSP-speaking services enable it. Also enables `trust_task_push::TspPushTransport` (`affinidi-tdk/tsp`, `vta-sdk/tsp`). |

## Key modules

```
src/
├── lib.rs              Module declarations
├── acl/mod.rs          ACL types, CRUD, validation
├── auth/
│   ├── extractor.rs    AuthClaims, AdminAuth, StepUpAuth
│   ├── jwt.rs          JWT encode/decode
│   ├── mod.rs          Re-exports
│   └── session.rs      Session state, cleanup
├── config.rs           Shared config types
├── error.rs            AppError enum + IntoResponse
└── store/
    ├── mod.rs          Store/KeyspaceHandle enums, LocalStore, LocalKeyspaceHandle
    ├── encryption.rs   AES-256-GCM encrypt/decrypt helpers
    └── vsock.rs        VsockStore, VsockKeyspaceHandle, file I/O (vsock-store feature)
```

## Store architecture

`Store` and `KeyspaceHandle` are **enums** that dispatch to either:
- `Local` — fjall embedded database (standard mode)
- `Vsock` — vsock-proxied store on the parent EC2 instance (enclave mode)

Both variants support `.with_encryption()` for transparent AES-256-GCM
encryption of values (keys remain plaintext for prefix scans).

See `docs/02-vta/feature-flags.md` for the `vsock-store` feature chain.

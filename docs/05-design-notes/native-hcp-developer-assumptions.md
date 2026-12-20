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

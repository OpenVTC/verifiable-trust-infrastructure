# Design note: post-quantum protection for the VTA and its DID document

Status: **Draft — for review**; implementation in progress (the order of work in §10 records what has landed)
Owner: Glenn Gore
Last updated: 2026-12-14
Prompted by: NSA *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956,
1–2 December 2026). The PDF refuses automated fetches, so the advisory's
content here comes from secondary write-ups (sources at the end); check any
quotation against the PDF before relying on it.

Normative sources: the VTI specification (`spec/04-identity-keys.md` key roles
and proof sets, VTI-KEY-010 – 013, 102 – 105, 116, 196; `spec/15-operational.md`
VTI-OPR-010 – 011), didwebvh 1.0, TSP Rev 3 §8, W3C *Quantum-Resistant
Cryptosuites v1.0* (experimental draft), RFC 10024. Where this note and the
specification disagree, the specification is right and this note is the
defect.

---

## 1. Summary

Two parts, one decision rule.

- **Part A — the VTA protecting itself**: its store, its secrets, its session
  tokens, its secret-bearing transfers, its outbound TLS and its TEE bootstrap.
  Hardened mode (an encrypted store) becomes the default, and every asymmetric
  primitive the VTA uses only for itself moves to a post-quantum or symmetric
  one.
- **Part B — the VTA's DID document**: publish post-quantum keys **beside** the
  classical ones in every key role that signs or agrees keys, sign with both,
  turn pre-rotation on by default, and have our own verifiers **require** the
  post-quantum proof whenever the signer publishes a post-quantum key.

**The decision rule (maintainer, 2026-12-05): use what works across the
specifications and standards we already speak, and upgrade as they evolve.**
That rule picks the *interoperable* post-quantum choice everywhere a second
party is involved — hybrid ML-KEM-768 + X25519 for key establishment, ML-DSA-44
for Data Integrity attestation, ML-DSA-65 where TSP mandates it — rather than
CNSA 2.0's ML-KEM-1024 / ML-DSA-87, which no specification we depend on defines
for DID documents or Data Integrity today. CNSA 2.0 is the upgrade path (§9),
and every format below is versioned so that upgrade is additive.

What adding post-quantum keys **does not** do on its own, and why most of
Part B is about something other than keys:

1. **A proof set is only as strong as what the verifier requires.** Today a
   proof under a cryptosuite the verifier does not evaluate is set aside
   (VTI-KEY-102), and nothing in production calls `require_suites`
   (`vta-sdk/src/trust_task_proof/proof_set.rs:120`). An adversary who can
   forge Ed25519 strips the ML-DSA proof and the artefact still verifies.
2. **The DID document's own history is signed with Ed25519.** didwebvh 1.0
   mandates `eddsa-jcs-2022` for log-entry proofs. An adversary who can forge
   the update key rewrites the document and replaces the ML-DSA key with their
   own. Pre-rotation is what stops that (§6.3).

### Decisions (maintainer, 2026-12-05)

| # | Question | Decision |
|---|---|---|
| D1 | Algorithm rule | What works across the specifications we speak; CNSA 2.0 as the upgrade path (§4, §9) |
| D2 | A peer with no post-quantum messaging key | **Prefer hybrid, allow classical.** Secrets ride sealed transfer v2, post-quantum end to end on any transport (§6.4) |
| D3 | Existing plain (unencrypted) installs | **Auto-migrate on upgrade**, crash-safe and resumable (§5.1) |
| D4 | DID document timing | **Pull the key-roles plan forward**: post-quantum keys land with the role-based layout, not as an interim on the one-key DID (§6.1, §10) |
| D5 | Store keys readable on disk | **Hide them in this work**, so the store format changes once (§5.1.1) |
| D6 | An operator switch to drop the operational ML-DSA proof | **No.** Under §6.2 a verifier that sees the published key requires its proof, so a VTA that stopped signing would have its own artefacts refused; dropping the proof means retiring the key, a DID update |
| D7 | Existing installs on the `plaintext` seed backend | **Move the seed automatically** to a protected backend that unlocks without a human, during the upgrade (§5.1) |
| D8 | A VTA with no protected seed backend available | **Refuse to boot, now.** The line in the sand: a VTA is always encrypted, with its seed in a protected backend. No plain mode, no later grace release (§5.1) |
| D9 | Key hiding's operating constraints | Secure, private, fast: **no KMS or secret-store call per store access**; keys derived once at boot and held in memory (§5.1.1) |
| D10 | TEE VTAs | **Deferred (2026-12-05).** §5.1.2 and §5.6 stay as researched; nothing in them is scheduled. Non-TEE work must not regress TEE: the store-layer changes keep the vsock backend compiling and its tests passing, and nothing assumes a TEE VTA has migrated |

## 2. Threat model

The adversary of interest is AQ from `key-roles.md` §1.1: everything A1 – A7
can do, plus Shor's algorithm. It forges any Ed25519 / ECDSA / RSA signature
and recovers any X25519 / ECDH / RSA private key **at the time it holds a
cryptographically relevant quantum computer**. It cannot invert a hash, and
Grover leaves AES-256 and SHA-256 / SHA-384 with ample margin.

Two consequences decide the ordering of the work:

- **Confidentiality fails retroactively** (harvest now, decrypt later). Any
  ciphertext recorded today under a classical key exchange is read later. These
  items come first.
- **Authenticity fails only prospectively.** A signature must be unforgeable
  when it is *checked*, so a classical signature is safe until the day AQ
  exists — except where a signature is relied on for years (DID log entries,
  recovery commitments, long-lived credentials, audit checkpoints) or where a
  forgery replaces a key (the DID document itself).

## 3. Where the VTA stands today

Verified against `origin/main` at `ce8609579`.

| Mechanism | Today | Exposed to AQ? |
|---|---|---|
| Store at rest (hardened mode) | AES-256-GCM `VAE1`, AAD = keyspace ‖ key (`vti-common/src/store/encryption.rs`); **off by default** (`vta-config/src/lib.rs:1696`) | No (symmetric) — but off |
| Storage key | HKDF-SHA256(seed, salt, `vta-storage-key/v1`) (`vta-service/src/hardened_bootstrap.rs:108-121`); TEE: HKDF-SHA256, `aes-256-gcm-storage` (`vta-tee/src/kms_bootstrap.rs:486`) | No |
| Imported keys, retired seeds | HKDF-SHA256 → AES-256-GCM (`vta-keys/src/imported.rs`, `seeds.rs`) | No |
| Seed file (`encrypted_file`) | Argon2id / systemd-creds / TPM → AES-256-GCM (`vti-secrets/src/seed_store/`) | No |
| Backups | Argon2id (64 MiB, t=3, p=4) → AES-256-GCM (`vta-backup/src/ops/mod.rs`) | No |
| Session JWTs | **Ed25519** (`vti-common/src/auth/jwt.rs:110`); only the VTA verifies them | **Yes** (forgery) |
| Refresh tokens, idempotency, fingerprints | SHA-256 | No |
| Audit chain, integrity manifest | SHA-256, HMAC-SHA256 (`vti-common/src/audit/envelope.rs:41`, `integrity/mod.rs:92`) | No |
| Audit checkpoints | **Ed25519**, the VTA's DID authentication key | **Yes** (long-lived) |
| Sealed transfer (seeds, admin credentials) | HPKE **DHKEM(X25519)**/HKDF-SHA256/ChaCha20-Poly1305 (`vta-sdk/src/sealed_transfer/hpke.rs:40`), Ed25519 producer assertion | **Yes — harvest** |
| Key-import wrapping, legacy path | **X25519** ECDH → HKDF → AES-256-GCM (`vta-keys/src/wrapping.rs:184`) | **Yes — harvest** |
| TEE seed release from KMS | **RSA-2048** OAEP recipient (`vta-tee/src/kms_bootstrap.rs:524,543`); local envelope AES-256-GCM with **no AAD** (`:789`) | **Yes — harvest** |
| Outbound TLS | rustls 0.23 + aws-lc-rs; X25519MLKEM768 present but first only via the AWS SDK's `prefer-post-quantum`; TLS 1.2 enabled (`Cargo.toml:896`) | Partly |
| Inbound TLS | terminated by the deployment's proxy | Deployment |
| DIDComm | ECDH-1PU / ECDH-ES over **X25519** | **Yes — harvest** |
| TSP | HPKE DHKEM(X25519); `affinidi-tsp`'s `pq` feature (MLKEM768-X25519, ML-DSA-65) not enabled | **Yes — harvest** |
| VTA DID document | Ed25519 + X25519 only (`vta-service/src/operations/did_webvh/document.rs:608`); pre-rotation off by default (`did_webvh/mod.rs:705`) | **Yes** |

Two specification findings come out of this table:

- **VTI-OPR-010** (secret material MUST be encrypted at rest) is not met by a
  plain VTA: its JWT signing key sits in config or the environment in clear,
  and its store values are plaintext. It is not in Appendix F. Making hardened
  mode the default (§5.1) closes it for new installs; existing plain installs
  are a divergence to register until migrated.
- **VTI-OPR-011** (the protecting material must not be obtainable with the
  protected data) is not met by hardened mode over the `plaintext` seed
  backend, where the seed the storage key is derived from sits beside the store.

## 4. Algorithm choices

Chosen by §1's rule. "Upgrade" names where CNSA 2.0 would take it later.

| Use | Choice | Why this one | Upgrade |
|---|---|---|---|
| Encryption at rest | AES-256-GCM | Unchanged; quantum-safe | — |
| KDF / MAC in **new** formats | HKDF-SHA384, HMAC-SHA384 | Free when a format is new; CNSA 2.0 | — |
| KDF / MAC / hash in **existing** formats | unchanged (SHA-256) | Quantum-safe; changing them is a migration for compliance, not security | SHA-384 under `v2` labels |
| Session tokens | **HS384** (RFC 7518) | Only the VTA verifies its own tokens, so a MAC suffices; standard JOSE; faster than today | — |
| Key establishment, everywhere we choose | **HPKE KEM `0x647a` MLKEM768-X25519** (draft-ietf-hpke-pq), HKDF-SHA256, ChaCha20-Poly1305 | The exact suite TSP Rev 3 §8.2.1 uses, so one hybrid KEM across sealed transfer and messaging; `hpke` 0.15 (`hpke::kem::XWing`) already in the tree; hybrid keeps X25519 as a hedge against an ML-KEM implementation flaw | ML-KEM-1024 (`hpke` has `MlKem1024`) under a new info string |
| TLS key exchange | **X25519MLKEM768** (RFC 10024), TLS 1.3 | The hybrid the public internet and AWS endpoints negotiate; pure ML-KEM-1024 would cut the VTA off from most servers | SecP384r1MLKEM1024 / ML-KEM-1024 per the CNSA 2.0 TLS profile |
| Attestation signatures (DID, Data Integrity) | **Ed25519 + ML-DSA-44**, `mldsa44-jcs-2024` | What the VTI spec's examples and Appendix F name, what the W3C draft and the CCG suite both define, what `affinidi-data-integrity` 0.10 implements and `vtc-host` already publishes | ML-DSA-65 `mldsa65-jcs-2024`; ML-DSA-87 once a suite exists |
| Operational signatures (Trust Task proofs, checkpoints, TSP) | **Ed25519 + ML-DSA-65**, `mldsa65-jcs-2024` | TSP Rev 3 §8.1 mandates ML-DSA-65 for a VID's signatures, and the W3C draft defines `mldsa65-jcs-2024`, so one key serves both | ML-DSA-87 |
| Messaging key agreement | **X25519 + MLKEM768-X25519** | TSP Rev 3 §8.2.1; DIDComm has no post-quantum profile | ML-KEM-1024 hybrid |
| DID log (update key) | Ed25519 `eddsa-jcs-2022` + pre-rotation | didwebvh 1.0 mandates it; pre-rotation's hash commitment is what makes it hold against AQ (§6.3) | a post-quantum log proof when the method allows one |
| TEE KMS recipient | RSA-2048 (AWS fixes it) | No choice today; mitigated (§5.6) | whatever AWS KMS offers |

Not chosen, and why:

- **ML-DSA-87 / ML-KEM-1024 everywhere (pure CNSA 2.0).** No Data Integrity
  suite and no multicodec for ML-DSA-87; the W3C draft caps ML-DSA at
  category 2 suites (44, 65). A DID document key nobody else can verify, or a
  TLS group few servers accept, protects nothing.
- **Pure ML-KEM without X25519.** NSA does not require hybrid, but every
  specification we speak defines the hybrid, and the hybrid costs ~32 bytes and
  one X25519 operation over pure ML-KEM-768.
- **SLH-DSA / LMS / XMSS.** Right for a long-lived recovery key
  (`key-roles.md` §12.7) and for firmware signing; not for routine signing.
- **ML-DSA for session tokens.** A 4.6 KB (ML-DSA-87) or 3.3 KB (ML-DSA-65)
  signature in every bearer token pushes headers past common 8 KB proxy limits,
  and buys nothing when the signer is the only verifier.

## 5. Part A — the VTA protecting itself

### 5.1 Hardened mode by default

- **The store decides, not the config.** Whether a store is encrypted is
  recorded in the store (a format marker in the `bootstrap` keyspace, with the
  storage-key salt beside it), not inferred from `[hardened] enabled`. A config
  flag that disagreed with the bytes on disk would make a restart read
  plaintext as ciphertext or the reverse; a marker cannot disagree. New
  installs are created encrypted; the wizard no longer asks. **A VTA is
  always encrypted (D8)**: `[hardened] enabled = false` is refused with an
  error naming this note, in every profile. The `plaintext` seed backend
  stays only as a test fixture (`#[cfg(test)]` / the test-support crate), not
  as a configurable backend; dev setups use the keyring or an `encrypted_file`.
  Tests that open stores get a fixture storage key, not a plain mode.
- **Existing plain installs migrate automatically on upgrade (D3).** Every
  hardened boot runs the migration (`vta_support::store_format::migrate`)
  before anything reads an encrypted keyspace or the server accepts a
  request. As built (step 2b-i):
  1. each keyspace but `bootstrap` is scanned in pages; a plaintext row or a
     `VAE1` row is rewritten at its tokenised key as `VAE2` **and its
     clear-key row deleted in the same fjall batch**, so no row is ever in
     two forms and a process killed at any line leaves a store the next boot
     finishes (R2.1) — no per-keyspace progress record is needed, and a
     `VAE2` row is skipped, so a later boot costs one scan and no writes;
  2. the moves are made durable, then the format marker
     (`bootstrap` `store:format` = `hidden/v1`) is written and made durable;
  3. key hiding is turned on for the store (`Store::enable_key_hiding`).
  **No snapshot is taken** (a change from the first draft): the per-row
  batch makes the migration itself crash-safe, and a snapshot's only other
  use, rolling back to an older binary, is a backup's job — the boot log
  says the conversion is one-way. **No `/health` `migrating` state**
  either: the migration runs before the server listens, so there is no
  window in which `/health` could answer. Every other path that opens the
  store with its key (CLI commands, restore, unseal, setup) calls
  `store_format::apply`, which turns hiding on exactly when the marker is
  there — **the store decides, not the config**. A new install writes the
  marker at setup, so no key is ever written in clear. A restore applies the
  marker first and restores into the hidden form; a row an older restore
  wrote in an older form is moved by the next boot. One-off cost: a rewrite
  of every key and value.
- **Hardened over the `plaintext` seed backend** (VTI-OPR-011): the storage
  key derives from the seed, so the combination is encryption with the key
  taped to the door. New installs refuse it outright (D8). An existing
  install on that backend has **its seed moved automatically (D7)**, as the
  first step of the upgrade migration, to the first backend that is present
  and unlocks unattended:
  1. `encrypted_file` sealed to the **TPM** (PCR policy as `tpm.rs` already
     does), where a TPM 2.0 is present;
  2. `encrypted_file` under **systemd-creds**, where the VTA runs as a systemd
     unit (host key, TPM-bound where available);
  3. the **platform keyring**, where a non-interactive one exists (macOS
     Keychain for the service user; Secret Service only if it is unlocked
     without a login).
  Never a passphrase-protected file: a headless server has nobody to type it,
  and a VTA that cannot start is worse than one that warns. The move is
  crash-safe in this order: write the seed to the new backend; read it back
  and compare in constant time; record the new backend in the config (written
  atomically, old config kept as `.bak`); only then overwrite and delete the
  plaintext seed file. A process killed at any step either still boots from
  the plaintext file or already boots from the new backend. Where **no**
  unattended backend exists (typically a plain container with no TPM and no
  systemd), **the VTA refuses to boot (D8)** and names the backends the
  operator can configure — for a container, the cloud secret manager or
  Kubernetes backend. Keyring, cloud secret managers, `encrypted_file`
  (Argon2id / systemd-creds / TPM) and `kms_tee` are all acceptable.
- The `bootstrap` keyspace stays plaintext by design (it holds what is needed
  to derive the storage key); it gains nothing secret from this work.
- The JWT signing key moves into the encrypted `KEYS` keyspace in every
  non-TEE mode, as hardened mode already does (`hardened:jwt_key`); the
  `[auth] jwt_signing_key` / `VTA_AUTH_JWT_SIGNING_KEY` path stays only as an
  explicit import.

### 5.1.1 Hiding store keys (D5)

`VAE1` encrypts values; keys are written in clear and only bound as AAD, so
`acl:did:key:z6Mk…`, `session:…` and every DID the VTA knows are readable by
whoever can read the disk — and, on a TEE VTA, by the untrusted parent
(§5.1.2). This work hides them, in the same migration as §5.1, so the on-disk
format changes once.

#### What the survey found (2026-12-05)

Scope: the crates whose store the VTA opens (`vta-*`, `vti-common`,
`vti-passkey`, `vti-trust-task-server`; not `vti-rooms`' storage, which the
VTA does not build). 54 keyspaces (`vta-keyspaces`), 206 scan sites in
non-test code (142 `prefix_iter_raw`, 43 `prefix_keys`, 19 `scan_pager`, 2
`scan_raw`; no VTA `range_from_raw`), 110 in tests.

| Class of scan site | Count |
|---|---|
| prefix ends on a `:` boundary | 148 |
| prefix ends on another separator (`\0`, `/`, a binary facet byte), a whole key, or inside a DID | 36 |
| relies on key **order** (audit chain, versions, change feeds, outbox cutoff, expiry sweeps, `newest_first`) | 17 |
| whole keyspace (backup, restore, TSP relationship CLI) | 5 |

And four findings that rule out the simple schemes:

1. **~50 sites read ids back out of the keys a scan returns** (`strip_prefix`,
   `split`): sessions, persona, app state, webvh keys, log authority,
   calendar connectors, room custody, outbox, vault index, PCS, restore, HCP,
   accepted ids, and the TSP SDK's own `decode_rel_key`. Any one-way token
   breaks all of them unless the store can give the logical key back.
2. **Separators are not uniform**: `:`, `\0` (calendar, notifications,
   collection, HCP `hold:`/`version:`, vault `idx:`), `/` (room groups), `|`,
   and binary keys owned by `affinidi-messaging-sdk` (`tsp-rel/v1/…`). DIDs
   sit inside keys undelimited (`acl:{did}`) and contain `:` themselves.
3. **Order segments are not uniform**: zero-padded decimals, microseconds,
   RFC 3339 timestamps (which contain `:`), an order segment after a `\0`, and
   a whole record key after the order segment (expiry indexes). The audit
   chain's tie-break inside one second is the UUID's order.
4. **Four listings promise logical order on the wire** or compare plaintext
   against a resume point (`keys/list/0.2` by key id, credentials by storage
   key, vault and key-record paging, HCP audit read).

#### The scheme: declared layouts, tokenised segments, logical keys in the envelope

The leaning (C) survives, with one addition that resolves finding 1: **the
logical key travels inside the encrypted value**, and the store returns it.

- **Layouts are declared per key family**, in one table per keyspace next to
  the keyspace registry (`vta-keyspaces`): a literal head (`acl:`, `log:`,
  `tsp-rel/v1/`), then segments, each with its separator (`:`, `\0`, `/`,
  `|`, or *rest-of-key*) and a kind:
  - **hidden** — replaced by a 16-byte token,
    `HMAC-SHA384(k_idx, keyspace ‖ family ‖ tokens-so-far ‖ segment)`,
    truncated; chaining through the previous tokens means equal segments under
    different parents do not collide or link;
  - **order** — kept as plaintext sort bytes (zero-padded numbers,
    timestamps, the audit UUID tie-break), so order-dependent scans work
    unchanged;
  - **literal** — a fixed tag (`log`, `refresh`), kept.
  A DID is always declared *rest-of-key* or ends at its family's separator, so
  it is one hidden segment, never split at its own colons.
- **Undeclared means fully hidden.** A key matching no layout is one token over
  the whole key: exact gets work, scans do not. A census test fails on any key
  family a crate writes that has no layout, so a new family cannot silently
  lose its scans or leak its key.
- **Writes** take the logical key, tokenise it by its layout, and store
  `VAE2 = nonce ‖ AES-256-GCM(len ‖ logical key ‖ value)` with AAD =
  `keyspace ‖ token key`. Moving a value to another token fails to open.
- **Reads** return the logical key from the envelope, so every one of the ~50
  decoding sites, backup export, `ENVIRONMENT_BOUND_ROWS`, the HCP
  `erased_ids` and the integrity manifest's `compute_state` see the keys they
  see today. **The store API does not change for callers**; the work is in
  the store layer and the layout tables.
- **Prefix and range arguments are tokenised by the same layout.** A prefix
  must end on a declared segment boundary; the store refuses one that ends
  mid-segment (a typed error, caught by tests). Of the 36 non-`:` sites, all
  but one end on a declared separator; the exception,
  `operations/dids/mod.rs:737` scanning `key:did:key:` (by DID method), is
  rewritten to scan `key:` and filter on the logical key.
- **The four wire-ordered listings** sort by the logical key in memory over
  their (bounded, per-context) result sets, rather than promising token order;
  each gets a bound check and a test. If one proves unbounded, it gets an
  encrypted order index of its own.
- **Binary relationship keys** (owned by the messaging SDK): the layout keeps
  `tsp-rel/v1/` and the facet byte literal and hides the rest as one segment;
  the SDK's decode still works because it reads the logical key.

What remains visible on disk, by design, and written into each layout table:
keyspace names; literal tags; key-family shapes (segment counts); equality of
hidden segments under the same parent within a keyspace; and the order
segments — timestamps, version numbers, sequence numbers and audit UUIDs.
None of those is a DID, a context id, a key id or a session id.

#### Performance (D9)

- **No KMS or secret-store call per store access.** The storage key and
  `k_idx = HKDF-SHA384(storage key, "vti-store-key-index/v1")` are derived once
  at boot (one KMS call in TEE, one seed read otherwise) and held for the
  process lifetime in `Zeroizing` memory, never logged, never in a `Debug`
  (the secret-`Debug` census applies).
- **Per operation**: one HMAC-SHA384 per hidden segment (~0.4 µs) on writes,
  exact gets and scan prefixes; the AES-256-GCM on values is already paid. A
  three-segment lookup adds ~1.3 µs against store I/O of tens of µs. No token
  cache — a plaintext ↔ token map in memory is itself a leak surface — unless
  profiling demands one.
- **Key-only scans get dearer.** `prefix_keys` today reads keys alone; under
  this scheme the logical key is in the value, so it must read and decrypt
  values (~0.1 – 2 µs each). Two hot paths do exactly this and are changed
  first, on their own merits:
  - `count_pending_challenges` scans every `session:` row on each
    **unauthenticated** `/auth/challenge` — an amplification a stranger can
    drive. It becomes a counter row maintained beside the challenges.
  - the notifications inbound counters (`prefix_keys` per notify/relay) were
    surveyed and need no change: they scan bounded per-originator and
    per-deliverer prefixes, not the keyspace.
- Tokens are 16 bytes, so multi-segment keys grow modestly (e.g.
  `app:{ctx}:{ns}:{key}` → ~52 bytes); fjall's block and bloom-filter sizes
  are unaffected in practice.

#### Rules

- Tokens are per keyspace and per family (both in the HMAC input), so the same
  DID is not linkable across keyspaces or families from tokens alone.
- `k_idx` is its own key, never the value key. Rotating it re-tokenises, using
  the same migration machinery (§5.1). The storage key itself does not change
  in this migration (§5.1.2).
- Backups export logical keys inside their own encryption; restore
  re-tokenises under the target's `k_idx`, so backups stay portable between
  VTAs (`backup-restore-portability.md`).
- The audit chain keeps its order and its tie-break because the timestamp and
  UUID are order segments; no re-chaining.

#### Prerequisites, before the migration PR

1. Counter rows for the two hot-path counts above.
2. `operations/dids/mod.rs:737` scans by `key:` and filters.
3. The four wire-ordered listings sort by logical key.
4. Layout tables for all 54 keyspaces, the store-layer tokeniser, `VAE2`, and
   the census test — landing first in a mode that writes `VAE2` and reads both,
   so the migration is then a rewrite, not a format introduction.

### 5.1.2 The migration on TEE VTAs — deferred (D10)

Researched 2026-12-05 against `vti-common/src/store/vsock.rs`,
`deploy/nitro/enclave-proxy/` and `vti-common/src/integrity/`.

- **Key hiding matters most here.** The enclave's store lives on the
  *untrusted* parent: a plain fjall database on its EBS volume
  (`enclave-proxy/src/storage.rs`). Values arrive already `VAE1`-encrypted, but
  **keys and keyspace names cross vsock in clear**, so today the parent reads
  every DID, ACL entry and session id the enclave stores. Tokenised keys close
  that. Keyspace names stay readable (the parent maps them 1:1 to its own).
- **What the parent must still read**: the `bootstrap` keyspace (KMS
  ciphertexts, JWT fingerprint, integrity manifest — read before any storage
  key exists) and `bootstrap`/`tee:did_log`, which the proxy writes out as
  `did.jsonl`. Both stay plaintext and are excluded from tokenising, as
  `bootstrap` is from encryption today; neither holds a secret.
- **The rewrite is one pass.** The value AAD binds the key, so tokenising a key
  forces re-encrypting its value anyway: re-encryption and key hiding are the
  same rewrite. It goes through `OP_APPLY_BATCH` (one keyspace per batch,
  bounded under the 16 MiB frame), never through the ACL or counter
  chokepoints, which would reseal and CAS DynamoDB once per record.
- **The integrity manifest must not move.** `compute_state` hashes literal keys
  and scans literal prefixes (`acl:`, `path_counter:`, `ctx_counter`);
  tokenised keys would empty those scans and the next boot would refuse the
  store as "replayed to an inconsistent snapshot". So `compute_state` resolves
  through the key schema and hashes **logical** keys and decrypted values; the
  covered digest is then identical before and after, the manifest version and
  the DynamoDB counter do not advance, and **the pre-migration snapshot stays a
  valid rollback target**. Any design that reseals during migration would make
  restoring the snapshot look exactly like the rollback the anchor exists to
  refuse.
- **The storage key does not change in this migration.** A new storage key or
  KDF would change the manifest's MAC key and force a reseal; that is a
  separate, later step (§9).
- **Migration runs before the server serves**, after KMS bootstrap and any
  pending restore, in `vta-enclave`'s boot sequence; no ACL or counter
  mutation can interleave.
- **Snapshot**: there is no checkpoint opcode. Add `OP_CHECKPOINT` to the vsock
  protocol (capability-negotiated via `OP_HELLO`): the parent takes a fjall
  checkpoint after `OP_PERSIST`. The parent controls that copy, which is no
  weaker than today — it already holds the live store — and the anchor still
  refuses any copy older than the counter.
- **Disk headroom**: nothing checks free space today, on either side, and a
  full rewrite roughly doubles LSM usage until compaction (more with a
  checkpoint). Add a free-space report to the parent (in `OP_HELLO` or a new
  op) and refuse to start the migration below ~2.5× the store's size, with an
  error naming the volume; document EBS sizing in `deploy/nitro/README.md`.
  The same check applies to non-TEE stores via `statvfs`.

### 5.2 Session tokens: Ed25519 → HS384

`JwtKeys` (`vti-common/src/auth/jwt.rs`) builds both halves from the VTA's own
secret, and no public half is published anywhere (no JWKS, no DID method), so
the VTA is the only verifier. HS384 with a 48-byte random key:

- verification pins `Algorithm::HS384` — never accepts `alg` from the token,
  never `none` (the workspace's JWT rule);
- the key lives in the encrypted `KEYS` keyspace (§5.1), or in the KMS envelope
  under TEE;
- the TEE JWT-key fingerprint (`vta-tee/src/kms_bootstrap.rs`) is over the new
  key, under a new label;
- cut-over: the VTA accepts EdDSA tokens it issued until their expiry (access
  tokens are short; refresh tokens are stored hashes and re-issued) and issues
  only HS384. **Audience isolation is unchanged**: the VTC keeps its own key
  and audience.

This must be checked against `spec/06-sessions-auth.md` before it is built; the
specification names no token algorithm today.

### 5.3 Sealed transfer v2

`SealedPayloadV1`'s invariants (CLAUDE.md) hold: the suite is not negotiable
and a new suite is a new protocol, not a parameter. So:

- **New info string `vta-sealed-transfer/v2`**, suite KEM `0x647a`
  (MLKEM768-X25519) / HKDF-SHA256 / ChaCha20-Poly1305 — byte-for-byte the TSP
  Rev 3 PQ suite, so one implementation (`hpke::kem::XWing`) serves both.
  Encapsulated key 1120 bytes, recipient public key 1216 bytes.
- **The recipient is not a `did:key` any more.** A `did:key` over a 1216-byte
  key is ~1.7 KB, over the 1,000-byte DID length resolvers enforce. The
  consumer sends its v2 encapsulation key in the request that asks for the
  bundle, bound to its Ed25519 `client_did` by a signature over both. The
  "default to DIDs for public keys" rule (CLAUDE.md) gets a recorded exception
  for KEM keys too large for a DID; the binding DID is still a DID.
- **Producer assertion**: `DidSigned` becomes a proof set over the
  producer's operational keys (Ed25519 + ML-DSA-65, §6) with a new domain tag
  `vta-sealed-transfer/v2\0`; `Attested` is unchanged (Nitro attestation is
  ES384/SHA-384).
- v1 stays openable; producers emit v2 when the consumer supplied a v2 key.
  Our own tools (`pnm`, `cnm`, enclave bootstrap) always supply one, and the
  consumer refuses a v1 bundle when it asked for v2 — otherwise a relay
  downgrades.

**v3 (ML-KEM-1024).** For a recipient whose only KEM is ML-KEM-1024, a third
suite that uses the CNSA 2.0 parameter sets throughout: info
`vta-sealed-transfer/v3`, KEM `0x0042` (pure ML-KEM-1024, draft-ietf-hpke-pq)
/ HKDF-SHA384 (`0x0002`) / AES-256-GCM (`0x0002`).
Encapsulated key and recipient public key are both 1568 bytes; the key rides
in the request as v2's does, bound under
`vta-sealed-transfer/v3/kem-key-binding\0`, and a consumer derives it from
its Ed25519 seed under its own tag (`derive_mlkem1024_keypair`). The request's
version names the suite — a key is never placed by its length — and
`open_bundle_v3` refuses every other version. A producer can refuse older
suites outright: `[crypto] min_sealed_transfer_version = 2` makes
`seal_payload_to` refuse a v1 recipient instead of sealing to it, on the
daemon and in the offline `vta bootstrap` commands alike. `3` is accepted
with a boot warning listing what it refuses
([security model](../01-concepts/security-model.md)). The Trust Tasks that carry a v3 key are `provision/integration/0.5`
and `vta/attestation/mnemonic-export/1.3` (the consumer's `mlKem1024Key`),
`keys/import-wrapping-key/0.3` and `vtc/storage/credentials/recipient/0.4`
(the custodian's or community's). Requests stay v2 by default; v3 is opt-in
(`--suite v3`, `ProvisionRequestBuilder::sealed_transfer_v3`), while a
producer given both keys seals v3. No DID publishes an ML-KEM-1024
key-agreement key for sealing yet, so `external/credentials/issue` stays
X-Wing at best.

### 5.4 Key import

Remove the legacy X25519 wrapping path (`vta-keys/src/wrapping.rs`); the
sealed-transfer path becomes the only one and inherits v2.

### 5.5 Outbound TLS

- Set the key-exchange groups explicitly instead of inheriting them from the
  AWS SDK's feature unification: X25519MLKEM768 first, then X25519 (for
  third-party servers that have not moved), in one shared client config
  (`vta_sdk::http`).
- *Done (#3057, #3061):* the process-default provider pins X25519MLKEM768
  first, and the workspace declares rustls's `prefer-post-quantum`, so the AWS
  SDK (which builds its own `aws_lc_rs::default_provider()`) prefers it too.
- *Deferred:* the strict profile below. The AWS SDK accepts a custom provider
  only behind the `aws_sdk_unstable` cfg; TLS 1.3 already stops an active
  downgrade against a server that offers the hybrid, so what strict mode adds
  is refusing a classical-only secret store. Revisit when the SDK stabilises
  the hook.
- **Require** a post-quantum group and TLS 1.3 on the VTA's own secret links —
  KMS, cloud secret managers, Vault — via a second, strict profile; a
  handshake that negotiates a classical group there fails closed with a typed
  error naming the endpoint.
- Inbound: document the reverse-proxy settings (TLS 1.3, X25519MLKEM768 first)
  in the deployment guides; the VTA does not terminate TLS.

### 5.6 TEE bootstrap — deferred (D10)

Researched 2026-12-05 (sources at the end).

- **The RSA-2048 KMS recipient cannot be changed.** AWS documents
  `RSAES_OAEP_SHA_256` as "the only valid value" of `RecipientInfo`'s
  `KeyEncryptionAlgorithm`, and no post-quantum recipient is announced. KMS
  does now offer ML-KEM keys with `Encapsulate` / `Decapsulate`, and ML-DSA
  signing keys, but those are KMS-held keys, not a recipient option, and
  their results return over the same TLS session — no gain over the RSA path.
- **What protects the RSA layer is the TLS session around it**, and that holds:
  - AWS states that KMS sessions are "established logically between AWS KMS
    and the enclave itself, and all session traffic is protected from the
    parent instance"; the parent's CONNECT proxy
    (`deploy/nitro/enclave-proxy/src/channels.rs`) is a TCP passthrough, so
    TLS terminates inside the enclave.
  - KMS negotiates hybrid X25519MLKEM768 on every endpoint (FIPS included)
    when the client offers it. Our KMS client is the AWS SDK over rustls with
    the aws-lc-rs provider, which offers X25519MLKEM768 — first only when
    rustls's `prefer-post-quantum` feature survives feature unification.
  - So a recording made on the parent holds RSA inside hybrid post-quantum
    TLS: an adversary must break ML-KEM-768 *and* X25519 before RSA is even
    exposed. The RSA layer remains classical past AWS's TLS termination,
    inside AWS — accepted, and tracked with AWS.
- **Make that an enforced property, not an inherited one:**
  - build the enclave's AWS SDK HTTP client explicitly with the strict
    profile of §5.5 (X25519MLKEM768 only, TLS 1.3), rather than the SDK's
    default connector;
  - document a CloudTrail / CloudWatch alarm on KMS and DynamoDB calls from
    the VTA's role whose `tlsDetails.keyExchange` is not `X25519MLKEM768`, as
    AWS's own PQ-TLS page describes — the operator's independent check.
- **Defect to confirm on a live enclave (found during this research, not a
  post-quantum issue):** `deploy/nitro/enclave-entrypoint.sh:125-130` sets
  `HTTPS_PROXY` so that KMS traffic reaches the parent's CONNECT proxy, but
  the AWS SDK's default connector (`aws-smithy-http-client` 1.5.2,
  `default_connector`) builds its client with no proxy configuration and does
  not read `HTTPS_PROXY`. Either KMS is reached some other way not in this
  repository, or the locked SDK versions cannot reach KMS from the enclave.
  The explicit client above fixes it either way (it sets the proxy), but it
  should be confirmed and, if real, fixed on its own first.
- **The recipient's content encryption.** Trail of Bits (2026-08) notes the
  content inside `CiphertextForRecipient` is unauthenticated AES-CBC; our CMS
  unwrap handles CBC (`kms_bootstrap.rs` CMS path). The RSA key is fresh per
  boot and the result is consumed in-enclave, so there is no reusable
  padding oracle, but the unwrap must keep failing uniformly (one error, no
  timing split between padding and later failures) — add a test.
- Bind the local KMS envelope (`aes_gcm_encrypt`, `kms_bootstrap.rs:789`) to
  its role with AAD (`seed` / `jwt_key` / `data_key` plus a version), as `VAE1`
  does — independent of quantum, a swapped ciphertext should not decrypt.
- Unify the TEE storage-key HKDF with hardened mode's (one function, distinct
  labels kept for compatibility).
- **KMS is called at boot only** (and on an operator's restore): the data-key
  `Decrypt` / `GenerateDataKey` and the anchor writer credentials. No
  request path calls KMS, which D9 keeps true.
- **Zeroization gaps** (D9 requires keys held only in `Zeroizing` memory): the
  storage key is copied as a plain `[u8; 32]` in `vta-enclave/src/main.rs`
  (~`:334-341`) and into `AppState.storage_encryption_key`
  (`vta-service/src/server.rs` ~`:383`); the JWT key is placed in
  `config.auth.jwt_signing_key` as a base64 `String`; the seed is cloned into
  `KmsTeeSeedStore` as a `Vec<u8>`. Each becomes `Zeroizing` (or a
  `SecretBox`), and the secret-`Debug` census gains them.

### 5.7 Hashes in existing formats

Audit chain, integrity manifest, idempotency, fingerprints stay SHA-256 in this
work: quantum-safe, and each move is a chain or format migration. New formats
in this note use SHA-384. A SHA-384 `v2` of each is on the upgrade path (§9).

### 5.8 Narrowing access to key material and sensitive data

Post-quantum algorithms protect secrets from a future adversary; this section
reduces how many code paths can reach them today. Measured on `origin/main`
2026-12-05, non-TEE build:

| Secret | Reach today |
|---|---|
| Master seed | read "on every key-touching request" (`vti-secrets/src/seed_store/mod.rs:96`), cached by TTL, then loaded, derived from and dropped per signature; **64 raw access sites in 26 files** allowed by `vta-service/tests/it/key_custody_census.rs`; `AppState.seed_store` referenced from 67 `vta-service` files |
| Storage key | raw bytes in 14 files (messaging router and collector, vault, webvh/webs, bootstrap); 53 `with_encryption` calls each take a copy; `AppState.storage_encryption_key` is a plain `[u8; 32]` |
| Session (JWT) key | 75 references in 18 files; held in config as a base64 `String`; passed through backup and restore |
| Decrypted store data | `AppState` carries 63 keyspace handles, so any handler can read any keyspace, decrypted |
| Process memory | no `mlock`, `MADV_DONTDUMP`, `PR_SET_DUMPABLE` or core-dump limit anywhere |

Six changes, by value. Each has a census target so progress is measured, not
asserted.

#### 5.8.1 One key engine owns the seed

A `KeyEngine` in `vta-keys` becomes the only holder of the `SeedStore`. It
loads the seed once into a protected allocation (§5.8.6) and keeps a bounded
cache of derived keys, zeroized on eviction. Its API is operations, never
bytes:

- `sign(key_ref, prepared)` → signature (wrapping `vta-signing`'s
  `prepare_*` / `sign_payload_recorded` / `finish_*`, so the audited
  chokepoint is inside it);
- `public_key(key_ref)`;
- `wrap` / `unwrap` for sealed transfer and imported keys;
- `mac(purpose, data)` and `derive_purpose_key(purpose)` for a closed enum of
  purposes (instance secrets, the audit key, PCS member keys).

It **is** the key-custody doors (`vta_keys::custody`,
`operations::key_custody`): authorization by context and path stays exactly
where it is, now in front of the only thing that can derive. It returns raw
secret bytes in two cases only, both already guarded: mnemonic export
(`MnemonicExportGuard`) and backup export (inside the sealed bundle).

- **Census target:** raw seed access sites 64 → ≤ 6, all inside the engine;
  `AppState` holds `Arc<KeyEngine>`, not `seed_store`.
- **Effect:** a handler bug can misuse a signature it was authorized to
  request; it cannot reach the root secret.
- **Performance:** signing stops reloading the seed and re-deriving per
  signature; the derived-key cache makes repeat signatures one lookup.
- **Later:** the same interface can move to a separate signer process under
  its own OS user without callers changing. The post-quantum keys of §6 are
  minted and used only inside the engine from the start.

#### 5.8.2 Only the store holds the storage key

The store is opened once at boot as an encrypted store (the wrapper
`store-migration.md` already proposes); keyspace handles come out encrypted
and nothing else receives the key. Code that needs a key derived from it — the
integrity manifest MAC, the key-hiding index key `k_idx` (§5.1.1), anything
the messaging collector or vault derives today — asks the store for a
purpose-bound function from a closed enum, never for bytes.

- **Census target:** storage-key references outside the store module 14 files
  → 0; `with_encryption` call sites outside the store 53 → 0;
  `AppState.storage_encryption_key` removed.
- **Effect:** D8 ("always encrypted") becomes a type property: outside the
  `bootstrap` keyspace there is no way to open an unencrypted handle.

#### 5.8.3 Each subsystem gets only its keyspaces

Replace `AppState`'s 63 handles with typed per-keyspace handles
(`Ks<Sessions>`, …), constructed once in `server.rs` and handed only to the
subsystem that owns them. `vta-keyspaces` gains an owner per keyspace, and a
census test fails when a crate opens a keyspace it does not own (exceptions,
such as backup's whole-store export, are listed with reasons, as the
key-custody census does).

- **Census target:** every keyspace has one owning crate; cross-owner opens
  are listed and justified.
- **Effect:** a logic or authorization defect in, say, calendar code cannot
  read sessions or keys. Follows the crate decomposition already done.

#### 5.8.4 The session key becomes one object

With HS384 (§5.2), one `SessionTokenKey`: no `Clone`, `Debug` or `Serialize`,
held inside `JwtKeys`. Config stops holding it after load (it lives in the
encrypted keys keyspace, D8); backup and restore carry it only inside the
sealed bundle.

- **Census target:** `jwt_signing_key` references 75 in 18 files → the loader,
  `JwtKeys`, and backup/restore's sealed path.

#### 5.8.5 Secret types are safe by construction

Types that hold secret material derive none of `Clone`, `Debug`, `Serialize`,
and hold bytes in `Zeroizing` or `SecretBox`. The existing secret-`Debug`
census is extended to `Clone` and `Serialize`. Types near secrets that derive
`Clone` today, to review: the audit key store (`vti-common/src/audit/key_store.rs`),
the vault (`vti-common/src/vault/mod.rs`), the pagination cursor key
(`vti-common/src/pagination/mod.rs`).

#### 5.8.6 Process memory hardening

At process start: core-dump limit zero (`RLIMIT_CORE`), and on Linux
`PR_SET_DUMPABLE = 0`, which also blocks same-user `ptrace`. The key engine's
allocation is `mlock`ed and `MADV_DONTDUMP` (Linux), so the seed never reaches
swap or a crash dump. Failure to lock is logged as a warning naming the
limit (`RLIMIT_MEMLOCK`), not a refusal, since unprivileged containers often
cannot lock.

## 6. Part B — the VTA's DID document

### 6.1 The default key set

Laid out by key role (`spec/04-identity-keys.md`, VTI-KEY-072). **The
key-roles plan is pulled forward (D4)**: the post-quantum keys land with the
role-based layout of [key-roles-implementation.md](key-roles-implementation.md),
never as an interim key on today's one-key DID, so the VTA's own identity
migrates once. A VTA's own identity at level 2 is what VTI-KEY-196 already
recommends and Appendix F's VTI-VTA-008 row asks for. The plan's step 1 was
waiting on dtgwg-vti-spec#82 and dtgwg-trust-tasks-tf#993; both have merged,
so it is unblocked.

What this note adds to that plan, step by step, is the post-quantum sibling in
each role below; what it needs from it is the level-2 subset — role keys,
`keyRoles`, `keyAssurance`, `vta/dids/upgrade` for an identity raised in
place. Level 3 (the external recovery key, threshold custodians) is not on
this note's critical path.

| Role | Classical | Post-quantum | Relationship | Used for |
|---|---|---|---|---|
| `attestation` | Ed25519 | ML-DSA-44 | `assertionMethod` | credentials, status lists, authorization VCs, bootstrap VCs — proof set `eddsa-jcs-2022` + `mldsa44-jcs-2024` |
| `operational` | Ed25519 | ML-DSA-65 | `authentication` | Trust Task request/response proofs, audit checkpoints, sealed-transfer producer assertions, TSP signing — `eddsa-jcs-2022` + `mldsa65-jcs-2024` |
| `messaging` | X25519 | MLKEM768-X25519 | `keyAgreement` | DIDComm (X25519 only), TSP (hybrid when both ends publish one) |
| `update` | Ed25519 + pre-rotation | — (didwebvh 1.0) | method's `updateKeys` / `nextKeyHashes` | DID log entries |

All are derived from the seed under the existing custody rules
(`derive_ml_dsa_44`, `derive_ml_dsa_65` in `vta-keys/src/derivation.rs`, with
domain separation already tested), so they come back from the mnemonic and
rotate like any other derived key; the MLKEM768-X25519 key is a 32-byte seed
derived the same way under its own label. At level 3, the attestation keys
follow VTI-KEY-110 (generated, not derived) like their Ed25519 siblings.

Templates: every built-in that mints a signing or key-agreement key gains the
post-quantum sibling with the same fall-back `vtc-host` uses (a VTA that cannot
mint ML-DSA emits the classical key alone), so one template serves a fleet
mid-migration. `vtc-host`'s ML-DSA-44 key becomes its `attestation`
post-quantum key and it gains the operational and messaging ones.

### 6.2 Verifiers require the post-quantum proof

The rule, for every verifier in the workspace (VTA, VTC, vault, SDK, mobile,
the browser rooms code):

> **Where the signer's current document publishes a post-quantum key in the
> role an artefact's proof purpose names, the verifier requires a verifying
> proof under that key's cryptosuite** (VTI-KEY-104), in addition to every
> evaluated proof verifying (VTI-KEY-102).

The document is the publication VTI-KEY-105 asks for: the keys in a role, and
so the suites the artefacts carry, are readable before verifying. A stripped
artefact is then refused by any verifier that implements ML-DSA, and a verifier
that does not still checks the Ed25519 proof as today.

Implementation: `require_suites` becomes the policy of the shared
`proof_set` verifier, driven from the resolved document, not a call each site
must remember — the typestate pattern (CLAUDE.md) gives `VerifiedProofSet` only
after the policy has run. The accepted-suite set becomes configuration, which
is the first half of the still-open **VTI-KEY-013** (retire an algorithm
without a software change).

### 6.3 Pre-rotation on by default

didwebvh 1.0 log proofs are Ed25519, so the document's integrity is the weak
link: AQ forges the current update key's signature and publishes a document of
its choosing. Pre-rotation (`nextKeyHashes`) closes that: an entry must be
signed by a key whose **hash** the previous entry committed, and the public key
is not revealed until it signs. AQ cannot break a key it has never seen, and a
key revealed by one entry is spent by it.

So `pre_rotation_count` defaults to 1 (not 0) for every new `did:webvh` the VTA
creates, including its own. Note for the specification: at level 2 the
next key is held by the same VTA, which `spec/04-identity-keys.md` rightly calls
"pre-rotation in form and nothing in substance" against compromise — against
AQ it is substance, and the note there should say so. Turning pre-rotation on
for an existing DID uses the activating-entry rule already fixed in #1203 (the
activating entry does not restate `updateKeys`).

Witness proofs are Ed25519 too; the witness threshold is a second line, not a
post-quantum one. `key-roles.md` §12.7's step 2 — ML-DSA proofs on log entries
checked by VTI verifiers and witnesses beyond what the method requires — is
the follow-on once the operational ML-DSA-65 key exists.

### 6.4 Messaging

- Enable `affinidi-tsp`'s `pq` feature; the VTA prefers MLKEM768-X25519 when
  the peer's document publishes a key for it, and X25519 otherwise
  (VTI-KEY-011: never assume a peer supports more than VTI-KEY-010).
- **Gap upstream:** `affinidi-tsp` 0.6's DID resolver reads only an Ed25519
  authentication key and an X25519 key-agreement key
  (`vid/did_resolver.rs`), so a PQ VID cannot yet be resolved from a DID
  document. How TSP Rev 3 expects a DID to publish ML-DSA-65 and
  MLKEM768-X25519 keys (multicodec, relationship) has to be settled in the TSP
  specification and the TDK first.
- DIDComm stays X25519 by default. The VTA's own DID may opt in to the
  hybrid ML-KEM-1024 envelope (`[crypto] pq_hybrid_didcomm`, §9.1.1).
  Because TSP is preferred, two parties that both publish
  hybrid keys get post-quantum confidentiality; whether a VTA should *refuse*
  classical messaging is decided (D2): it does not. Secret payloads are sealed
  transfer v2 inside the message, so they stay post-quantum on a classical
  link; what a classical link still exposes to harvest is message metadata and
  non-secret content.
- **Sender authentication against a quantum adversary (VTI-KEY-152).** The
  hybrid envelope gives post-quantum *confidentiality* only: authcrypt
  authenticates its sender by the classical ECDH-1PU step, and no post-quantum
  KEM authenticates a sender (RFC 9180 §5; draft-ietf-hpke-pq §7.2). Such a
  sender signs with a post-quantum key and then encrypts anonymously,
  `anoncrypt(sign(plaintext))` (`vti_common::didcomm_pack::pack_anoncrypt_signed`).
  Every VTI receiver accepts that wrapping (`vta_sdk::didcomm_policy`, the
  VTA's main session, every `SessionHub::new` session and `host_session`); the
  messaging SDK (0.60.2) reports it as from `from` only when a verified
  signature is by a key `from` lists under `authentication` and the receiver is
  named in `to`. The VTA signs its own DIDComm replies this way, with its
  ML-DSA-65 `authentication` key, only under `[crypto] pq_signed_didcomm`
  (off by default: the signature is transferable proof the VTA sent the reply,
  and the browser wallet cannot unpack the wrapping yet). Under it a reply the
  VTA cannot sign with that key is not sent, never authcrypted instead.
- `QuantumPosture` (`vta-sdk/src/keys/mod.rs`) gains
  `PostQuantumKeyAgreement` **only** when a published key can actually be used
  for it — its comment already says so.

### 6.5 What the VTA signs with which key

| Artefact | Today | After |
|---|---|---|
| Credentials / authorization VCs / bootstrap VCs | Ed25519 | attestation proof set (Ed25519 + ML-DSA-44) |
| Trust Task response proofs | Ed25519 | operational proof set (Ed25519 + ML-DSA-65) |
| Trust Task request proofs, signed as the VTA itself | Ed25519 | operational proof set where the VTA or the recipient is `pq`, or the recipient is `hybrid` and known to accept one; otherwise one Ed25519 proof (see below) |
| Audit checkpoints | Ed25519 | operational proof set |
| Sealed-transfer producer assertion | Ed25519 | operational proof set, v2 domain tag |
| DID log entries | Ed25519 | Ed25519 + pre-rotation |

A `hybrid` posture says that an identity publishes post-quantum keys, not that
its software reads a `proof` that is an array. Services released before proof
sets refuse one: they cannot parse the array, or they parse it and do not
verify it. So a set goes to a `hybrid` recipient only after the VTA verified a
set that recipient signed itself, a reply or a request
(`operations::proof_set_peers`). Until then the recipient is sent one proof. A
`hybrid` recipient that insists on a set refuses it; if that refusal is itself
signed with a set, the VTA has learned what it needs, and the error says that
trying again may work. Nothing is sent again by itself.

This covers the requests the VTA signs as itself. A request it signs as a member
or persona (`rooms/keys/act`, `rooms/keys/seal`, room hosts, calendar and poll
answers) still carries one proof.

What is known is one record per DID log, removed when the recipient's posture
becomes `classical`. A service moved back to a release from before proof sets
refuses the VTA's sets: `vta proof-sets forget <did> --reason <text>`, with the
VTA stopped, removes the record (`vta proof-sets list` shows them). It is not
available in a TEE deployment, as no offline command is; there, bring the
service forward again.

These refuse a proof set, from the lock files of their releases (December 2026):

| Receiver | Refuses a set |
|---|---|
| DID hosting service, push gateway, browser plugin | every release so far |
| Trust Registry | up to v0.32.0, and `VTI-Fig` |
| Mediator | releases with trust-tasks-rs older than 0.48, `VTI-Fig` included |
| OpenVTC | `VTI-Fig` and v0.9.0, for framework documents |
| Message bridge | chat messages |

**Order of updates.** Update the DID hosting service, the push gateway and the
browser plugin to releases that verify proof sets before raising any of them,
or the VTA to `pq`, whose requests always carry a set. A VTA can be raised to
`hybrid` at any time: until it has seen a set from a service, it sends that
service one proof, which a service that verifies the VTA by its published
algorithms may refuse.

All signing goes through `vta-signing` (`prepare_*` / `sign_payload_recorded` /
`finish_*`); the ML-DSA suites are added there, not in operations.

## 7. Performance

Measured on an Apple M5 Max, one core, aws-lc-rs 1.19 (the provider already in
the tree):

| Operation | Time | Size |
|---|---|---|
| Ed25519 sign / verify | 6.5 / 34 µs | 64 B sig |
| ML-DSA-44 sign / verify | (not run; below ML-DSA-65) | 2,420 B sig, 1,312 B key |
| ML-DSA-65 sign / verify | 103 / 27 µs | 3,309 B sig, 1,952 B key |
| ML-DSA-87 sign / verify | 131 / 52 µs | 4,627 B sig, 2,592 B key |
| HMAC-SHA384 sign / verify | 0.43 / 0.45 µs | 48 B |
| X25519, one side | 28 µs | 32 B |
| ML-KEM-768 encaps / decaps | 10 / 13 µs | 1,088 B ct, 1,184 B key |
| ML-KEM-1024 encaps / decaps | 13 / 16 µs | 1,568 B ct and key |
| AES-256-GCM seal / open, 256 B | 2.9 / 0.1 µs | +32 B per value |
| AES-256-GCM seal / open, 4 KiB | 5.2 / 1.7 µs | |
| SHA-256 / SHA-384, 1 KiB | 0.34 / 0.78 µs | |
| RSA-2048 keygen (TEE, unchanged) | 59 ms | |

(Seal times are dominated by the random nonce, not the cipher.)

What that means:

- **Hardened by default**: 0.1 – 5 µs per value against store operations that
  cost tens of µs to ms of I/O — under 5 % of store CPU, invisible in latency;
  +32 B per value on disk; a one-off rewrite to migrate.
- **HS384 tokens**: ~75× cheaper to verify than today's Ed25519. Net CPU win
  on every authenticated request.
- **Sealed transfer v2**: hybrid KEM ≈ X25519 + ML-KEM-768 ≈ 40 µs per bundle;
  +1.1 KB ciphertext, +~3.3 KB producer proof. Bundles are rare.
- **TLS**: ~1.1 KB more each way and ~15 µs per handshake; pooled connections
  pay it once.
- **Proof sets**: the one item that scales with traffic. Every signed Trust
  Task response gains ~0.1 ms of signing CPU and ~4.4 KB (base64url) of proof;
  a verifier gains ~27 µs. At 1,000 signed responses a second that is ~10 % of
  one core and ~4.4 MB/s of extra bytes. Acceptable; if it is not for some
  deployment, the operational ML-DSA proof is the one to make per-task
  optional — never the attestation one.
- **DID document**: +~6 KB (multibase) for the three post-quantum keys, repeated
  in each `did.jsonl` entry; resolution caches absorb it. Each key is far over
  the 1,000-byte DID limit, which matters only for `did:key` forms (§5.3) —
  `did:webvh` identifiers are unaffected.
- **TEE boot**: unchanged.

## 8. Specification work (spec first)

Into `dtgwg-vti-spec`, before code:

1. **VTI-KEY-104 / 105**: state that a key published in a role is the
   VTI-KEY-105 publication, and add the "require where published" verifier
   rule of §6.2 (SHOULD for verifiers generally, MUST for VTI's own).
2. **VTI-KEY-196 / 197 note**: a post-quantum sibling per signing and
   key-agreement role as the recommended default at level 2.
3. **Pre-rotation**: recommend it on by default and correct the "nothing in
   substance" note for the quantum case (§6.3).
4. **Appendix F**: register VTI-OPR-010 for plain VTAs (until §5.1 ships and
   existing installs migrate), VTI-OPR-011 for hardened-over-plaintext-seed,
   and didwebvh's Ed25519-only log proofs as a known limit under VTI-KEY-010 –
   013.
5. Check `spec/06-sessions-auth.md` for anything §5.2 would contradict.

Upstream, elsewhere:

- **`affinidi-data-integrity`**: add `mldsa65-jcs-2024` (W3C draft;
  SHA-384 digest). *Done:* 0.10.1 (affinidi-tdk-rs #1229) adds
  `mldsa65-jcs-2024`, `mldsa65-rdfc-2024` and `mldsa87-jcs-2024`, and VTI's
  verifiers accept the two JCS suites.
- **TSP / `affinidi-tsp`**: how a DID publishes ML-DSA-65 and MLKEM768-X25519
  VID keys, and resolving them (§6.4).
- **multicodec**: confirm the ML-DSA-44 / 65 Multikey codes (`0x1210` /
  `0x1211` in the W3C draft) and one for MLKEM768-X25519 are registered.
- **dtgwg-trust-tasks-tf**: no wire change for proof sets (already allowed);
  the sealed-transfer request gains the v2 encapsulation key.

## 9. Upgrade path

Every format introduced here is versioned so a CNSA 2.0 move is additive:

- sealed transfer v3: ML-KEM-1024 (pure or with P-384), info string
  `vta-sealed-transfer/v3`;
- a third proof in each set (ML-DSA-87) once a Data Integrity suite and
  multicodec exist — the proof-set rule already admits it;
- TLS: add SecP384r1MLKEM1024 / ML-KEM-1024 to the strict profile when AWS and
  rustls offer them;
- `v2` audit chain and integrity manifest over SHA-384, HKDF-SHA384 storage
  key — each a migration with a recorded link entry;
- retire Ed25519 from a role by configuration (VTI-KEY-013) once every
  verifier we care about checks ML-DSA.

### 9.1 Upgrading to ML-KEM-1024 key-agreement keys (`mlkem1024`)

- **Breaking, in `vta-sdk`**: `QuantumPosture` gains
  `PostQuantumKeyAgreement` and is not `#[non_exhaustive]`, so an exhaustive
  `match` on it stops compiling; the public `did_templates::RoleLayout` alias
  now names the `vta/did-templates/create` 3.4 type (was 3.3).
- **Opt-in, no migration.** Nothing mints an ML-KEM-1024 key unless asked: a
  `messaging` role or a second template key-agreement slot that names
  `mlkem1024`. The key is published *alongside* the X25519 one, never in its
  place, so existing identities and senders that only speak X25519 are
  unchanged. No stored record is rewritten.
- **Rolling back to an older binary (Fig, or any build before this change).**
  Its `KeyType` has no `mlkem1024` and no catch-all, so a key record of that
  type does not deserialize. `keys/list` skips the row with a warning
  (`skipping undeserializable key row in list_keys`); anything that reads the
  record by id — `keys/show`, or a DID operation that loads it — fails with an
  internal serialization error (HTTP 500). The record itself is untouched and
  reads again once the newer binary is back. The published DID document still
  lists the key, and the older binary cannot open a message encrypted to it.
- **Retire and revoke: 1.3.** `vta/dids/keys/retire/1.2` and
  `vta/dids/keys/revoke/1.2` speak `_shared` 0.3, which has no `mlkem1024`, so
  a request to either that would retire or revoke an ML-KEM-1024 key (or, for
  revoke, mint one as the replacement) is refused with
  `vta/dids:unsupportedKeyType` (CONVENTIONS §14 item 6) rather than answered.
  `vta/dids/keys/retire/1.3` and `vta/dids/keys/revoke/1.3` speak `_shared`
  0.4 and take one: a rotation with `autoRetire: false` is completed or
  aborted with retire 1.3, and a compromised ML-KEM key is revoked with revoke
  1.3, whose replacement is an ML-KEM key of the same or a higher parameter
  set (here always `mlkem1024`; an `x25519` key is never replaced by an
  ML-KEM one, nor the reverse; CONVENTIONS §14 item 7). Rotate 1.3 no longer
  refuses `autoRetire: false` for an ML-KEM rotation. When the change removes
  the identity's last ML-KEM key, the `didcomm/v2;env=pq-hybrid` entry leaves
  the DIDComm service's `accept` list in the same log entry (§14 item 8), so a
  sender never follows it to a key that is gone.

#### 9.1.1 Advertising the hybrid DIDComm profile (`didcomm/v2;env=pq-hybrid`)

An ML-KEM key in `keyAgreement` is not enough for a sender to use it: the
messaging SDK (`affinidi-messaging-sdk` 0.55.2) packs the hybrid envelope
(`ECDH-ES+MLKEM1024+A256KW`, or `ECDH-1PU+MLKEM1024+A256KW` when the sender's
own DID opts in too) only when the recipient's `DIDCommMessaging` service also
accepts `didcomm/v2;env=pq-hybrid`, and prefers an ML-KEM-1024 key to a 768
one. Advertising the profile promises that whoever receives the DID's DIDComm
can open that envelope, so the VTA makes the promise only where it is true
(`vta-service` `operations::did_webvh::pq_accept`):

- **Only the VTA's own DID.** Every other DID the VTA publishes is received by
  someone else — an app, an agent, a community, a client collecting for a
  persona — and a role key is VTA-custodied and normally never released, so
  the receiver may not hold the ML-KEM private key. The VTA never adds the
  profile to such a DID; a holder that does have the key asks for it itself
  (`didcomm_service_post_quantum` as the template's `SERVICE_DIDCOMM`, or its
  own `vta/dids/update`), and what a caller supplies is published as given.
  **One exception, asked for by name:** `vta/webvh/dids/update/1.3` with
  `pqHybridDidcomm: true` on a level-1 did:webvh that is not the VTA's own.
  It exists for a mediator whose DID the VTA manages: the mediator receives
  with keys it fetches from the VTA (`vta/contexts/secrets`, refreshed
  hourly), so the VTA-minted ML-KEM-1024 key (`mlKem1024KeyAgreement: true`)
  does reach the receiver. The VTA honours only the explicit flag, needs an
  ML-KEM-1024 key-agreement key it holds and a `DIDCommMessaging` service, and
  audits that the caller vouched for the receivers
  (`did.webvh.pq_hybrid_vouched`). The caller also vouches for every mediator
  on the route: one before 0.64 refuses `ECDH-1PU+MLKEM1024` forwards.
- **Managed on the own DID.** On every `vta/dids/keys/add` and
  `vta/dids/update` entry of the VTA's own key-role identity — and every
  `vta/webvh/dids/update` entry of its level-1 did:webvh that changes the
  document (1.3's explicit `pqHybridDidcomm: true` is refused naming the
  setting while it is off) — the profile is
  present exactly when `[crypto] pq_hybrid_didcomm` is on, the document lists
  an ML-KEM-1024 key in `keyAgreement`, and the VTA holds every such key's
  secret; otherwise it is taken away. Plain `didcomm/v2` always stays, so a
  classical sender still can. A DID without an ML-KEM key is untouched.
- **The VTA holds the key.** Boot loads each ML-KEM-1024 key-agreement key its
  own document lists (`server::load_own_ml_kem_secrets`, through key custody's
  record door) into the shared resolver under the ids its other own secrets
  take, and the messaging session copies it (`own_identity::held_session_secrets`
  — optional, unlike the signing and X25519 keys). A `keys/add` of an ML-KEM
  key to the own identity installs it into every holder when it applies
  (`pq_accept::install_added`), so the entry that publishes the profile is
  answered at once. A key `vta/webvh/dids/update/1.3` mints, or a rotation's
  successor, is loaded by the own-DID completion once its entry is published
  (`rotate::try_complete_own_rotation`), through the same loader. A key that fails to load is left out and the profile is
  not advertised for it.
- **No automatic republication.** Turning the setting on publishes nothing.
  The own identity gains the profile in an entry the operator asked for: the
  `keys/add` that adds the key, or — for an identity that already carries one
  (added before this change, or while the setting was off) — the next
  `vta/dids/update`; sending the current document back is enough, since the
  profile moving makes it a change.
- **Why the setting (on by default since mediator 0.64).** The VTA's mediator relays the inner
  envelope, but before storing a forward for a *local* recipient a 0.63
  mediator reads its header (`MetaEnvelope::new`, for the anonymous-receive
  check). Its `affinidi-messaging-didcomm` 0.17.2 knows the 768 authcrypt
  `alg` only, so `ECDH-1PU+MLKEM1024+A256KW` reads as an unsupported authcrypt
  and the forward is refused (`message.envelope.read`); an anoncrypt 1024
  envelope passes. Authcrypt is the VTA's traffic, so `pq_hybrid_didcomm`
  needs the VTA's mediator to be 0.64 or later (0.17.3, which knows the 1024
  `alg`s). It was off by default until mediator 0.64 shipped and is on by
  default now; a VTA still behind an older mediator sets
  `[crypto] pq_hybrid_didcomm = false`. A remote next hop is relayed without
  being read.

**Compatibility.** A sender without the `post-quantum` feature, or an older
SDK, ignores the profile and packs classical DIDComm to the X25519 key, which
the VTA still opens. A peer resolving the document sees one more `accept` entry
and, where the endpoint was a bare mediator DID, the DIDComm v2.1 object form
`[{ "uri", "accept" }]`. A VTA rolled back to a build before this change keeps
the published profile but loads no ML-KEM secret, so hybrid envelopes to it go
unopened (kept at the mediator, not deleted, since they name a key it has not
loaded) until it runs this build again or publishes a document without the
profile; roll the setting off and send an update first.

## 10. Order of work

Each step a reviewable PR; harvest exposures first. The key-roles steps are
interleaved because D4 pulls them forward.

1. Spec PRs (§8 items 1 – 5) and the `affinidi-data-integrity` suite.
2. Store migration machinery: format marker, resumable keyspace-by-keyspace
   rewrite, snapshot, `/health` `migrating` (§5.1).
   - 2a. Key-hiding prerequisites (§5.1.1): hot-path counter rows, the
     `key:did:key:` scan, the wire-ordered listings, layout tables, `VAE2`
     read-both, the census test.
   - 2b. Hardened by default + auto-migration + key hiding, as one on-disk
     format change; JWT key into `KEYS`; plaintext-seed refusal for new
     installs. *Built:* key hiding and the boot migration (#3076), setup's
     refusal over an initialized VTA (#3078), always encrypted (#3084), the
     automatic seed move (D7, #3085).
3. Outbound TLS profiles (§5.5). (The TEE items of §5.6 are deferred, D10.)
   *Built:* `X25519MLKEM768` first in the process-default provider and
   rustls's `prefer-post-quantum` for the AWS SDK (#3057, #3061); the inbound
   proxy guidance (`docs/04-reference/inbound-tls.md`). The strict profile
   waits on the AWS SDK's custom-provider hook (§5.5).
   - 3a. Process memory hardening (§5.8.6) — small, independent, first.
     *Built:* no core dumps, no same-user debugger attach
     (`vti_common::process_hardening`, #3037).
   - 3b. Secret types by construction and the extended census (§5.8.5).
     *Built:* the census covers `Clone` and `Serialize` (#3147), as
     shrink-only baselines (96 and 90 fields) since most of today's cases are
     wire, sealed or stored types that carry the secret by design; a new one
     fails. The three types listed for review already zeroize or redact.
   - 3c. Only the store holds the storage key (§5.8.2), landing with step 2's
     store changes so `k_idx` is purpose-bound from its first commit.
     *Built:* #3086 (seal), #3087 (backup/restore, `AppState`, purpose
     keys), #3088 (offline CLI, setup, hardened boot), #3089 (census). The
     TEE paths keep `with_encryption` until the TEE work (D10).
4. Sealed transfer v2; remove legacy import wrapping (§5.3, §5.4). Done for the Trust Tasks: the v2 recipient (`kemKey`)
   on `provision/integration/0.4`, `vta/attestation/mnemonic-export/1.2`,
   `keys/import-wrapping-key/0.2` and `vtc/storage/credentials/recipient/0.2`,
   with `keys/import/0.3` served without `privateKeyJwe`
   (trustoverip/dtgwg-trust-tasks-tf#1518; #3184). Still to come: removing the
   JWE opener once `keys/import` 0.1 and 0.2 are unpinned (deprecated,
   the SDK on 0.3: #3186). `external/credentials/issue/0.4` sealed v2 to an
   `XWingKeyAgreementKey2026` key-agreement method derived from the DID's
   X25519 key-agreement secret (trustoverip/dtgwg-trust-tasks-tf#1519; #3187,
   #3189). That key was no stronger than X25519, whose public key the same
   document publishes, so it is withdrawn: `vta/webvh/dids/update/1.4` refuses
   a derived X-Wing method (`derivedXWingKey`) and removes one on rotation or
   with `xwingKeyAgreement: false`, no DID this VTA manages publishes a sealing
   key, and `external/credentials/issue/0.5` seals v3 (ML-KEM-1024) to the
   fresh `sealingKey` its request carries (#3333, #3351; the VTC storage
   credentials, #3361).
   *Built:* the SDK suite, request key binding and downgrade refusal (#3090);
   `pnm`/`cnm`/`vta bootstrap request` ask for v2, producers seal what the
   request names, `--classical` for the TEE mnemonic export (#3092).
   The specification work this step waited on has landed (tf#1518, tf#1519).
   `vault/*` rides DIDComm authcrypt and seals nothing to a wrapping key;
   calendar connectors and external secrets seal to the import wrapping key and
   so take v2 from `keys/import-wrapping-key/0.2`.
5. HS384 session tokens (§5.2) with the single session-key object (§5.8.4).
   *Built:* HS384 with the EdDSA upgrade window (#3041); the specification
   (`06-sessions-auth.md`) names no token algorithm, so nothing to change
   there. The single key object: `SessionTokenKey`, read by `init_auth` from
   the encrypted `KEYS` row, never written into config (#3098).
6. Pre-rotation on by default (§6.3). *Built:* #3038 (VTI-KEY-224).
7. Proof-set verifier policy (§6.2) — before any artefact carries a PQ proof,
   so the first one is protected. *Built:* VTI-KEY-222 for attestation
   artefacts (#3066, the specification's MUST); retiring a cryptosuite by
   `[crypto] retired_cryptosuites` (VTI-KEY-013, #3099). `vti-vtn` and
   `vti-rooms-wasm` keep their own accepted lists. With
   `affinidi-data-integrity` 0.10.1 the accepted set gains `mldsa65-jcs-2024`
   and `mldsa87-jcs-2024`, each fixed by the resolved key; a proof outside the
   accepted set (retired, RDFC or unknown) is set aside rather than evaluated
   (VTI-KEY-102), and VTI-KEY-222 demands only accepted suites.
7a. The key engine (§5.8.1), before any post-quantum key is minted, so those
    keys exist only inside it; and per-subsystem keyspace handles (§5.8.3).
    *Status (2026-12-06):* slice 1 in #3109 — `vta_keys::engine::KeyEngine`
    owns the seed store, the custody doors take it, `load_seed` is
    crate-private, imported-key unwrap moved behind it (`imported_secret`),
    and `AppState::key_engine` carries it; three network-reachable files left
    the raw-seed census. The seed cache it promised for performance exists
    (`vti_secrets::CachingSeedStore`). Slice 2 (#3117): key and DID minting
    through engine mint operations. Slice 3 (#3129): did:webvh update and
    rotation, with a base-confined door (`custody::derive_secret_in_base`).
    Slice 4 (#3131): sealed secrets of PCS, calendar connectors and external
    accounts (`imported_secret_under` / `store_imported_secret_under`, pinned
    to a seed generation). Slice 5 (#3133): the VTA's own identity keys at boot
    and in `vta status` through the audited record door, each under its own
    record's generation. Slice 6: offline key commands through the engine and
    `derive_record_key_offline`. The census now holds only the key layer, seed
    rotation, first-boot setup, the staged restore, and TEE sites (set aside,
    D10). Slice 7 (#3140): `AppState` and every deps struct hold the engine,
    not the seed store (the §5.8.1 target). Slice 8 (#3141): signing in the
    engine (`RecordKey::sign_message`, `KeyEngine::sign_with_imported`), used
    by the signing oracle. Holder keys (#3145) and did:webs key events (#3146)
    sign through custody-held signers implementing the foreign libraries'
    traits (JWS, Data Integrity, COSE, KERI), so no private bytes leave the
    `RecordKey`. Not moved: did:webvh creation and the VTA's own messaging
    secrets, which carry `Secret`s through `DerivedEntityKeys` and the
    messaging SDK's secrets resolver (X25519 key agreement needs the raw key);
    that is a design change of its own. §5.8.3 step 1: a keyspace-reach census
    freezes which files reach which `AppState` keyspace (#3142). Still to
    come: per-subsystem keyspace handles. Step 2 of §5.8.3: an owner per
    keyspace (`vta_keyspaces::OWNERS`) and a cross-owner census (#3148). Step 3, first subsystem: the PCS engine takes `PcsDeps` (its own keyspace, key records, contexts, the key engine and the audit sink) instead of `AppState` (#3154); then the witness engine (`WitnessDeps`, #3156, handed its `[witness]` settings alone so it never sees the configuration that holds the session key) and credential presentation (`PresentDeps`, #3159); audit checkpointing (`CheckpointDeps`, #3161); the passkey requirement check (`PasskeyRequirementDeps`, #3162, which also made the reach census see field accesses rustfmt breaks across lines: eight unlisted reaches surfaced, none to key material); one `SigningContext::of` / `SigningStores` so the oracle's stores are read off `AppState` in `room_issuance.rs` alone (23 reaches gone), with the PCS trustee on `TrusteeDeps` (#3163). Custody signing replaced the raw-secret loads outside messaging: `InternalKeySigner` signs as a derived or imported key without handing its bytes out, and records `key.internal_use` on every load (#3166, used first for the VTA's authorization credentials); the sealed-transfer producer assertion signs through it and `load_vta_key_as_secret` is gone (#3168); vault proxy login and Trust Task signing reach their entry's key through `load_entry_signer`, scope-checked first (#3169). Reply and checkpoint signing still take the VTA's authentication key from the messaging secrets resolver as bytes: moving them to custody would not take the key out of memory while the messaging SDK needs it, so they wait for the messaging-secrets redesign; calendar is coupled to agenda, outbound and room signing through `AppState` and waits for those.
    VTI-B046 fixed by a disclosure-reach index (#3150); VTI-B078 fixed by
    reading the host's head (`did/info`) on the excused stale-caller path
    (#3151). VTI-B084 fixed: a free-standing key's name is unique
    per owner (`keys/_shared/0.2` §6, trustoverip/dtgwg-trust-tasks-tf#1516;
    #3173), with `keyOwner` for shared use, legacy keys attributed to their
    audited creator or else the VTA, and a deprecated 0.1 fallback. Note ML-DSA keys can already be minted by template
    (`vtc-host`), so "before any post-quantum key is minted" no longer holds.
8. Key-roles plan, level-2 subset (key-roles-implementation.md), with the
   post-quantum sibling in each role from its first template (§6.1).
   *Built:* the built-in key-role templates (`vtc-`, `vtn-`, `vta-key-roles`)
   bind an ML-DSA-44 `attestation` key beside the Ed25519 one (VTI-KEY-223),
   minted, published, held and gated like its sibling. "Each role" is
   `attestation` only, by the specification: `messaging` is X25519 only until a
   key-roles change admits a KEM key (the X-Wing method of §5.3 is not a role
   key), `update` is what did:webvh accepts (Ed25519), and `operational` has no
   SHOULD and no post-quantum proof VTI makes with it yet.
9. Raise the VTA's own identity to level 2 with post-quantum keys; sign with
   both (§6.5); then the templates for VTCs and integrations.
   *Slice 4, as built:* every attestation signing goes through one door,
   `vta/dids/attest/0.1` (trustoverip/dtgwg-trust-tasks-tf#1568;
   `operations::did_attest`, the handler `trust_tasks::dids_attest`). It
   resolves the identity among those the caller reaches (`vta/dids:notFound`,
   then `notKeyRoleIdentity`), authorizes by the `sign-attestation`
   capability of Appendix C.2 (dtgwg-vti-spec#189), parses the document in the
   specification's order (`notAttestationArtefact` with its `reason`,
   `proofPresent`, `issuerMismatch`, RFC 8785), signs it with every active
   attestation key through the audited chokepoint
   (`keys::sign_attestation_bytes`, `KeyUse::AttestationArtefact`) and
   `vta_signing::di`'s proof set — all or nothing, `proof` an object for one
   key — and writes the durable record (`issued_credentials` ▸ `attest:`: who,
   held by role or by whose grant, the originating task, the document's digest
   and identifiers, never the document) and a `did.attest` audit row before it
   answers. `sign-attestation` is implied by `administrator` within its act
   scope (for the VTA's own identity only by unrestricted act scope), held by
   an `initiator` or `application` entry only by a grant qualified by one
   identity's DID (VTI-ACL-111)
   (`AclEntry::attestation_grants`, `acl/grant|update/0.3`, `pnm acl ...
   --capabilities sign-attestation@<did>`), refused unqualified or on any other
   role; every grant counts only while its writing entry, followed through
   rotation, is live and holds `sign-attestation` for
   its identity — for the VTA's own identity, as an unrestricted
   administrator (`attestation_grants::holds_sign_attestation`, VTI-ACL-112) —
   checked when written and again at each use; a writer with no stored entry
   is refused at write, since its grant could never be honoured — and no grant makes an
   identity reachable. `vta/credentials/issue` and
   provisioning's `VtaAuthorizationCredential` sign through the same door
   when the VTA's own identity has an `attestation` role (level 2 or 3), from
   their caller: provisioning is refused before anything is minted unless the
   caller holds `sign-attestation` for it (in practice a super-admin, since
   provisioning takes an administrator and C.2 grants only `initiator` and
   `application` entries), with the corrected command in the error. At level 1 nothing
   changes (VTI-KEY-195). The internal loaders refuse an `attestation` key as
   they refuse an `update` key (`key_custody::require_internally_loadable`),
   and `tests/it/attestation_door_census.rs` fails on any other use of the
   VTA's attestation keys. A `did:webs` key-role identity's `attestation` and
   `operational` keys get custodian bindings as a `did:webvh` one's do
   (`did_webs::bindings`), each only when the key's public key is the one the
   identity's own document publishes under that id — so the general doors
   refuse its attestation key too and the door admits only a bound key.
   Unbound never means usable: at mint and role-key rotation the binding is
   written before the key's record, and nothing is recorded if it fails; at
   boot, for one minted before, a key that cannot be bound (or an identity
   whose document cannot be derived) gets a refusing binding that every gate
   reads as "used for nothing", and only the VTA's own identity being
   unbindable stops boot. A key that is revoked or retired is never bound
   back into a role, and `keys/revoke` revokes a key whose binding names no
   identity. A role-key rotation is staged in the record, and the keys it
   replaces are held out of force by `retire_pending` marks, both before its
   publish. So a failure from the publish on leaves them refused at every
   door and at the boot that would reload them from the held stream. The
   next write commits the staged rotation; for the VTA's own identity, the
   next boot commits it before loading its keys and publishes it again. A
   host's refusal withdraws the rotation and lifts the marks only when the
   host then serves a stream without the event (a lost reply would make a
   redelivery's refusal look the same). If the host serves the event, or
   the read fails, both stay, as they do for a publish whose fate is
   unknown.
   (A setup- or enclave-minted `did:webs` VTA identity is key-role, so before
   the bindings its attestation key was signable through
   `keys/sign-document`.) Its `messaging` key, which signs nothing, is not
   bound yet.
   *Slice 6, as built (decision B; the default was level 2 by the user's
   decision of 2026-12-16, and is level 1 again since 2026-12-17 — see the
   reversal below):* a new install mints its own did:webvh
   (and its did:scid:vh alias) at level 2 (VTI-KEY-196, VTI-KEY-197,
   VTI-KEY-223, VTI-KEY-224, VTI-VTA-008) unless it opts out with
   `key_assurance_level = 1` on `[vta_did] kind = "create_webvh"` in a
   `vta setup --from` file or Level 1 at the wizard's simple-mode "Key
   assurance level" choice (whose default is Level 2). #3344 shipped it opt-in
   behind decision D's default of 1; the user then decided that new VTAs and
   services default to level 2, superseding D for new installs once vta-sdk
   0.112.0, which carries the proof-set verifier (#3328), was released.
   `default_key_assurance_level` is 2. A `--from` file that leaves the level
   out but sets an advanced mode keeps level 1 (read off the raw TOML in
   `parse_setup_inputs`), since those modes cannot be level 2; an explicit 2
   beside one is refused. `portable = true` or a `pre_rotation_count` other
   than 1 at an unset or explicit level 2 is refused, naming both fixes
   (`key_assurance_level = 1`, or remove the setting) — refuse rather than
   fall back, the coordinator's decision on the #3349 review (S1). The
   setting's documentation, the example file, the wizard and setup's own
   output warn, without refusing, that the VTA's credentials and
   attestations carry an ML-DSA-44 + Ed25519 proof set which peers — the
   mediator included — verify only with vta-sdk 0.112.0 or later, that
   `key_assurance_level = 1` keeps the single-key layout, and that level-2
   provisioning needs a super-admin. Setup mints
   through the key-role creation path itself
   (`did_webvh::key_roles::create_own_identity`): the `vta-key-roles` layout
   with the ML-KEM-1024 key in `messaging` when DIDComm is on, setup's
   services (TSP > DIDComm > REST, the hybrid profile on DIDComm when
   enabled), pre-rotation on, the creation's own preview, plan, claim and
   commit (role records, custodian bindings, the `did.create` audit), the
   raise marker (`webvh_store::mark_own_raised`) written before the commit so
   the identity is read strictly from its first boot. It skips the step-up a
   network creation at level 2 is held for — there is no principal yet — on
   the authority of a `setup::FirstBootAuthority` (since the TEE follow-up,
   `first_boot::FirstBootAuthority`, below), whose constructor was private to
   setup: `tests/it/first_boot_minter_census.rs` fails on any other reach, and a test shows a network `vta/dids/create/1.4` at level 2
   still held. Boot needs nothing new: `self_keys` and `init_auth` map by role
   (operational authenticates, messaging agrees keys, ML-KEM-1024 through
   `load_own_ml_kem_secrets`), and an unreadable document refuses the start.
   The advanced modes (existing keys, imported document or log) stay level 1
   and are refused with an explicit level 2, as are `portable = true` and a
   `pre_rotation_count` other than 1, which it would ignore; a `did:key` dev
   VTA stays level 1, and `parse_setup_inputs` refuses a `key_assurance_level`
   (or any field) on `create_did_key`, which serde would ignore on that unit
   variant of an internally tagged enum. A failure after the minter begins
   writing names the `data_dir_exists = "delete"` re-run. *The TEE first
   boot, as built (the follow-up):* an enclave's `[tee.kms]
   vta_did_template` mints at level 2 by default too; `[tee.kms]
   key_assurance_level = 1` opts out, any other value refuses the boot, and
   the setting is baked only, never in the fleet tenant overlay, which an
   untrusted parent could otherwise use to lower the level. `vta_tee::did_autogen`,
   below `vta-service`, keeps its store-wins, baked-DID and both-configured
   checks and mints level 1 only; at level 2 it returns, and
   `vta_service::tee_webvh::maybe_generate_key_role_vta_did`, called from
   `vta-enclave`'s `main` after the did:webs step, mints through the same
   `create_own_identity` (its `CreateDidWebvhDeps` built by hand before any
   `AppState`, setup's services from the shared
   `key_roles::own_level2_services`, ML-KEM-1024 when DIDComm is on, the raise
   marker), writes `tee:vta_did` and `tee:did_log` to the `KEYS` and
   `BOOTSTRAP` keyspaces as level 1 does, logs the vta-sdk 0.112.0 peer
   warning, and adopts what an interrupted first boot committed (only an
   identity carrying the marker). The token became
   `first_boot::FirstBootAuthority`, with fields private to that module and
   two constructors, `setup()` and `tee_first_boot()`, each with one caller;
   the census pins both callers, and the TEE mint to `vta-enclave`'s `main`.
   The webvh backfill leaves a key-role identity alone: copying the
   first-entry `tee:did_log` over a lost log would hand the strict boot read a
   document whose keys a rotation may have retired, so boot refuses instead. A
   backup restore carries the marker as an ordinary `webvh` row beside the
   two TEE rows.
   *The default reversed (the user's decision of 2026-12-17):* the 12-17
   nightlies showed the level-2 default breaking the operator guides. On a
   level-2 VTA, provisioning an integration signs the authorization
   credential through `vta/dids/attest` as the VTA's own identity
   (VTI-VTA-009), which needs `sign-attestation` for the VTA's DID, i.e. a
   super-admin — while `vtc setup` (and OpenVTC's setup) told the operator to
   run a grant scoped to one context, which can never pass. And the nightly
   mediator, DID host, trust registry and OpenVTC still embed vta-sdk
   0.111.0, which cannot verify a level-2 VTA's proof sets. So new VTAs
   default to level 1 again, in `vta setup` (the wizard's prompt lists
   Level 1 first, and an unset `key_assurance_level` in a `--from` file is 1,
   with `portable`, `pre_rotation_count` and the advanced modes accepted as
   before) and in the enclave (an unset `[tee.kms] key_assurance_level` is
   1). Level 2 stays available by choosing it explicitly, with the same
   refusals beside it. Existing level-2 VTAs and their raise marker are
   untouched: only the default for new installs changed. `vtc setup`'s hint
   now prints the super-admin grant (`pnm acl create --did <did> --role admin
   --claim-by 1h`, no `--contexts`) when the VTA's own DID is a
   key-role identity, and on the VTA's refusal. This holds until peers ship
   vta-sdk 0.112.0 or later and the VTC can run against a level-2 VTA
   (services slices 3–4).
   *Slice 7, as built (decisions B and C: opt-in, no restart, no new DID):*
   `vta/dids/upgrade/1.3` raises the VTA's own did:webvh or did:scid identity
   in place (VTI-KEY-147); 1.1 and 1.2 still refuse it, naming 1.3, the only
   version whose `_shared/0.4` names the ML-KEM-1024 key the raise carries.
   The layout is the `vta-key-roles` template's (VTI-KEY-196: attestation
   Ed25519 + ML-DSA-44, operational Ed25519, messaging X25519, a level-2
   update key); a caller's other `layout` is refused. Every ML-KEM-1024 key
   the document lists is carried into `messaging` with its recorded
   derivation path, under a key-derived id (VTI-KEY-150), its level-1 id
   retired. The append (`key_role_append::apply_for`) adds, for the own
   identity only: the raise marker (`webvh_store::mark_own_raised`, row
   `own_raised:<log DID>`, never removed) before anything is held; then, with
   the `retire_pending` marks of `#key-0` (unless kept), `#key-1` and
   `#sealed-transfer-0` written before the entry is held, the raise **in
   flight** from the publish (`own_identity::begin_own_raise`): every key held
   for the identity is refused at every door `own_keys_refused` guards
   (`own_secret`, the messaging SDK's resolver — DIDComm unpack and pack,
   mediator authentication — and the connect), the live session is ended, and
   `/readyz` answers 503. The publish is the one ask the refusal allows
   (`asking_the_host`); its read-back, and every later look at the host, is
   the log the host serves publicly at the DID's URL, read unsigned as a
   resolver reads it and compared whole with the base log and the base log
   plus the entry — never a `did/info` signed by a level-1 key the served
   document may no longer list. It is refused to start while an own rotation
   is pending or a switch is owed. The commit's activation batch revokes
   the level-1 records with the level-2 keys' role bindings (attestation,
   operational, messaging, update). Then #3340's switch, forced
   (`own_raise::switch_in`): the running VTA signs Trust Task replies with the
   new operational key and issues with a proof set; the level-1 material is
   retired for good. A switch that fails takes what it held out of every
   holder but **withdraws** rather than retires what it has not proved
   unlisted (`own_identity::withdraw_own_secrets`): the carried ML-KEM-1024
   key, and `#key-0` under `previousKeys: keep`, are listed under new ids, and
   the retry installs them; material a successful strict read proves unlisted
   is retired for good (`retire_withdrawn_unlisted`). The periodic pass
   compares ids only after a successful read, so a transient read error on a
   healthy raised VTA changes nothing. A raise left in flight — a publish the
   host did not confirm, a crash between publish and commit, a switch that
   never ran — is settled by `own_raise::spawn`'s supervisor from the host's
   public log: served, it is committed and switched; the base still served,
   the read is recorded beside the plan and the same entry is published
   again, with capped backoff, stopping with a `security_alert` on a declared
   refusal or after twelve failures. It is never withdrawn automatically
   (R1.1). The operator's way out of one the host will never take is `vta
   key-roles plans discard`, which for an own raise needs a recorded read of
   the host serving exactly the pre-raise log, the discard quiescence after
   the last attempt, and only then lifts the level-1 records' retirement marks
   (#3337's L-F rule); the withdrawn raise stays quarantined, a boot holds the
   keys refused until a read shows the base, and a raise that lands after all
   is taken back into flight, committed and switched in, which retires the
   level-1 keys (`own_raise::settle_withdrawn`). The generic reconciler leaves
   a held or withdrawn own raise alone (it would commit without the
   switch). `vta/dids/keys/add` refuses the own identity but an ML-KEM-1024
   key (`OWN_IDENTITY_ADD_REFUSAL`). At boot, once the marker is set, a document that cannot be
   read strictly refuses the start whatever `allow_degraded` says
   (`own_raise::refuse_boot_if_unreadable`) and `self_keys` serves no key
   rather than the level-1 convention; a held own raise is in flight again
   (`own_raise::held_at_boot`) before the own keys load. The preview carries
   what the spec's `PreviewWarning` cannot name under
   `ext["org.openvtc.own-identity-raise"]`: consumers need the SDK that
   verifies proof sets (#3328, decision D), level-2 provisioning needs
   `sign-attestation` (a super-admin), what changes in the document, and that
   the keys are refused from the publish to the switch. Not yet: a `pnm`
   command for `vta/dids/upgrade` (no client surface for it exists). Known
   limits: a raise held in flight at boot because the plan store could not be
   read, found later with nothing held and a level-1 document, keeps the keys
   refused until a restart; and a host advertising only TSP or DIDComm cannot
   take the raise, whose publish goes over HTTPS with the session ended.
10. TSP `pq` once the upstream resolver gap closes (§6.4).

## 11. Open questions

Resolved 2026-12-05: messaging fallback (D2), plain installs (D3), DID timing
(D4), store keys (D5), the proof-dropping switch (D6), plaintext-seed
installs (D7), no protected backend (D8), key-hiding constraints (D9), the
key-hiding scheme (§5.1.1, from the survey). Still open:

1. **KMS reachability from the enclave** (§5.6, deferred with the TEE work,
   D10): confirm on a live enclave
   whether the AWS SDK honours `HTTPS_PROXY`; if not, it is a defect to fix on
   its own, ahead of this work.

## Sources

- NSA advisory PDF (not machine-readable from its host):
  <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
- Secondary: <https://postquantum.com/security-pqc/nsa-post-quantum-advisory/>,
  <https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi>,
  <https://postrsa.com/nsa-immediate-pqc-transition-2026>
- W3C Quantum-Resistant Cryptosuites v1.0: <https://w3c.github.io/vc-di-quantum-resistant/>
- CNSA 2.0 TLS profile draft: <https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile/>
- draft-ietf-hpke-pq: <https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/>
- KMS `RecipientInfo`: <https://docs.aws.amazon.com/kms/latest/APIReference/API_RecipientInfo.html>
- KMS hybrid post-quantum TLS: <https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html>
- AWS SDK PQ-TLS defaults: <https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html>
- KMS ML-KEM `Encapsulate`: <https://docs.aws.amazon.com/kms/latest/APIReference/API_Encapsulate.html>
- KMS ML-DSA: <https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html>
- Nitro Enclaves concepts (KMS sessions end in the enclave): <https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave-concepts.html>
- Trail of Bits, Nitro Enclaves and KMS: <https://blog.trailofbits.com/2026/08/05/a-few-notes-on-aws-nitro-enclaves-kms-integration/>

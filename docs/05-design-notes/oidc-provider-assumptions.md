# OIDC provider: assumptions made while building

Companion to [`oidc-provider-plan.md`](oidc-provider-plan.md) and [`oidc-provider.md`](oidc-provider.md). Where the plan
says "stop and ask" or leaves a detail open, the implementer makes the most reasonable assumption and records it here,
with where it is used, the reason, and a same-tier fallback. Each entry is open to correction in review.

Last updated: 2026-12-19 (task 1a).

**What was investigated, and what was assumed.** Read and checked against the code: the `vti-witness` setup, keyring and
configuration patterns; the `vtc-service` `keys request` / `refresh` pattern; the template renderer, its validator and the
v2 `keys` block; how `provision-integration` assigns key ids to extra slots (from the published document, so the template's
fragments carry through); `vti_secrets`' backends and the plaintext opt-in; `vti_oob_server::check_link_host`. Not run: a real
provisioning against a VTA, and a real `pnm keys bundle` export (both need a VTA); the code was exercised with fixtures
that have the shapes those produce.

## Task 1a

### A1. Unlisted keys in `provider.toml`: `[store]` and `did_resolver`

- **Where:** `vti-oidc-provider/src/config.rs`.
- **Assumption:** the plan's §1.2 example has no setting for where the embedded store lives, and shows
  `did_resolver = { … }` as a placeholder. A `[store] data_dir` table is added (the store is under `<data_dir>/store`, as
  every host service does), and `[identity.did_resolver]` is `{ url = "<sidecar>" }`, optional (unset resolves locally),
  which is what `vti-witness` calls `resolver_url`.
- **Reason:** the store needs a directory; the resolver shape is what the other host services configure.
- **Fallback:** a top-level `data_dir` and `resolver_url`, as `vti-witness` writes them. Changing it is a rename.

### A2. "Secrets that are world-readable"

- **Where:** `ProviderConfig::validate_files` (test `config_refuses_world_readable_secrets`).
- **Assumption:** the plan names the test but not the rule. The rule implemented: `secrets.backend = "config_seed"` (or an
  inline `seed`) is refused because it would put the keys in `provider.toml`; and a passphrase file named by
  `secrets.encrypted_file.kek`, or the plaintext seed file (`<data_dir>/seed.plaintext`), that group or others can read is
  refused. The allow file is not checked: it holds DIDs, not secrets.
- **Reason:** those are the only secret-bearing files `provider.toml` points at.
- **Fallback:** also refuse a `provider.toml` readable by others (`setup` already writes it 0600).

### A3. Token lifetime bounds

- **Where:** `config.rs` (`MAX_CODE_TTL_SECS` 600, `MAX_TOKEN_TTL_SECS` 3600, `MAX_REFRESH_SECS` 28800, `MAX_SESSION_SECS` 86400).
- **Assumption:** the plan gives defaults and, for refresh tokens, "at most 8 h" (§1.3), but no bounds. A code lives at most 10
  minutes (RFC 6749 §4.1.2's recommended maximum); ID and access tokens at most an hour; a refresh family at most 8 hours;
  a session at most a day; `session_max_secs = 0` turns the session off. Zero is refused for the others.
- **Reason:** a typo (`code_ttl_secs = 6000`) should not quietly widen an exposure window.
- **Fallback:** drop the upper bounds and keep only the non-zero check.

### A4. Sector identifier is a host name

- **Where:** `config.rs`.
- **Assumption:** the plan's example `sector_identifier = "app.example.org"` is a host, so the check is "a host name, no
  scheme or path". OIDC Core §8.1 defines a sector identifier URI whose document lists the redirect URIs; the provider does not
  fetch one (a fetch would add an outbound request and a dependency on the app's host).
- **Fallback:** accept an `https` URL and fetch it at `check` time.

### A5. How the keyring tells the keys apart

- **Where:** `keys.rs`, `templates/oidc-provider.json`.
- **Assumption:** a `DidSecretsBundle` carries key ids, not slot names. The template gives the four keys the ids
  `#key-0` (signing), `#key-1` (ka), `#id-token-es256` and `#id-token-eddsa`, and the keyring finds each by the fragment
  of its key id and its type. The service identity key is the first Ed25519 key that is not `#id-token-eddsa`. This relies on
  `provision-integration` taking the ids from the published document (read in
  `vta-service/src/operations/provision_integration/mod.rs`, around the extra-slot loop); it has not been run against a
  VTA.
- **Fallback:** match by the public key published in the DID document (resolve the DID at setup and at `check`).

### A6. Where `getrandom` / `rand` is used, and `keys` dependencies added

- **Where:** `Cargo.toml` of the crate.
- **Assumption:** the crate takes `rand` (subject secret, request nonce; the plan's §2.3), plus four crates the plan's
  tables do not list but 1a needs, all already in the workspace root and used the same way elsewhere: `serde_ignored`
  (unknown-key refusal through `SecretsConfig`, as `vti-witness`), `anyhow`, `multibase` (private-key multicodec decoding, as
  `vta-signing`), and `vta-signing` plus `vti-oob-server` as path dependencies (`SigningSecret` to derive the public half of a
  retired key; `check_link_host`). `sha2` and `hex` are used by `store::digest_key`; `base64` by the keyring.
  `serde_json` and `tracing` are as plan §2.3. None is new to the workspace; no row is added to §2.3 beyond these.
- **Fallback:** drop `serde_ignored` and refuse unknown `[secrets]` keys by a second parse with a strict mirror struct.

### A7. `serve` and `clients new-secret` are not built in 1a

- **Where:** `main.rs`.
- **Assumption:** the plan's §1.1 lists `serve --config` and `clients new-secret` in `main.rs`, and says 1a's out of scope is
  "any endpoint". `serve` runs `check` and stops with a message naming tasks 1b and 1d; `clients new-secret` (a task 1d item in
  the plan's own list) is left to 1d. `template` (prints the embedded DID template) is added so an operator without the source
  tree can upload it.
- **Fallback:** none needed; 1d replaces the `serve` stub.

### A8. `keys import` does not resolve the DID

- **Where:** `keys.rs` (`ProviderKeyring::import`), `keys_cli.rs`.
- **Assumption:** `vtc keys refresh` resolves the DID afresh and checks each key against the document. Here, `import` checks
  the DID matches, the bundle holds a service identity key and both ID-token keys, they are usable and distinct, and replaces.
  It does not resolve the DID document (the plan's text for 1a does not ask for it, and a self-hosted log may not be republished
  yet at that moment, which the plan's own sequence allows).
- **Fallback:** add a resolver check to `check --config` (compare each stored public key with the published
  `verificationMethod`), as a later task.

### A9. Which old keys are retired

- **Where:** `keys.rs`.
- **Assumption:** only the two ID-token public keys are kept after an import (they are the ones in the JWKS); the replaced service
  identity key is not (it signs `auth/oob` steps, not tokens, and the DID document no longer lists it). The retention period is
  `tokens.id_token_ttl_secs`, the longest-lived token signed with an old key being an ID token; refreshed ID tokens are signed
  with the current key. `--drop-old-keys` drops all at once (note §3.8: on suspicion of compromise).
- **Fallback:** keep the retention at `access_token_ttl_secs` + a skew margin if clients are found to cache the JWKS longer.

### A10. Allow-list reload stamp is modification time plus length

- **Where:** `admission.rs`.
- **Assumption:** the plan says "re-read when its modification time changes". The stamp is (mtime, length), so a same-tick
  rewrite that changes the length is also seen. A same-tick, same-length edit is not seen until the next change.
- **Reason:** a content hash on every `decide` is a read per sign-in step; the stat is free.
- **Fallback:** hash the file when its mtime is within the last second.

### A11. `Dockerfile.nitro` gets one `COPY` line

- **Where:** `Dockerfile.nitro`.
- **Assumption:** `scripts/check-nitro-copies-every-member.py` (a CI check) fails unless every workspace member is copied into
  the enclave image build, so one `COPY vti-oidc-provider/ vti-oidc-provider/` line is added. This is a Dockerfile, not a crate,
  and the provider is not built into the enclave. The root `CLAUDE.md`, `RELEASING.md` and
  `docs/04-reference/workspace-engineering-notes.md` also change, for the crate table, the publish counts and the internal-crate
  list that `scripts/check-docs.py` holds to the manifests.
- **Fallback:** none; both are mechanical consequences of adding a workspace member.

### A12. Tools

- **Where:** the commands of plan §0.1.
- **Assumption:** `cargo nextest` is not installed on this machine, so the tests were run with `cargo test -p
  vti-oidc-provider --no-fail-fast`, which runs the same tests (nextest does not run doctests; there are none in 1a).
- **Fallback:** run the plan's nextest command in CI.

## Task 1c (signer, subject)

### C1. `p256` and `hmac` added to the crate

- **Where:** `vti-oidc-provider/Cargo.toml`.
- **Assumption:** both are workspace-pinned (`{ workspace = true }`) and already have rows in plan §2.3 (`p256` for the JWK
  coordinates, `hmac` for the pairwise `sub`), so adding them is tier 1 and needs no approval. `hex`, `sha2`, `base64` were
  already direct dependencies.
- **Fallback:** none needed; same tier.

### C2. A `TokenKeys` holder beside the `TokenSigner` trait

- **Where:** `signer.rs`.
- **Assumption:** the plan gives the trait (one signer per algorithm) and says "JWKS from the public JWKs, current and
  retired", but not who owns the set. `TokenKeys::from_keyring` builds three signers (`ES256`, `EdDSA`, `Ed25519`; the last
  two share the Ed25519 key and its `kid`), `signer(alg)` returns one or `None` (so `RS256`, `none` have no signer), and
  `jwks(now)` lists the current keys (the Ed25519 key once) and the retired ones with `drop_after > now`. It is rebuilt after
  `keys import`; the retired list is a snapshot, filtered by time at each call.
- **Fallback:** a `Vec<Arc<dyn TokenSigner>>` plus a free `jwks` function; same behaviour.

### C3. `keys::signing_secret` made `pub(crate)`

- **Where:** `keys.rs` (one visibility change).
- **Assumption:** the signer needs the `SigningSecret` of a delivered key, and `keys.rs` already holds the one multicodec
  decoder; a second copy would be worse than widening it inside the crate.
- **Fallback:** a `ProviderKeyring::id_token_signers()` accessor in `keys.rs`.

### C4. Retired keys are rebuilt from the multibase public key

- **Where:** `signer.rs`.
- **Assumption:** a `RetiredKey` carries `public_key_multibase`; it is read with `PublicKey::from_did_key` (which accepts the
  bare multibase), and its `kid` is the thumbprint of that key, so a token signed before a rotation names the `kid` the
  retired JWK still carries.
- **Fallback:** store the `kid` on `RetiredKey` (a keyring format change, version bump).

### C5. The `Ed25519` name signs through `sign_jws_ed25519_named`

- **Where:** `signer.rs`.
- **Assumption:** step 0b's API is used as built; the default `verify_jws` refuses an `Ed25519` token and
  `verify_jws_ed25519_named` refuses an `EdDSA` one, and the tests assert both.
- **Fallback:** list and issue `EdDSA` only (note §3.8).

### C6. Tools

- `cargo nextest` is not installed; `cargo test -p vti-oidc-provider --no-fail-fast` ran the same tests (as A12).

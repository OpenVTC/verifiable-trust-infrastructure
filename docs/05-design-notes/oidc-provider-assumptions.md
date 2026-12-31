# OIDC provider: assumptions made while building

Companion to [`oidc-provider-plan.md`](oidc-provider-plan.md) and [`oidc-provider.md`](oidc-provider.md). Where the plan
says "stop and ask" or leaves a detail open, the implementer makes the most reasonable assumption and records it here,
with where it is used, the reason, and a same-tier fallback. Each entry is open to correction in review.

Last updated: 2026-12-19 (tasks 1a, 1b, 1b', 1c, 1d and their integration, step 2, step 4 as the O entries, step 6 as the V
entries, step 5 as the R entries, step 3 and the lab fixes, the back-channel logout conformance run as the B entries).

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

## Task 1b

Investigated: `vti-oob-server`'s `OobHost` contract, `vtc-service`'s door and host, the `Spine` in `vti-trust-task-server`,
`HttpContext::with_cookies` (step 0a), the store's atomic primitives (`insert_if_absent`, `swap`, `move_if_unchanged`), the
rate-limit crate's API. Run: the full in-process exchange with real `did:key` proofs.

### A13. The compare-and-set is a one-shot row, not an in-place update

- **Where:** `store.rs` (`bind_authz`, `approve_authz`, `bind_oob_request`), `binding.rs`, `oob_host.rs`.
- **Assumption:** the plan says to set the binding, and the approval, on the authorization request's record "only if none is
  set". The store has no in-place compare-and-set on one key, so the binding is a row `<id>:bind` and the approval a row
  `<id>:approval`, each written with `insert_if_absent` (exactly one winner among racing callers). `AuthzRequest` lost
  `approved_did`, `auth_time` and `not_after` (now `AuthzApproval`) and gained `expires_at`. Task 1d's session path
  records its approval through the same `approve_authz`.
- **Reason:** atomic, no lock held across an await (root `CLAUDE.md` R1.3).
- **Fallback:** a per-keyspace async mutex around read-modify-write of one row.

### A14. Dependencies added to the crate (all already in the workspace)

- **Where:** `Cargo.toml`.
- **Assumption:** `vti-trust-task-server` and `vti-specs-core` (path), `axum`, `trust-tasks-rs`,
  `affinidi-did-resolver-cache-sdk` (plan §2.3), plus `affinidi-rate-limit` and `ipnetwork` (workspace pins), named
  directly because `vti-common`'s `rate-limit` feature does not re-export `KeyedRateLimiterState` or the CIDR type the
  trusted-proxy extractor takes (plan §2.3 says the provider does not name them). Dev: `tower`, `http-body-util`,
  `ed25519-dalek`. `vti-common` gets the `rate-limit` feature.
- **Fallback:** a small per-address bucket of our own (tier 3), and CIDRs parsed by hand.

### A15. Limits and cap values; the pending cap is a scan

- **Where:** `http.rs`.
- **Assumption:** the plan gives "per-IP limits" and "a cap of 1,000 pending requests" without numbers. The door allows a
  burst of 30 documents per address then one a second; `/authorize` (limiter held by the `Door`, charged by task 1d) a burst
  of 10 then one every 3 s. Pending requests are counted by scanning `oob_req:` rows for `Pending` records (as the
  library's own per-address count does); the rows are few and short-lived.
- **Fallback:** a counter kept beside the rows, if the scan shows up in profiles.

### A16. Door response rules

- **Where:** `http.rs`.
- **Assumption:** a `request` refused by the cookie rule is answered `permissionDenied` (403, signed) with no cookie detail
  beyond "not started from a live authorization request"; two cookies of one name is a `malformedRequest` 400; the pending
  cap is the retryable `unavailable`. Responses carry `Cache-Control: no-store`, as `vtc-service`'s. The document types served
  are the six of `vti_oob_server::URIS`; anything else is `unsupportedType`.
- **Fallback:** a vaguer common refusal for every cookie failure.

### A17. `serve` is built in 1b, and the session cookie value

- **Where:** `serve.rs`, `cookie.rs`.
- **Assumption:** `serve` (the plan's task 1a left it a stub for 1d) now runs the door and `/health`, so the door is usable
  and the sweeper (ended `auth/oob` requests, accepted ids) runs; 1d adds routes to `router`. Cookie names are
  `__Host-oidc_authz` and `__Host-oidc_session`; a session id is 256 random bits, an authorization id 128. With
  `session_max_secs = 0` no session row and no cookie are made, and the approval is still recorded.
- **Fallback:** keep `serve` a stub until 1d.

### A18. Tools

- `cargo nextest` is absent; `cargo test -p vti-oidc-provider` was run. `cargo deny` was installed in the task's temp
  directory.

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

## Task 1b' (sign-in page, QR)

Investigated: `vtc-service/admin-ui`'s `oob.ts`, `console-key.ts`, `jcs.ts` and their tests, `did_qr_svg`, the `redeem` codes of
`vti-oob-server`, `trigger_link`, `ci.yml`'s `Test (VTC admin UI)` job and the `affects` job.

### P1. `node --test` takes a glob, and the job runs Node 22

- **Where:** plan §0.1 (command), `.github/workflows/ci.yml` (`Test (OIDC provider page)`).
- **Assumption:** on Node 22 `node --test vti-oidc-provider/web/` fails ("Cannot find module"): a directory argument is read as
  a module path (it was a search root on Node 20). The command is `node --test "vti-oidc-provider/web/*.test.js"`, and the
  plan's text now says so. The job pins `node-version: "22"` (no `.nvmrc`; WebCrypto Ed25519 and globs both work there); it
  uses `actions/setup-node` at the digest the admin-UI job pins, with no `cache:` since there is no package manager.
- **Reason:** no JavaScript package (plan §0.3) means Node's own runner; the glob is what Node 22 accepts.
- **Fallback:** `cd vti-oidc-provider/web && node --test` (no argument searches `*.test.js` under the working directory).

### P2. The provider serves the page; `/authorize` (1d) calls `signin::page_response`

- **Where:** `src/signin.rs`.
- **Assumption:** the plan puts `/authorize` in 1d, so 1b' ships the page as a function (`page_response(service_name,
  service_did, link_host)`, with the headers of every HTML page) plus routes for `GET /signin/qr/{id}`, `/signin/signin.js`
  and `/signin/signin.css`, merged into the router by `serve` (`router(door).merge(signin::routes(..))`) so `http.rs` is
  untouched. The page carries the service DID and link host as `data-` attributes, rendered server-side and escaped; the script
  reads them (it needs the DID as the documents' `recipient`, and the link host to build the same trigger link as the QR).
- **Reason:** keeps 1b' out of 1d's files; the page cannot be served before `/authorize` stores the authorization request.
- **Fallback:** `Door` gains a `link_host` field and `router` registers the routes itself.

### P3. `qrcode` added to the crate

- **Where:** `Cargo.toml`.
- **Assumption:** `qrcode = { workspace = true }`; it has a row in plan §2.3 and is the workspace pin `vtc-service` uses.
- **Fallback:** none needed; same tier.

### P4. QR route limits, headers and the "held, unclaimed" rule

- **Where:** `src/signin.rs`, `src/qr.rs`.
- **Assumption:** per-address limit on the route: a burst of 20, then one every 2 s (a sign-in loads one image). A request is
  "held and not yet claimed" when `effective_state(now) == Pending` (so also not past its claim deadline); every other case,
  including a malformed id, is the same empty `404`. The image is `no-store` (it belongs to a request that ends), `nosniff`,
  `default-src 'none'`. A link over 251 bytes (VTI-LNK-081) is an internal error, not a QR. The page's policy is `default-src
  'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self';
  frame-ancestors 'none'` plus `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`; the plan names only
  `frame-ancestors` and `X-Frame-Options`, the rest only narrows what the page may do.
- **Fallback:** the plan's two headers only.

### P5. What the page does after `redeem`

- **Where:** `web/signin.js` (`runSignIn`).
- **Assumption:** the page polls `redeem` while it answers `pending` (showing `details.matchNumber`, the number the library
  delivers through the pending refusal), waits `Retry-After` (at most 10 s) on a `429`/`rateLimited`, and on anything else
  (success, `declined`, `requestExpired`, `alreadyDecided`, `requestNotFound`, `notAuthorized`, a network error) goes to
  `/authorize/resume`, which decides from the stored approval. A failure to open the request (for example the door's
  `permissionDenied` for a missing authorization cookie) stays on the page with the service's message; a page reload
  restarts through `/authorize`. There is no no-JavaScript sign-in (`K_b` lives in the browser); `<noscript>` says so.
- **Reason:** plan §4 and note §3.2 rule 6: resume decides, including for a refusal.
- **Fallback:** show declined/expired on the page and offer "Try again" instead of going to resume.

### P6. JCS vectors are checked from both sides; no cross-language signature fixture

- **Where:** `web/jcs.vectors.json`, `tests/signin.rs`, `web/signin.test.js`.
- **Assumption:** one vectors file holds inputs and the canonical text; `cargo test` checks it against `vta_signing`'s
  canonicaliser and `node --test` checks the script against it. The proof construction (config hash then document hash,
  `proofValue`) is tested in Node by verifying with WebCrypto; no Rust verification of a Node-signed document is added.
- **Fallback:** a fixed Node-signed document verified through `vta_signing::di` in a Rust test.

### P7. Tools

- `cargo nextest` is not installed; `cargo test -p vti-oidc-provider --no-fail-fast` was run (as A12).

## Task 1d (OIDC endpoints)

Investigated: the design note's §3.2, §3.5 and §3.7 rule by rule; the store's atomic primitives; the rate-limit crate's
`refuse` and `charge`; `vta_signing`'s verifiers. Run: the whole flow in-process, with a fake wallet and a cookie-jar test
client.

### D1. `/authorize` serves a placeholder sign-in page (resolved by I1)

- **Where:** `op/signin.rs` (removed in the integration merge).
- **Assumption (as built in 1d):** task 1b' (the real page, its script and the QR route) was built concurrently in
  another worktree. 1d served a minimal page (a module script `/signin.js`, a CSP allowing own-origin script) so
  `/authorize` had a response and its headers and cookie could be tested.
- **Resolved:** in the integration branch `/authorize` serves `signin::page_response` and the placeholder `PAGE`, `CSP`
  and the `/signin.js` path are gone (see I1).

### D2. Token rows carry the grant; `session_id` is the authorization request id

- **Where:** `store.rs` (`AccessTokenRecord`, `RefreshTokenRecord`), `op/token.rs`.
- **Assumption:** plan §1.3 lists "session id, client, expiry" for tokens. A refresh lives up to 8 h, far past the
  authorization request's rows (swept 10 minutes after they expire), and `/userinfo` and refresh need the DID,
  `auth_time` and `not_after`. The rows therefore carry `did`, `auth_time`, `not_after` and `family_id`; `session_id` is
  the authorization request id (a label, not a lookup). Ending the provider session ("Not me") does not revoke tokens
  already issued: they end at their own expiry, or when admission refuses the DID.
- **Fallback:** keep the grant in a separate `grants` keyspace keyed by the authorization id, kept for 8 h.

### D3. One-shot claims are marker rows; `CodeRecord.used` stays false

- **Where:** `op/rows.rs`.
- **Assumption:** as A13: the store has no in-place compare-and-set, so a code's use (`<digest>:used`), a refresh token's
  use (`<digest>:spent`) and an authorization's resume (`<id>:resumed`) are `insert_if_absent` rows, exactly one winner.
  The plan's "used flag" on the code row is represented by the marker; the field is kept for the row's shape.
- **Fallback:** a per-keyspace async mutex around read-modify-write.

### D4. Family revocation, and a 2 s race window for refresh

- **Where:** `op/rows.rs`, `op/token.rs`.
- **Assumption:** every token descends from one code; a spent code presented again revokes the family (RFC 6749
  §4.1.2), and so does a refresh token presented again. Writing the `fam:<id>` marker first, deleting the rows, and
  re-checking the marker after inserting a new token leaves nothing live in any interleaving. But the plan also asks that
  of concurrent refreshes "exactly one succeeds", and a loser that revoked would kill the winner's tokens too (zero
  succeed). So a spent refresh token presented within 2 s (`REFRESH_RACE_GRACE_SECS`) of its use is refused without
  revoking; later is a replay and revokes. A refused refresh (DID removed) also revokes its family, so a later
  re-listing does not revive it.
- **Fallback:** a grace of 0 (every loser revokes: safest, but a client retry kills its own session) or a longer one.

### D5. `subtle` is added

- **Where:** `Cargo.toml`.
- **Assumption:** `subtle` is workspace-pinned and has a row in plan §2.3 (constant-time comparison of client-secret and
  PKCE digests); it was not yet a dependency of the crate. Tier 1; no approval needed.
- **Fallback:** none needed.

### D6. `TokenKeys::verify_own`

- **Where:** `signer.rs` (task 1c's file; one additive method plus a JWK-to-key helper).
- **Assumption:** an `id_token_hint` is verified with `vta_signing::verify_jws` (or the `Ed25519`-named verifier) against
  the key the JWKS publishes under the token's `kid`, current or retired and not yet dropped, with `iss` equal to this
  issuer and `aud` a registered client. `exp` is not enforced (Core §3.1.2.2). No other JWT is ever verified.
- **Fallback:** none; it is the rule of the note.

### D7. Details the note leaves open

- **Where:** `op/authorize.rs`, `op/token.rs`, `op/userinfo.rs`, `op/discovery.rs`.
- **Assumption:** (a) the confirmation page names the app by its `client_id` (there is no display-name setting);
  (b) a session that exists but fails `max_age`, `prompt=login` or the hint comparison is not used and the wallet starts
  (or, with `prompt=none`, `login_required`); (c) a session whose DID admission refuses (or cannot answer) is deleted;
  (d) a sign-in refused by admission at resume redirects `access_denied`; (e) the session-approved approval's `not_after`
  is the session's end, which is never later than the wallet grant's; (f) `invalid_client` is `401` with
  `WWW-Authenticate: Basic` when the client tried Basic and `400` otherwise (RFC 6749 §5.2's default); (g) a spent
  authorization request is deleted on "Not me", on a refused resume and on `access_denied`; (h) `groups` is omitted when
  empty; (i) the discovery document and JWKS are `Cache-Control: public, max-age=300`; (j) `/userinfo` with the token both
  in the header and the form is `invalid_request`; (k) a repeated parameter before the client and redirect URI are
  trusted (`client_id`, `redirect_uri`) is shown on a page; elsewhere it is redirected `invalid_request`; (l) the per-address
  limit on `/authorize` is charged for every GET and POST, before parsing (the door's burst of 10, then one every 3 s).
- **Fallback:** each is a local change in the function named.

### D8. `serve` wiring and sweeper

- **Where:** `serve.rs`.
- **Assumption:** `serve` builds `OpState` from the configuration, the keyring (ID-token keys, subject secret) and the same
  admission and store the door uses, merges `op::router` into the door's router, and calls `OpState::sweep` in the
  existing 60 s loop. Authorization rows are swept 10 minutes after they expire (so a code issued at the end of the window
  can still be exchanged). `keys import` does not reload a running server's keys: restart `serve` after it.
- **Fallback:** reload the keyring on SIGHUP.

### D9. Tools

- `cargo nextest` is not installed; `cargo test -p vti-oidc-provider --no-fail-fast` ran the same tests.

## Integration of 1b' and 1d

Investigated: both branches' `lib.rs`, `serve.rs` and `/authorize`, `signin::page_response` and its headers, the
`tests/oidc.rs` client. Run: the 1b' acceptance flow in-process (below), `node --test` on the page script.

### I1. `/authorize` serves the real page; `OpSettings` carries what the page needs

- **Where:** `op/mod.rs` (`OpSettings`), `op/authorize.rs`, `serve.rs`; `op/signin.rs` removed.
- **Assumption:** `page_response(service_name, service_did, link_host)` needs three values `OpState` did not hold, so
  `OpSettings` gains `service_did`, `service_name` (from `[identity]`) and `link_host` (from `[server]`), the same
  configuration values `SigninState` and the door already use. The page keeps 1b's headers (`PAGE_CSP` with
  `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `Cache-Control: no-store`); the
  authorization cookie is appended after. The page's assets live only under `/signin/` (`signin::routes`), so there is no
  `/signin.js` route and the old path is `404`. Pages that are not the sign-in page (confirmation, errors) still go
  through `errors::html`.
- **Reason:** keeps `SigninState` and `signin.rs` untouched; one source for the three values.
- **Fallback:** `OpState` reads `service_did` and `service_name` from `door.host().settings()` and only `link_host` is new.

### I2. The 1b' acceptance test is in-process and does not run the page script

- **Where:** `tests/oidc.rs`, `task_1b_prime_authorize_serves_the_page_and_the_flow_reaches_a_code`.
- **Assumption:** the test drives `/authorize` (page, headers, cookie), the page's assets, the `request` the script would
  send (by the fake wallet, with the authorization cookie), the QR route (drawn for the held request, `404` once claimed),
  the wallet half, `/authorize/resume` and the code exchange, through the one router `serve` builds. The script's own
  behaviour (JCS, document shape, WebCrypto signing, long-poll and the resume redirect) is covered by
  `web/signin.test.js`; no browser runs both together.
- **Reason:** a headless browser is a new tool the plan does not approve (§0.3).
- **Fallback:** a Playwright or Chrome-driven lane after the maintainer approves the tool.

### I3. Tools

- `cargo nextest` is not installed; `cargo test -p vti-oidc-provider --no-fail-fast` ran the same tests.

## Step 2: safe identity (S entries)

Investigated: the claim builder (`OpState::person`, `id_token_claims`, `add_profile_claims`), the session row and
`live_session`, the CSP and asset pattern of `signin.rs`, the config validator. Run: the whole crate's tests.

### S1. The synthetic domain is never the app's own domain or a parent of it

- **Where:** `config.rs` (`check_clients`), test `a_synthetic_email_domain_is_never_the_apps_own_domain_or_its_parent`; the
  claim table in `tests/safe_identity.rs`.
- **Assumption:** plan 2b says "the synthetic address never in a configured real domain" and the note says it lives "under a
  domain the operator owns". The config has no list of real domains, so a "real domain" is taken to be the host of one of
  the client's own redirect URIs or any parent of it (a person at an app on `app.example.org` has, or may have, an address
  at `app.example.org` or `example.org`). `provider.toml` that sets such a `synthetic_email_domain` is refused at load.
  A subdomain of those (`users.signin.example.org`, the note's example) is accepted.
- **Reason:** the only way for the provider to know a real domain without a new setting. A new setting
  (`real_email_domains`) would be a configuration change the plan does not list.
- **Fallback:** a `real_email_domains` list per client that `check` compares against, with the redirect-host rule as its
  default.

### S2. What `/link` shows and how it refuses

- **Where:** `op/link.rs`, `op/authorize.rs` (`live_session` and `LiveSession` made `pub(super)`).
- **Assumption:** (a) the app's "name" is its `client_id` (as D7a; there is no display-name setting); (b) every configured
  client is listed, not only the ones the person has confirmed, because the administrator needs the `sub` before the first
  sign-in to an app; (c) "fresh" is `now - session.auth_time <= 600` (the sign-in that made the session, not the latest use
  of it), and the session must also be live and admitted (as `/authorize`); (d) anything else (no cookie, an old, ended
  or removed-person session, `session_max_secs = 0`) is the same `403` page that names no `sub`, so the page does not
  tell which; (e) the copy button needs a script, so `/link/link.js` is served under the page's own policy
  (`script-src 'self'`), the button is hidden until the script runs, and the `sub` is selectable text without it; the
  page reuses `/signin/signin.css`; (f) `GET` only.
- **Reason:** keeps the page to one source of the person (the session) and the claims code (`OpState::sub_for`).
- **Fallback:** show only confirmed clients; or a `display_name` setting on the client.

### S3. The relying-party fixture and the test harness

- **Where:** `tests/relying_party/mod.rs`, `tests/safe_identity.rs`.
- **Assumption:** the fixture is a plain Rust struct (accounts with an email, (issuer, `sub`) links, a sign-in that matches by
  link and then by `email`, with and without requiring `email_verified`), driven by the real flow's ID token merged with
  the `/userinfo` answer. `tests/safe_identity.rs` carries a trimmed copy of `tests/oidc.rs`'s harness instead of sharing it,
  so this step does not edit the file other steps touch.
- **Fallback:** move the harness to `tests/support/` and share it.

### S4. Tools

- `cargo nextest` is not installed; `cargo test -p vti-oidc-provider --no-fail-fast` ran the same tests. `cargo-deny` was
  installed into the task's temporary directory if it was missing.
## Step 4 (operations)

### O1. Metrics are in-house counters, not the `metrics` facade and its exporter

- **Where:** `vti-oidc-provider/src/metrics.rs`; plan task 4a ("using only what the workspace already uses for metrics
  (stop-and-ask otherwise)").
- **Assumption:** the workspace's metrics path is the `metrics` facade (a workspace pin) with
  `metrics-exporter-prometheus` (`vta-service` only, version `0.19` written in that crate, not a workspace pin). Both work
  through one process-global recorder, which a test binary that builds several providers cannot share, and the exporter is
  not a root pin the provider can take with `{ workspace = true }`. The provider needs eleven fixed series, so it keeps
  them as `AtomicU64`s and renders Prometheus text itself (`Metrics::render`). No dependency is added; §2.3 is unchanged.
  Labels come from two closed enums, so nothing a request carries reaches the output.
- **Reason:** no new dependency (§0.3) and per-instance counters that tests can read.
- **Fallback:** `metrics` (workspace pin) with `metrics-exporter-prometheus` as `vta-service` takes it, after the
  maintainers approve the second pin; `Metrics`' methods stay the call sites.

### O2. The metrics listener is its own socket, off by default, and unauthenticated

- **Where:** `config.rs` (`[metrics] listen`), `serve.rs`, `metrics.rs`.
- **Assumption:** "a separate listener, not public" is a second bound address in `[metrics] listen` (unset means no
  metrics). `check` refuses the public address, a non-address and port `0`. The listener serves `GET /metrics` only and has
  no authentication: it is meant for loopback or a private network (the README says so), as a Prometheus scrape normally
  is. The VTA's `/metrics` needs a login because it shares the public port; this one does not share it.
- **Reason:** the plan asks for a separate listener; a second authentication scheme for a scrape would be new surface.
- **Fallback:** a bearer token in `[metrics]`, compared in constant time as client secrets are.

### O3. Readiness covers the store, the signers and the allow list; refusal reasons are counted where they happen

- **Where:** `probes.rs`, `oob_host.rs` (`gate`, `audit`), `op/mod.rs` (`OpState::admit`), `op/token.rs`.
- **Assumption:** the plan's "store open, signer loaded, allow list readable" is the store check of
  `vti_common::health` (`ReadinessProbe`, so `/livez` fails only for a poisoned store, as the VTA's and VTC's do), a flag
  that the ID-token signers were built at start, and `AllowList::load_error`. A missing allow file is an empty list and
  counts as readable (the provider is closed, not broken); a file that does not parse is not ready. A refusal is counted
  once where it is made: at the `auth/oob` gate and at the OIDC steps' admission call (`not_allowed`,
  `admission_unavailable`), and at the audit stages `declined`, `expired`, `cancelled` and `proofFailed`. A removed DID
  can therefore add one count at each step that meets it; the series says how often admission refused, not how many
  people.
- **Reason:** the least new code that follows the sibling services and fits the closed set of reasons.
- **Fallback:** count only at the first refusal of an authorization request (needs a per-request flag in the store).

### O4. Audit stays the structured log line, on its own `tracing` target

- **Where:** `oob_host.rs` (`audit`).
- **Assumption:** note §3.3 defines `audit` as a structured log line per event, DIDs as references and never tokens;
  that exists since task 1b. Step 4 gives it the target `vti_oidc_provider::audit` so an operator can route or keep it
  apart (`RUST_LOG=vti_oidc_provider::audit=info`), and adds no store. Its fields are unchanged.
- **Reason:** the note asks for no more; a chained audit store (`vta-audit`) is another crate's contract.
- **Fallback:** write the same fields to a `vti-common` audit chain.

### O5. A restore is the secret store and the allow file; the provider's own store is not restored

- **Where:** `tests/restore.rs`, README "Backup".
- **Assumption:** the acceptance "a restore from backup keeps every `sub`" is tested by copying the secret store's file
  into a new directory with no provider store and checking that every pairwise `sub` is equal, and by restoring the allow
  file with its `previous_dids`. The `seed.plaintext` file stands for the backend under test; other backends are backed up
  by their own tools (keyring export, cloud secret versions).
- **Reason:** plan §1.3 says nothing in the store needs a backup; sign-ins in flight at the time of a restore fail and
  are started again.
- **Fallback:** none needed; a deployment that does restore the store loses nothing by it.

## Step 5 (back-channel logout, R entries)

### R1. One keyspace, one row per (session, client), and the row is also the pending delivery

- **Where:** `store.rs` (`LOGOUT_SESSIONS`), `logout.rs` (`LogoutRecord`).
- **Assumption:** plan 5a asks for "a record of which `sub` and `sid` each client was given, kept for that longest
  session" and 5b for retry after a failure. Both are one row, keyed `<sid>:<client_id>`: live while the person is signed
  in (`ended_at` empty), then, once a logout is decided, carrying `attempts` and `next_attempt_at` until it is delivered or
  given up on. A row whose logout was decided is never revived by a later ID token for the same session. The store is
  scanned whole (as the sweeper already scans `sessions` and the token keyspaces), which is fine at the scale of an
  allow list.
- **Reason:** one write path, restart-safe retry, no second keyspace for step 6's sibling work to collide with.
- **Fallback:** a second keyspace for the pending deliveries, with `LogoutRecord` unchanged.

### R2. `sid` is a provider-session id of its own, and a sign-in always has one

- **Where:** `oob_host.rs` (`complete`), `store.rs` (`AuthzApproval.sid`, `SessionRecord.sid`,
  `RefreshTokenRecord.sid`), `op/token.rs` (`issue`).
- **Assumption:** `sid` is 128 random bits generated when the wallet's approval is recorded, written to the approval and
  to the provider session, copied by `approve_from_session` for a later app in the same session, and carried by refresh
  tokens so a refreshed ID token has the same `sid`. It is not the session cookie's value (a secret) nor a digest of it.
  With `tokens.session_max_secs = 0` there is no provider session, but the approval still has a `sid`, so the app can be
  logged out. A row written before this step has none (serde default empty): its ID tokens carry no `sid` and nothing is
  recorded for it. The claim is in every ID token (OIDC Core allows it); the discovery flags are always `true`.
- **Reason:** Back-Channel Logout 1.0 §2.1 asks for a `sid` an app can match; a cookie digest would let anyone holding
  the cookie compute it.
- **Fallback:** the digest of the session id, as the keyspace key already is.

### R3. The longest session is a required per-client setting, 1 second to 30 days

- **Where:** `config.rs` (`backchannel_logout_session_secs`, `MAX_LOGOUT_SESSION_SECS`).
- **Assumption:** the plan's own assumption (an app's longest session can be stated in its client entry) holds. It is
  required whenever `backchannel_logout_uri` is set (no default: a wrong guess would drop records while the app's session
  still runs), refused without a URI, and capped at 30 days. The record's lifetime counts from the last ID token issued
  under that `sid` (a refresh extends it). `backchannel_logout_session_required` is accepted for registration parity
  and defaults to `true`; it changes nothing, because `sid` is always sent.
- **Reason:** the plan; an explicit number is what an operator can read off the app's configuration.
- **Fallback:** the plan's: a provider-wide limit (`tokens.refresh_token_max_secs` plus the app's session), with no
  per-client key.

### R4. Outbound HTTP uses `vta_sdk::http`, and the URI is vetted at load and at send

- **Where:** `config.rs` (`check_logout`), `logout.rs` (`HttpTransport`).
- **Assumption:** the workspace's SSRF pattern is `vta_sdk::http`: `guard_foreign_url` before the request, then
  `foreign_fetch_client_for` (no redirects, no proxy, a resolver that vets every answer, timeouts), under
  `EndpointPolicy::process_default()`, so the one workspace opt-in (`VTA_ALLOW_PRIVATE_ENDPOINTS`) is the only way to reach a
  private or loopback app. `check` and the loader refuse a URI the same guard refuses, so a mistake is found at start, not
  at the first removal; the guard runs again at send. The body is not read, only the status; the form body is built with
  `url::form_urlencoded` (reqwest's `form` feature is not on in the workspace). `vta-sdk`'s `http` feature was already
  enabled through `provision-client`; no crate is new to the workspace or the lock file.
- **Reason:** one outbound policy for the workspace; the URI is operator-supplied, but an operator mistake must not reach
  the metadata service.
- **Fallback:** a per-client opt-in for a private app, still through the same client.

### R5. Retry: five attempts, at 30 s, 2 min, 10 min and 1 h, each a new token

- **Where:** `logout.rs` (`MAX_ATTEMPTS`, `BACKOFF_SECS`, `classify_status`).
- **Assumption:** retried: no connection, a timeout, `408`, `429`, `5xx`, and a signing fault. Not retried: any other
  status (including `400`, which Back-Channel Logout 1.0 §2.8 uses for a token the app rejects, and any redirect), and a
  URI the address policy refuses. The schedule lasts about 72 minutes; a record also ends at its `expires_at`. Every attempt
  signs a new token with a new `jti` and `iat`/`exp`, so a retry is never an expired or replayed token.
- **Reason:** "bounded retry, only after a failure that may pass" (plan 5b); the numbers are ours.
- **Fallback:** other numbers in two constants.

### R6. The sweeper asks `standing` every 15 seconds, and `AllowList::standing` looks at the file's stamp first

- **Where:** `logout.rs` (`LogoutSweeper`, `SWEEP_EVERY`), `admission.rs` (`AllowList::standing`), `serve.rs`.
- **Assumption:** the plan says an allow-list removal is "checked at start and whenever the list is reloaded". Nothing
  reloads the list unless a sign-in or `/readyz` probe happens, so a sweeper that only read the cached list would miss an
  edit made while no one signs in. `AllowList::standing` therefore calls `refresh()` first: a `stat`, and a read only after
  the file changed, which is what `decide` does. The VTC note §6.1 calls `standing` "local, no I/O"; for the VTC source it
  stays so (a snapshot read), and for the allow list it is that stat. The sweeper runs once at start, then every 15 s, and
  asks about each person a live record names once per pass. A removal is therefore seen within 15 s of a file edit and
  within `refresh_secs` + 15 s of a VTC removal, matching the VTC note's latency line.
- **Reason:** the acceptance (a removed DID produces a token) must hold without a sign-in in between.
- **Fallback:** the sweeper calls `decide`, which refreshes the list (and for the VTC does a live read, so only for the
  allow list).

### R7. The logout token's shape, and `TokenSigner::sign_typed`

- **Where:** `logout.rs` (`logout_token`), `signer.rs`.
- **Assumption:** header `typ: logout+jwt` (the plan; RFC 8725 §3.11 explicit typing), `kid` and `alg` from the key;
  claims exactly `iss`, `aud` (the `client_id`, a string), `iat`, `exp` (`iat` + 120 s), `jti` (128 random bits), `sub`,
  `sid`, `events` with the one member `http://schemas.openid.net/event/backchannel-logout`, never a `nonce`, `auth_time`,
  `groups`, `email` or a DID. It is signed with the client's `id_token_signed_response_alg`. `TokenSigner` gains
  `sign_typed(typ, claims)`; `sign` became a provided method that calls it with `JWT`, so every existing call is
  unchanged and there is still no JWS code in the crate (only `vta_signing` calls).
- **Reason:** Back-Channel Logout 1.0 §2.4 and §2.6; the plan.
- **Fallback:** none needed.

### R8. What ends a session early

- **Where:** `op/authorize.rs` (`resume_post`), `logout.rs`.
- **Assumption:** the early ends of a provider session the provider learns of are "Not me" (which deletes the session; the
  apps given that `sid` are told) and a definite withdrawal of the person (found by the sweeper). Not acted on: a session
  deleted by `live_session` because admission answered "no" (that answer can be `Unavailable`, which is never definite;
  the sweeper decides from `standing` instead), a session that simply expires, and a person signing out in an app (RP-initiated
  logout is out of scope, note §1). A session removed for a withdrawn person logs out every app given that person's
  `sub`, whichever `sid`.
- **Reason:** the acceptance and the VTC note's "never `Unknown`" rule.
- **Fallback:** also log out on expiry of the provider session (it would end apps that outlive it by design).

### R9. Pending logouts are not backed up

- **Where:** README section 12.
- **Assumption:** the provider's store is ephemeral (step 4, O5), so a restore loses the records and pending deliveries; a
  person removed during the outage is refused at every provider step but not logged out of apps that had sessions.
- **Reason:** adding the store to backup contradicts O5.
- **Fallback:** document `logout_sessions` as a thing to restore.

### R10. The merge of steps 4 and 6 needed three repairs

- **Where:** `config/tests.rs`, `probes.rs`, `serve.rs` and the crate `CLAUDE.md` (the `fix:` commit); the README's section numbers, which the merge had duplicated,
  were renumbered with step 5's section.
- **Assumption:** step 4's `Probes` took an `AllowList` and step 6's `serve` builds any `Admission`; `Probes::new` now takes
  an `AdmissionReadiness` (`From<Arc<AllowList>>` and `From<Arc<VtcMembers>>`, whose `ready()` step 6 had already written
  for `/readyz`), so `allowList` in the body reports the configured source. Nothing in `tests/ops.rs` changed.
- **Reason:** the smallest change that builds both.
- **Fallback:** a `ready()` method on the `Admission` trait.

## Step 6: admission from VTC membership (V entries)

Made while building tasks 6b-0 to 6f of [`oidc-provider-plan.md`](oidc-provider-plan.md) from
[`oidc-provider-vtc-admission.md`](oidc-provider-vtc-admission.md), which the maintainers have not yet accepted. Each
entry is where, the assumption, the reason and a same-tier fallback.

### V1. The design is built as written, with option A of its §11 (the empty-ceiling custom role)

- **Where:** the whole of step 6; no VTC change anywhere.
- **Assumption:** the provider's VTC entry is an administrative entry holding a custom role with an empty ceiling and an
  empty approve scope (note §3). The design's own recommendation; the choice is the community owner's and cannot be
  settled by reading code.
- **Reason:** no VTC release is needed, and nothing in the provider depends on the choice beyond the two reads behind
  `MemberSource`.
- **Fallback:** option B (a narrow `members/status` read at the VTC) replaces `ClientSource` only.

### V2. `show_member` is added to `vtc-client` (task 6b-0), additive, and goes through `send_task`

- **Where:** `vtc-client/src/lib.rs` (`task::MEMBERS_SHOW`, `VtcClient::show_member`), tests in `src/send.rs`.
- **Assumption:** a change to another crate is acceptable when additive (one constant, one method, no version edit).
  The plan makes it a stop-and-ask item; the autonomy instruction was to assume.
- **Reason:** the design note said "through the same `document` path as `list_members`". That path turns a declared
  `notFound` into an untyped session error over TSP and DIDComm; `send_task` types it on every transport and checks the
  payload against the pinned schema. The provider needs `notFound` to be the one definite "no".
- **Fallback:** the provider calls `send_task(MEMBERS_SHOW, ...)` itself and decodes `{ member }`, with no change to
  `vtc-client`.

### V3. `[vtc]` beside `source = "allow_list"` is refused; the VTC DID is checked for shape, not resolved, by `check --config`

- **Where:** `config/vtc.rs` (`check_admission`), `check.rs`.
- **Assumption:** the note says `allow_file` and `[vtc]` are "not both active". Read strictly: `source = "vtc"` with an
  `allow_file`, and a `[vtc]` table with `source = "allow_list"`, are both refused (a dormant `[vtc]` hides a
  mistake). `check --config` makes no network call, so "the VTC DID resolves" moves to `check --online` (task 6e).
- **Reason:** one admission source per provider; resolution is I/O.
- **Fallback:** allow the dormant `[vtc]` table; resolve in `check --config` with the provider's own resolver.

### V4. `MemberSource` has `list` (a whole walk), not `list_page`

- **Where:** `vtc/source.rs`.
- **Assumption:** `vtc-client`'s `list_members` follows the cursor itself and returns every row or an error, so the
  trait is `list() -> Result<Vec<Member>, SourceError>` and "replace only on a complete walk" holds by type.
- **Reason:** paging inside the client is the client's job; a page-level trait would reimplement it.
- **Fallback:** a `list_page(cursor)` method over `send_task(MEMBERS_LIST, ...)` if per-page progress is wanted.

### V5. No retry of `show` in the provider

- **Where:** `vtc/members.rs` (`decide`).
- **Assumption:** the note's "one retry" is dropped: retry has exactly one owner per failure domain
  (`VtaClient::idempotent` and the messaging layer; root `CLAUDE.md`), and a hand-rolled loop is the named mistake. A
  timeout or failure is `Unavailable`; the person retries.
- **Reason:** root `CLAUDE.md` "Retry has exactly one owner".
- **Fallback:** one retry of a read-only `show` is safe by its idempotence; add it if sign-ins fail on blips.

### V6. The VTC client is connected lazily and kept; `tsp` is on

- **Where:** `vtc/adapter.rs`, `Cargo.toml` (`vtc-client` with feature `tsp`, which implies `didcomm`).
- **Assumption:** the first read connects (`connect_resolved`, with the provider's secrets bundle as the identity; for
  `transport = "https"`, `with_key`, with the key the provider's own DID document lists, so that DID is resolved) and the
  client is kept for later reads, so a VTC that is down at start is reached when it returns; `/readyz`
  (via `VtcMembers::ready`) says not ready until a refresh succeeds. A failed connect is retried on the next read, not
  cached. The session is closed on drop.
- **Reason:** the note's "not ready until the first refresh"; avoids a start-up failure for a transient outage.
- **Fallback:** connect at start and refuse to start on failure.

### V7. A refusal of the provider's own entry is recognised from the error text

- **Where:** `vtc/adapter.rs` (`classify`).
- **Assumption:** HTTP 403, or `permissionDenied` in a refusal document or a session error, is `SourceError::Denied`
  (logged as an error naming the entry; readiness fails). Everything else is `Failed`. Both are `Unavailable` to
  `decide`; the split changes only the log and readiness.
- **Reason:** `VtcError` has no typed `permissionDenied`.
- **Fallback:** treat every failure as `Failed`.

### V8. Until task 6d, `subject_key` is the normalised DID

- **Where:** `vtc/members.rs` (`subject_key`).
- **Assumption:** a member keeps a `sub` tied to their DID as the allow list does; the continuity ledger (6d) replaces
  the function. DIDs are normalised with `vta_sdk::did_scid::identity` (no fragment, no `did:scid` source) for the
  snapshot and for `decide`.
- **Reason:** 6c is not blocked on 6d.
- **Fallback:** none needed; 6d is the same-tier completion. **Superseded in 6d:** `VtcMembers` takes a `ContinuityStore`.

### V9. Join time is compared as the parsed instant, not the wire string

- **Where:** `vtc/source.rs` (`Member::joined_at`), 6d's continuity digest.
- **Assumption:** `vtc-client` parses `joinedAt` to a `SystemTime`; the continuity id (note §5) is taken over its
  seconds and nanoseconds since the epoch, not the RFC 3339 string.
- **Reason:** the client does not return the string; the instant is as stable across a rotation.
- **Fallback:** add the raw string to `MemberRecord` (another additive `vtc-client` change).

### V11. The continuity file is read at start-up, not reloaded

- **Where:** `vtc/continuity.rs` (`load_continuity_file`), `serve.rs`, `check.rs`.
- **Assumption:** `[vtc] continuity_file` is parsed (duplicate DIDs refused) once at start-up and by `check --config`;
  a change needs a restart. A file that does not parse stops the start. A file entry that contradicts a ledger row makes
  that DID fail closed (`subject_conflict`).
- **Reason:** the file only matters for the first sight of a member, and a contradiction should be loud once, not
  re-evaluated per request.
- **Fallback:** reload on a changed modification time as `AllowList` does.

### V12. A member who gains a slot keeps their `sub`

- **Where:** `vtc/continuity.rs` (`resolve`).
- **Assumption:** a DID first seen with no slot (id `did:<did>`) and later with one inherits the `subject_key` it had,
  rather than being refused as `subject_conflict`. The DID tied to the older id is repointed to the new continuity.
- **Reason:** adding a slot is not a different person; refusing would lock a member out for an event the member did not
  cause.
- **Fallback:** refuse it and make the operator name the DID in the continuity file.

### V10. Tooling

- `cargo test` (no nextest, not installed). Heavy runs queue through `heavy-run.sh` one at a time, so each was a
  combined fmt, clippy and test script.
## Task 1e (lab run)

Companion to [`oidc-provider-lab-results.md`](oidc-provider-lab-results.md). The note above says a real provisioning against a VTA and a real
`pnm keys bundle` export were not run; this run did the first (it works, with a VTA that serves `provision/integration` 0.5) and found the
second refused over REST (F4).

### L1. The VTA is a host binary built from this checkout, not the pinned image

- **Where:** `vti-oidc-provider/lab/lab.sh` (`VTA_BIN`), `lab/RUNBOOK.md`.
- **Assumption:** the lab runs `vta` 0.106.0 built from the same commit as the provider.
- **Reason:** the image `openvti-starter` pins (0.100.0, ref `0faeda7d`) serves `provision/integration` 0.3 and this client dispatches 0.5, so `setup` fails (F2); no newer image was looked for beyond the local tags and `pins.json` (the registry was not searched), and an image build takes about 18 GB of RAM and 12 to 25 minutes; a `cargo build` of the binary reuses the provider's compiled dependencies.
- **Fallback:** build an image from a ref that serves 0.5 with `openvti-starter` (`npm run images:build vta`) and run `lab.sh` with `VTA_BIN` unset.

### L2. The wallet is a scripted did:key stand-in, and the browser is the production page script under Node

- **Where:** `lab/node/oob.mjs`.
- **Assumption:** a did:key persona that signs `claim`, `identify`, `prove`, `grant` (assertionMethod) and `respond` exercises the provider's `auth/oob` host as a wallet would; the page's own `runSignIn` is the browser.
- **Reason:** Keyring is a phone app and no phone is on this host; the plan allows a lab without one only as "as far as it can be done".
- **Fallback:** Keyring with the persona, same cases; or the step-3 conformance harness's in-process wallet. No real-wallet result is claimed anywhere.

### L3. The OIDC client is a generic Node client

- **Where:** `lab/node/oidc-client.mjs`.
- **Assumption:** a code-flow client with PKCE S256 and `client_secret_basic` stands in for `mod_auth_openidc`.
- **Reason:** the plan's own fallback ("any OIDC client the lab already runs"); `mod_auth_openidc` needs an image to pull or build and HTTPS to a DNS name.
- **Fallback:** the `mod_auth_openidc` container, when the lab has HTTPS.

### L4. Plain HTTP on loopback with the issuer's `Host` and `Origin`; clients behind `trusted_proxies`

- **Where:** `lab/node/http.mjs`, `lab/lab.sh` (`trusted_proxies = ["127.0.0.1/32"]`).
- **Assumption:** `public_url = https://oidc-lab.test`; the listener is plain HTTP on 127.0.0.1; the driver sends `Host: oidc-lab.test` and `Origin: https://oidc-lab.test` and a distinct `X-Forwarded-For` per browser.
- **Reason:** no TLS terminator or DNS name here; the per-address rate limits (10 `/authorize` per burst) would otherwise stop the case run.
- **Fallback:** a Caddy container in front (images are local) with a hosts entry.

### L5. A shortened copy of the template is uploaded; the crate's template is untouched

- **Where:** `lab/lab.sh` (`up`).
- **Assumption:** the lab may upload a copy with a shorter `description` when the VTA refuses the shipped one (F1).
- **Reason:** the lab may touch only new files under `vti-oidc-provider/lab/`; the fix belongs to the crate.
- **Fallback:** the maintainer shortens `templates/oidc-provider.json` (and the lab uploads it as is).
- **Update (X3):** the maintainer shortened the template (finding F1 fixed); the lab's fallback is now only for an older checkout.

### L6. The secret store is the plaintext backend

- **Where:** `lab/lab.sh` (`allow_plaintext = true`).
- **Assumption:** `backend = "plaintext"` with `allow_plaintext = true` in a mode-0600 lab directory.
- **Reason:** the host is headless; the OS keyring is not available, and the lab is disposable.
- **Fallback:** `encrypted_file` with a passphrase file.

### L7. The key hand-off runs without a rotation, on the VTA host

- **Where:** `lab/rotate.sh`.
- **Assumption:** `vta keys bundle` (after `vta unseal`) stands in for `pnm keys bundle`; the keys are not rotated.
- **Reason:** the VTA refuses `pnm keys bundle` over REST (F4) and no CLI rotates a DID's keys (F4).
- **Fallback:** DIDComm or TSP with a mediator for `pnm keys bundle`; the rotate-keys Trust Task sent by a small client.

### L8. Step 2 (a vault entry for the provider DID) is not run

- **Where:** plan 1e step 2.
- **Assumption:** it applies only to a wallet backed by a VTA persona; the stand-in has none.
- **Reason:** nothing to give an entry to. Note G3 stays open for a real wallet.
- **Fallback:** run it with Keyring and its VTA.

### L9. The allow file is written before `serve`, and one `decide` call refreshes it

- **Where:** `lab/lab.sh` (`write_allow`), `lab/node/cases.mjs` (`poke`).
- **Assumption:** the case run works around F3 so the other cases can run, and records F3 as its own failing case (C03b).
- **Reason:** with the cache only refreshed by `decide`, a DID added after start cannot sign in.
- **Fallback:** restart `serve` after each allow-file edit.
## Step 3 (conformance harness and suite run)

Assumptions made building and running step 3. The H prefix is this step's; steps 2, 4 and 6 use their own.

### H1. A live session reaches the layer as a redirect, not a confirmation page

- **Where:** `vti-oidc-provider/conformance/src/wallet.rs`.
- **Assumption:** the plan says that when `/authorize` "returns the confirmation page" the layer posts "Continue". The
  production handler does not return a page there: with a live provider session it answers `302 /authorize/resume` (and the
  browser then loads the confirmation). The layer therefore treats a `302` to `/authorize/resume` that sets the
  authorization cookie as the live-session case, skips the wallet, and posts "Continue" with the cookies; it does not fetch
  the confirmation page (the form's `authz_id` is the cookie value).
- **Reason:** read in `op/authorize.rs`; matches the plan's intent (the suite's second authorization in a two-authorization
  test sees the session) and adds no route.
- **Fallback:** the layer also does `GET /authorize/resume` and parses `authz_id` from the page.

### H2. The harness runs in a container; the host firewall refuses the docker bridge

- **Where:** `conformance/scripts/run-suite.sh`.
- **Assumption:** a harness process on this host was refused ("connection refused", the harness was listening) from
  containers, so the runbook runs the harness binary in a container (`ubuntu:26.04`, `HARNESS_IMAGE`, same glibc as this
  host) on the suite's network, behind a Caddy TLS terminator aliased to the issuer host. The test certificate is a
  self-signed RSA cert made by `openssl` for the terminator only; it is the TLS certificate of a test host, not a provider
  key, and no RSA reaches the provider (`cargo tree -i rsa` finds nothing).
- **Reason:** investigated, not assumed: the same request from the host to `127.0.0.1:18080` succeeded.
- **Fallback:** a host-side firewall rule for the bridge, or build the harness inside the container image.

### H3. New tools

- **Assumption:** allowed by the run's autonomy, recorded here: `cargo-deny` 0.22.3 (prebuilt release binary from the
  project's GitHub release, in the temp directory); a Python venv with `httpx` and `pyparsing` (the suite's own runner
  `scripts/run-test-plan.py` needs them); the suite's published images `registry.gitlab.com/openid/conformance-suite` and
  `.../nginx` (`latest` on 2026-12-19; digests are in `suite-images.json` of the run directory) and `mongo:6.0.13`,
  `caddy:2.10-alpine`, `ubuntu:26.04`; a shallow clone of `gitlab.com/openid/conformance-suite` for the runner. None is a
  dependency of the repository.
- **Fallback:** the suite built from source with `mvn` (not tried).

### H4. The harness lifts the door's per-address limits

- **Where:** `conformance/src/app.rs`.
- **Assumption:** one suite run makes hundreds of authorizations from the TLS terminator's single address, so the harness
  builds the door with `Door::with_limits` and no per-address limit (the same constructor `tests/oidc.rs` uses). Every other
  setting is the production default (`TokensConfig::default()`, the default session lifetime, `MAX_PENDING_REQUESTS`).
- **Reason:** the production limits (10 `/authorize` per 3 s burst) would fail the suite for a reason that is not a defect.
- **Fallback:** trust the terminator's address through `trusted_proxies` and send a distinct `X-Forwarded-For` per test.

### H5. A third static client, `client2`

- **Where:** `conformance/plans/basic.json.in`, `harness.toml.in`.
- **Assumption:** the plan names two clients (basic and post). `oidcc-refresh-token` fails with "Definition for client2 not
  present in supplied configuration" without a second client, so a third, `basic2` (same settings as `basic`), is registered.
  Both `basic` and `basic2` have `refresh_tokens = true`; `post` has not.
- **Fallback:** report `oidcc-refresh-token` as not run.

### H6. Two tests expect the provider's error page

- **Where:** `plans/basic.json.in` (`override`).
- **Assumption:** `oidcc-ensure-registered-redirect-uri` and `oidcc-ensure-request-object-with-redirect-uri` send an
  unregistered redirect URI, which the provider answers with its own `400` error page and never redirects (RFC 6749
  §4.1.2.1). The suite's browser must see that page to take the snapshot the test asks for, so those two tests carry a
  browser override waiting for the page's text ("not registered for this application"). Their result is `REVIEW`, the
  suite's value for "a person must look at the screenshot".
- **Fallback:** none needed; `REVIEW` is the normal outcome of these tests for any provider.

### H7. Two tests wait for a screenshot of a login screen the harness does not show

- **Where:** `plans/basic.json.in` (`override`), `expected-results.md`.
- **Assumption:** `oidcc-prompt-login` and `oidcc-max-age-1` end by asking for a screenshot of the login screen; the
  harness plays the page, so there is none. Without an override both stay `INTERRUPTED` after every functional check has
  passed. The override lets the browser snapshot the suite's own callback page instead, so the unattended run finishes.
  That snapshot is **not** certification evidence; the real page is covered by the lab run (task 1e).
- **Fallback:** report both as "all checks passed, screenshot step not completed".

### H8. The start-up guard checks the file the provider reads

- **Where:** `conformance/src/app.rs`, `fixtures.rs`.
- **Assumption:** the harness writes its allow list as the production file format, reads it back through the production
  `parse_allow_list`, and refuses to start unless every `did` and `previous_dids` entry is a `did:key` that process
  generated (a test config field, `extra_allow_dids`, exists so tests can show the refusal; the binary's own file never
  uses it). A DID is generated at each start, so there is no supported way to name one in advance.
- **Fallback:** an `--allow-file` option whose entries must equal the generated set.

### H9. The page's `redeem` long-poll is not reproduced

- **Where:** `conformance/src/wallet.rs`.
- **Assumption:** the layer sends `claim` before the first `redeem`, so `redeem` answers `pending` with the match number at
  once (state `claimed` with the number owed) instead of holding for up to 25 s, as `vti-oob-server`'s own test flow does.
  The production code is unchanged and the 25 s hold is covered by `vti-oob-server`'s tests.
- **Fallback:** run the first `redeem` concurrently and read the number from its reply.

### H10. Key rotation (`oidcc-server-rotate-keys`) is not in the Basic or Config plans run here

- **Assumption:** that module is not in `oidcc-basic-certification-test-plan` or `oidcc-config-certification-test-plan` in the
  suite version run, so no rotation is exercised by the suite; task 3d's own test covers rotation.
- **Update (X1):** F3 is fixed; the `poke` workaround is removed from the case run.

## Lab fixes (X entries)

Made while fixing the findings of the task 1e lab run ([`oidc-provider-lab-results.md`](oidc-provider-lab-results.md)); X is used because the lab's F numbers are findings, not assumptions.

### X1. `known` refreshes the allow list itself

- **Where:** `vti-oidc-provider/src/admission.rs` (`Admission for AllowList`, `known`), finding F3.
- **Assumption:** a `stat` per `known` call (once per `prove`) is cheap enough to run on the request path, as `decide` already does; `known` stays synchronous.
- **Reason:** design note 1.3 and A10: the list reloads when the file's modification time or length changes. Investigated in code: `refresh` is the same call `decide` and `/readyz` make.
- **Fallback:** refresh on a timer in `serve` and leave `known` cache-only.

### X2. The template's schema limits are those of `create/3.4`

- **Where:** `vti-oidc-provider/src/setup/tests.rs` (`the_template_is_within_the_vta_schema_limits`), finding F1.
- **Assumption:** the limits in `vti-specs-vta/trust-tasks/vta/did-templates/create/3.4.bundle.json` (description 1,024, name 64 and `^[a-z0-9-]+$`, `requiredVars` 64, `methods` 32, algorithms 16) are the ones the VTA enforces; the lab saw only the description limit, on 3.1.
- **Reason:** read from the schema in this repo; the VTA's own built-in test checks the same 1,024.
- **Fallback:** keep only the description check.

### X3. The description drops detail, not meaning

- **Where:** `vti-oidc-provider/templates/oidc-provider.json`, finding F1.
- **Assumption:** shortening from 1,317 to 828 characters by tightening the wording (same four slots, services, constraints) is acceptable; the long form lives in design note 3.4.
- **Reason:** `pnm did-templates create` refuses over 1,024.
- **Fallback:** move more of the text to the note and keep a one-line description.

### X4. A temporary repair of the integration branch's merge

- **Where:** `vti-oidc-provider/src/config/tests.rs` (a merge of steps 4 and 6 left a test unclosed) and `src/serve.rs` (`Probes::new` takes an `Arc<AllowList>`, `build_admission` returned a trait object).
- **Assumption:** the base branch did not compile, so a minimal repair was made to run the tests: probes get the allow list for the allow-list source, and an empty list (always ready) for the VTC source. This is a stand-in; the step 6 branch owns the real wiring and may drop this commit.
- **Reason:** nothing could be tested otherwise.
- **Fallback:** drop the commit when the integration branch is fixed.

### X5. The offline export command line in the README is the lab's

- **Where:** `vti-oidc-provider/README.md` section 4, finding F4.
- **Assumption:** `vta keys bundle -c <config> --context <context> --recipient <file>` and the unseal steps are as `lab/rotate.sh` ran them on 2026-12-19; not re-run here.
- **Reason:** that run's `rotate.sh` worked end to end against the real VTA.
- **Fallback:** the DIDComm or TSP route with a mediator.

### X6. F2 is recorded, not fixed

- **Where:** plan section 7, lab results F2.
- **Assumption:** the pin belongs to `openvti-starter` (its `docs/PINS.md`: never edit tags by hand elsewhere); this work does not touch it.
- **Reason:** instruction and repo convention.
- **Fallback:** a pin bump PR in `openvti-starter`.

## Task 3d (key rotation test; K entries)

### K1. The rotation test restarts the provider in process, from an imported keyring

- **Where:** `vti-oidc-provider/tests/oidc.rs` (`restart_with`).
- **Assumption:** `keys import` runs on a stopped provider and `TokenKeys` is built at start, so the test imports a second bundle
  into a `ProviderKeyring` with `import` (the call `keys import` makes after opening the sealed bundle), builds a new `OpState`
  from `TokenKeys::from_keyring` over the same store, allow list and subject secret, and swaps the router. The sealed hand-off
  itself (`open_sealed`, the digest check) is covered by the unit tests in `keys/tests.rs`, not repeated.
- **Fallback:** drive `keys_cli::run_import` against a file secret store and a sealed bundle, then rebuild from `load`.

### K2. The rotated bundle replaces every slot with a new seed, keeping the key ids

- **Where:** `tests/oidc.rs` (`rotated_bundle`).
- **Assumption:** this is the shape of a VTA rotation (note §3.8; the export carrying every slot is itself an assumption of
  the note, read not run, and the lab run 1e did not rotate). The test proves the provider's side only.
- **Fallback:** a lab run of `rotate_did_webvh_keys` followed by `pnm keys bundle` (task 1e's open item).

### K3. Time is passed in, not waited for

- **Where:** `tests/oidc.rs`.
- **Assumption:** `import` takes `now` and `TokenKeys::jwks` / `verify_own` take `now`, so "until the token expires" and "after
  `drop_after`" are checked at `t0 + id_token_ttl_secs - 1` and `t0 + id_token_ttl_secs`, with no sleeping. The JWKS served over
  HTTP is checked at the real time (inside the window).
- **Fallback:** a configurable clock in `OpState`; not worth a production change.

### K4. "Fail closed between the rotation and the import" is not tested here

- **Assumption:** that window is the VTA publishing a DID document the provider's `auth/oob` signing key no longer matches; the
  failure is the wallet's (it resolves the DID and rejects the step signature), not provider code, so a provider test would
  assert nothing the provider decides. The lab run (1e) covers the wallet side when it rotates for real.
- **Fallback:** a `check --config` resolver comparison (A8's fallback) would make the provider notice it too.

## Test review (T entries)

Made while measuring and reviewing the tests (`oidc-provider-test-review.md`). Branch `feat/oidc-cov`, 2026-12-19.

### T1. Coverage tooling is installed into the task's temp directory, with one rustup component

- **Where:** the review's coverage runs (`cargo-llvm-cov 0.9.4`).
- **Assumption:** installing a developer tool is allowed for a review: `cargo install --locked --root <temp>/tools`, and `rustup
  component add llvm-tools-preview` on the pinned 1.100.1 toolchain (a rustup install under the user's home, not the repository).
  Nothing is added to the workspace, `Cargo.lock` or CI. Investigated: the install builds in about 35 s; the first instrumented
  build of the provider takes a few minutes; `vtc-service` with `transport-harness` takes about 10 minutes.
- **Fallback:** `RUSTFLAGS=-C instrument-coverage` with `llvm-profdata` and `llvm-cov` from the component, by hand.

### T2. `cargo-mutants` is run on three small files only, in place, as a bounded sample

- **Where:** `src/op/userinfo.rs`, `src/cookie.rs`, `src/binding.rs`, `cargo mutants --in-place --timeout 240`, overall limit 50 minutes.
- **Assumption:** its automatic mutants (operators, return values) complement, and do not replace, the hand-picked rule mutations
  of the review (section 4): each mutant needs an incremental rebuild plus the suites, so the whole crate (about 1,200
  mutants) is not a reasonable one-session run. In place is used so the shared target directory is reused; the tree is restored
  with `git checkout` afterwards and was clean before and after.
- **Fallback:** a scheduled run per file (recommended test 7).

### T3. The hand-picked mutations are textual and one at a time

- **Assumption:** replacing one exact string of one file is a sufficient model of "the rule was broken"; the mutation script
  refuses to run a mutation whose search text does not occur exactly once. A mutation that breaks something other than its rule
  (M38) is reported as not meaningful, not as a pass.
- **Fallback:** cargo-mutants on the same file.

### T4. New integration tests are appended to `tests/oidc.rs`, not placed in a shared module

- **Where:** `tests/oidc.rs` (a marked section at its end).
- **Assumption:** the test helpers (`op`, `Browser`, `token`, `basic`, `q`) are copied into each integration test file today
  (`oidc.rs`, `logout.rs`, `safe_identity.rs`), so reuse means appending to the file that has them. Moving them into
  `tests/support` is a refactor of three files the sibling conformance work also touches.
- **Fallback:** move the helpers to `tests/support/op.rs` in one separate change.

### T5. Time travel is done by rewriting store rows, not by waiting

- **Where:** the added `/token`, `/userinfo` and refresh tests.
- **Assumption:** the store types are public, so a test can age a row (`put_access`, `put_refresh`, the `spent` marker, the
  approval). This proves the endpoint reads the row's fields; it does not prove the provider writes those fields correctly,
  which the existing tests of the issuing path cover.
- **Fallback:** an injectable clock in `OpState` (as in K3, not worth a production change).

### T6. A slotless member who gains a slot keeps their sub (the fix)

- **Where:** `vtc/continuity.rs`, `resolve_locked`.
- **Assumption:** the code's own comment ("a member first seen with no slot and now with one keeps the `sub` they had") states
  the intent; the admission note (section 5) does not mention it. A slotless member whose subject key differs from their DID
  (from the operator file, or after a rotation) was refused with `subject_conflict` at the transition because the key's row named
  the continuity they upgraded from. The fix accepts that one row as the same member and nothing else.
- **Fallback:** keep the refusal and document it: the operator file must then be updated, which locks the member out first.

### T7. Randomised tests use a fixed seed, and do not replace a fuzzer

- **Where:** the redirect URI near-miss test and the damaged-configuration test.
- **Assumption:** no `proptest`, `quickcheck` or `arbitrary` is pinned in the workspace, so a seeded xorshift generates the cases.
  The seed is fixed so a failure reproduces; the cases are a few dozen and a few hundred, not a search.
- **Fallback:** add a `cargo-fuzz` target under `fuzz/` for `ProviderConfig::from_toml_str` (a nightly job, as the existing targets).
## Back-channel logout conformance run (B entries)

Assumptions made running the suite's Back-Channel Logout OP plan against the step 5 provider. Results:
[`expected-results.md`](../../vti-oidc-provider/conformance/expected-results.md), "Back-Channel Logout OP".

### B1. The plan is `oidcc-backchannel-rp-initiated-logout-certification-test-plan`, and it needs an `end_session_endpoint`

- **Where:** suite release `v5.3.5`, `OIDCCBackchannelRpInitiatedLogoutTestPlan` (read, not assumed).
- **Finding:** it is the only OP back-channel logout plan, with two modules: `oidcc-backchannel-logout-discovery-endpoint-verification`
  (it requires `end_session_endpoint`, a discovery check the suite says is "definitely needed to complete the test") and
  `oidcc-backchannel-rp-initiated-logout` (it sends the browser to the `end_session_endpoint`, expects the logout token and
  the redirect to `post_logout_redirect_uri` with `state`, then a `prompt=none` request that must fail). The provider has
  no RP-initiated logout (note §1), so against the provider as it is, both fail on that one missing endpoint and the rest
  of the plan's checks cannot run. The provider cannot claim the Back-Channel OP profile.
- **Assumption:** that is the right reading, not a provider gap to close here: RP-initiated logout is out of scope by the
  maintainers' decision, and the provider's triggers are a DID withdrawal and "Not me".
- **Fallback:** if the maintainers want the profile, an `end_session_endpoint` is its own proposal (note §1).

### B2. The logout trigger is the harness's, not the provider's

- **Where:** `vti-oidc-provider/conformance/src/trigger.rs`, config `[logout_trigger]`.
- **Assumption:** to see the rest of the module's checks (the token's shape and `sid`/`sub` against the ID token, the
  `state` on the redirect, the failing `prompt=none`), the harness, only when configured, adds `end_session_endpoint` to
  the discovery document it serves and answers `GET /harness/end-session`: it removes the generated DID from the allow file
  (an empty file), waits for the PRODUCTION `LogoutSweeper` to deliver every logout token for that DID, then redirects to a
  `post_logout_redirect_uri` the configuration names, with `state`. The route is one-shot per process (the DID stays
  withdrawn) and answers `502` when there is nothing to log out (no client with a URI was given a token) and `504` when
  delivery does not finish, so it cannot hide a failure.
- **Reason:** the logout itself (standing, sweeper, token, retry, delivery) is the production path; the harness only supplies
  the browser's step. No route, flag or feature in the provider; `no_test_wallet` and the `cargo tree` check are unchanged.
  The results of this run are therefore "the logout path, driven by a harness trigger", not "the provider passes the plan".
- **Fallback:** a lab run with a person removing the DID from the file by hand (the suite then has to wait on its browser).

### B3. Delivery to the suite uses the hardened client with a private-endpoint opt-in and one trusted root

- **Where:** `harness.toml` `logout_trust_roots`, `scripts/run-suite.sh` (`bcl`, `bcl-plain`).
- **Assumption:** the suite is `https://localhost.emobix.co.uk:8443`, reached over the docker network at a private address
  with its own self-signed certificate (`CN=localhost`, no SAN). The production client (`vta_sdk::http`) refuses private
  addresses and does not trust it, as it should. The harness process, only when it names a root, calls
  `set_allow_private_endpoints(true)` and `set_private_extra_root_certificates` (the workspace's own opt-ins), and the
  runbook gives the suite's nginx a throwaway certificate for that name (`CA:FALSE`, with a SAN: the first try with a
  `CA:TRUE` certificate failed with `CaUsedAsEndEntity`, which is the client doing its job). Nothing in the provider
  changes; no other client trusts that root.
- **Fallback:** a public name and certificate for the suite (the hosted suite at `www.certification.openid.net`).

### B4. Variants: static client, `response_type=code`; `server_metadata` is the plan's

- **Assumption:** the suite's CI runs this plan with dynamic registration and `response_type=code id_token`; the provider
  has neither, so the run uses `client_registration=static_client` and `response_type=code`. Passing `server_metadata` is
  refused by the suite (the plan fixes it to `discovery`). The one static client sets `backchannel_logout_uri` to the
  suite's `/backchannel_logout` and `backchannel_logout_session_secs = 3600`.
- **Fallback:** none needed; the other combinations exercise the same logout code.

### B5. The 15 s sweeper latency is inside the suite's patience

- **Assumption:** the sweeper looks every `SWEEP_EVERY` = 15 s, so a withdrawal is delivered within 15 s plus the post.
  The run measured about 2 s (the pass fell soon after the file changed); a pass that just missed would add up to 15 s.
  The suite's browser step timed out at about 60 s in a run where delivery failed (B3's first try), and the trigger waits
  up to `wait_secs` (120 s in the runbook), so a 15 s worst case fits. Not tested at the worst alignment.
- **Fallback:** if a suite or app timed out at less than 15 s, `SWEEP_EVERY` could be shortened; no evidence it needs to be.

### B6. No provider change was needed

- **Finding:** every check of the logout module passed on the first run that could deliver: signature, `iss`, `aud`, `iat`,
  `exp`, `jti`, `events`, `sub` and `sid` matching the ID token, no `nonce`, TLS 1.3, no unexpected parameters; the
  `typ` header is not checked by this suite version. No bug was found, so no fix and no new provider test.
- **Not covered by the suite:** the encrypted logout token check is skipped (no client JWKS; the provider never encrypts),
  "Not me", the retry and backoff, a client that requires no `sid`, and several clients per session. The provider's own
  `tests/logout.rs` holds the retry, backoff and unreachable-app cases.

## Polish after the by-hand Chrome run (P entries, 2026-12-21)

Source: a real-Chrome run of the sign-in demo (findings 1 to 8 of the C3 results). Investigated by reading
`src/op/authorize.rs`, `src/binding.rs`, `web/signin.js` and the `vti-oob-server` redeem codes; nothing here was run in
a browser.

### P1. The page's own stylesheet serves the error and confirmation pages

- **Assumption:** `PLAIN_PAGE_CSP` gains `style-src 'self'` and the plain pages link `/signin/signin.css`, instead of an
  inline `<style>` (which needs `unsafe-inline`). Same origin, no external asset, no new route (`serve` already merges
  `signin::routes`).
- **Fallback:** a dedicated `/pages.css` route with its own copy of the rules, if the sign-in stylesheet should not
  style other pages.

### P2. `app_name` is the display name, and nothing else is shown about the app

- **Assumption:** one optional `[[clients]]` key, `app_name` (the key `oidc-provider-app-naming.md` already plans for
  step 7, without `app_origin`), 1 to 80 characters, no control characters, no space at either end, shown on the
  sign-in and confirmation pages and the back link; the client id when absent. It is display only.
- **Fallback:** derive the name from the host of the first redirect URI when `app_name` is absent (not done: a host is
  no more a name than the client id, and it is configured text either way).

### P3. The back link is the origin of a registered redirect URI, and only when a session names the app

- **Assumption:** on the "gone" page, the link comes from the browser's live provider session: the last client it
  confirmed, if still registered, as the origin of its first redirect URI. A browser with no such session gets none.
  It never uses `Referer` (the pages send none), a query value or the cookie.
- **Fallback:** no link at all, text only.

### P4. A code nobody scanned shows "get a new code" instead of going to the app with an error

- **Assumption:** when `redeem` ends with `requestExpired` and the request was never claimed, the page stays and offers a
  reload (a new request and cookie). After a claim, `requestExpired` still goes to `/authorize/resume`, which answers
  `access_denied` to the app as before.
- **Fallback:** keep the redirect and give the app the message (the starter's job, finding 3).

### P5. One sign-in per browser at a time is left as it was

- **Open (not changed):** a second sign-in in another tab replaces `__Host-oidc_authz`; the first tab then resumes the
  second's request. The fix touches the browser binding of §3.2 rule 3 and is a decision for the maintainer; see the
  results note of this change for the options.

### P6. "Log out" is documented, not changed

- **Assumption:** no end-session endpoint is added. The confirmation page and the README state that an app's Log out ends
  the app's session only and "Not me" ends the provider session. Options and a recommendation are in the results note.


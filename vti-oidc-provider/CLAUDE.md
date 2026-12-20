# CLAUDE.md — vti-oidc-provider

Crate guidance for the optional OIDC provider. The workspace `CLAUDE.md` applies too.

## What this crate is

**Optional OIDC provider** (`publish = false`, not a default member): wallet sign-in (`auth/oob`) for web apps that
accept a generic OpenID Connect provider by configuration. Design (normative): `docs/05-design-notes/oidc-provider.md`.
Build plan: `docs/05-design-notes/oidc-provider-plan.md`. Assumptions made while building:
`docs/05-design-notes/oidc-provider-assumptions.md`.

**Built so far: tasks 1a, 1b and 1c.** 1a: crate, configuration, admission, store, keyring, setup. 1b: the `auth/oob` host
(`ProviderOobHost`) and the `/v1/trust-tasks` door, with the authorization cookie and the binding of an `auth/oob`
request to the browser that started it. 1c: the ID-token signer, the JWKS and the pairwise subject. `serve` runs the door
and `/health`; the OIDC endpoints (1d) and the sign-in page and QR (1b') are still to come (the plan's §4).

## What it never does

- **Holds VTA keys or a VTA credential.** The VTA mints the DID's keys and delivers them once, sealed; setup grants the
  provider nothing at the VTA (no admin hand-off).
- **Links people by email.** `sub` is pairwise; a synthetic email is per subject; `email_verified` is never sent.
- **Verifies a JWT it did not sign.** The only JWT it will verify is its own `id_token_hint`.
- **Signs RS256, or links `rsa` or OpenSSL.** `cargo tree -p vti-oidc-provider -e normal -i rsa` and `-i openssl-sys`
  find nothing; `cargo deny check` passes with no `wrappers` or `skip` entry.
- **Admits anyone by default.** Admission is an allow list; with no entry, nobody signs in. A list that does not parse
  refuses everyone.
- **Keeps a secret in `provider.toml`, a token or a code in the store in clear, or a private key in a `Debug`.**

## Layout

| File | What |
|---|---|
| `src/config.rs` | `ProviderConfig` (`provider.toml`): every rule of plan §1.2, all problems in one pass, unknown keys refused at any depth |
| `src/admission.rs` | `Admission`, `Decision`, `Unavailable`, `AllowList` (mtime reload, fail closed) |
| `src/store.rs` | keyspace names (plan §1.3), the row types, `digest_key` (rows are keyed by the SHA-256 of what the client holds) |
| `src/keys.rs` | `ProviderKeyring`: one versioned blob in the `[secrets]` store (the DID's secrets bundle, retired public keys, the subject secret, a pending `keys request`) |
| `src/keys_cli.rs` | `keys request` / `keys import --bundle` |
| `src/setup.rs` | two-phase setup over `provision-integration`, as `vti-witness/src/setup.rs`; ships the DID template |
| `src/oob_host.rs` | `ProviderOobHost`: the `OobHost` (gates from admission, audit, `complete` = approval + provider session) |
| `src/http.rs` | the `/v1/trust-tasks` door on `vti-trust-task-server`'s `Spine`, per-address limits, the `request` precheck, router, `/health` |
| `src/binding.rs`, `src/cookie.rs` | the request-to-browser binding (note §3.2 rule 3); the `__Host-` cookies |
| `src/serve.rs` | `serve`: builds the door from the configuration and runs it, with the 60 s sweeper |
| `src/signer.rs` | `TokenSigner`, `TokenKeys`: ES256 / EdDSA / Ed25519 signers from the keyring, signing only through `vta_signing` (`sign_jws`, `sign_jws_ed25519_named`); the JWKS (current and live retired keys; `kid` = RFC 7638 thumbprint; `alg` on the P-256 key only) |
| `src/subject.rs` | `pairwise_sub` (HMAC-SHA256 under the subject secret, note §3.6) and `synthetic_email` |
| `src/check.rs` | `check --config`: the rules that need the allow file and the secret store |
| `templates/oidc-provider.json` | the DID template the operator uploads (`vti-oidc-provider template`) |

## Invariants to preserve

- **Closed by default and fail closed.** `Admission::known` is local (no I/O); `decide` looks at the file first, so a
  removal is refused at the next call (VTI-SES-021). `Unavailable` is a refusal, never an admit.
- **The issuer is `server.public_url` exactly**: `https`, a DNS name, no port, no path, written as
  `https://<lowercase host>`. There is no second setting.
- **Two ID-token keys, minted by the VTA with the DID** (slots `id-token-es256`, `id-token-eddsa`), published in the
  DID document as `publicKeyMultibase` and in no verification relationship. The keyring finds them by the fragment of
  their key id; the template and `keys.rs` agree on `#id-token-es256` / `#id-token-eddsa`.
- **Rotation is the VTA's and replaces everything**; `keys import` keeps the old ID-token public keys (public only) for
  `tokens.id_token_ttl_secs`, or drops them at once with `--drop-old-keys`. The subject secret is not derived from the
  keys, so no `sub` changes.
- **No JWS code here.** `git grep -n "BASE64URL\|signing input" src` finds no JWS assembly; the only JWT code is the
  `vta_signing` calls in `signer.rs`. `TokenKeys::signer` has no signer for `none` or `RS256`.
- **No `RS256`**: a client that asks for it is refused at load.
- **Secrets**: `backend = "config_seed"` is refused; a passphrase file or plaintext seed file readable by group or others
  is refused; `Debug` of the keyring, the subject secret and a client names no secret.

- **The binding** (note §3.2 rule 3): a `request` is refused before dispatch unless the `__Host-oidc_authz` cookie names a
  live, unapproved authorization request with no binding. At `audit(requested)` the binding is written with
  `insert_if_absent` (the first only); `complete` requires the cookie on the `redeem` connection to equal it, asks
  admission again, records the approval with `insert_if_absent` (the first only), mints a session under a fresh id and
  deletes the one the browser's cookie named. Any failure is a refusal.
- **Authorization rows**: `authz_requests` holds `<id>` (the request), `<id>:bind` and `<id>:approval`; each of the last
  two is a one-shot write, which is the plan's compare-and-set (assumption A13).

## Tests

`cargo test -p vti-oidc-provider` (the plan names `cargo nextest run`; `cargo test` is the same tests where nextest is not
installed). Test names are the behaviour; requirement ids come first where one applies. The door is tested in-process (`tests/door.rs`, `tests/support/`: a fake wallet that signs real documents with `did:key` identities). Stores in tests are
`vti_common::store::test_fixture` ones; mtime-driven tests set the modification time explicitly.

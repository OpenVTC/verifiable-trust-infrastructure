# vti-oidc-provider

The optional OIDC provider: a person signs in to an existing web app with their wallet. The app talks OpenID Connect to
this provider; the provider talks `auth/oob` to the wallet. Only the DIDs on an allow list can sign in.

Design: [`docs/05-design-notes/oidc-provider.md`](../docs/05-design-notes/oidc-provider.md). Plan:
[`oidc-provider-plan.md`](../docs/05-design-notes/oidc-provider-plan.md). This crate is `publish = false` and not a
default member of the workspace.

**Status: tasks 1a, 1b, 1b', 1c and 1d, and step 4 (operations).** The configuration, the allow list, the store, the keys and setup, the `auth/oob`
door, the ID-token signer and the pairwise subject are in. The sign-in page (`web/`, a script with no dependencies and no
build step) and the QR route `GET /signin/qr/<request id>` are in, and `serve` serves the page and the OIDC endpoints:
discovery (`/.well-known/openid-configuration`), `/jwks.json`, `/authorize` and `/authorize/resume`, `/token` and
`/userinfo`. Step 4 adds `/livez` and `/readyz`, a separate metrics listener and the operator's backup, restore,
rotation and failure guidance (sections 4 to 9 below).

## Conformance testing

The OpenID conformance suite runs against this crate's production code through a separate, unpublished harness,
[`conformance/`](conformance/README.md), which plays the sign-in page and a wallet for generated test DIDs. Nothing in this
crate refers to it, and a test and a CI check keep it that way. Results of the last run:
[`conformance/expected-results.md`](conformance/expected-results.md).

## Operator guide

### 1. The DID

The provider needs a `did:webvh` of its own, minted by your VTA from a template this crate ships.

```sh
vti-oidc-provider template > oidc-provider.json
pnm did-templates create --file oidc-provider.json          # once, at the VTA

vti-oidc-provider setup --setup-key-out setup-key.json      # prints the pnm grant to run at the VTA
# run the grant, then write setup.toml (below) and:
vti-oidc-provider setup --from setup.toml
```

`setup.toml`:

```toml
config_path    = "/etc/vti-oidc-provider/provider.toml"
vta_did        = "did:webvh:…"
setup_key_file = "setup-key.json"
public_url     = "https://signin.example.org"   # https, a DNS name, no port, no path
service_name   = "Example sign-in"
webvh_server   = "prod"                          # a registered DID-hosting server; omit to serve the log yourself

[secrets]
keyring_service = "vti-oidc-provider"            # or another backend; `config_seed` is refused
```

Setup keeps the DID's keys (the service identity key and the two ID-token keys) and a new subject secret in the
`[secrets]` store, writes `provider.toml` (mode 0600) and an empty `allow.toml`. The provider holds no VTA credential.

### 2. The allow list

Closed by default: with no entry, nobody can sign in.

```toml
# allow.toml
[[allow]]
did = "did:webvh:…:alice"            # the DID that signs in now
groups = ["editors"]                 # optional; sent as `groups` to clients that ask for it
previous_dids = ["did:key:z6Mk…"]    # optional, oldest first: DIDs this person used before
```

A DID may appear once across all entries (`did` or `previous_dids`); a DID listed only in `previous_dids` is not admitted.
When someone rotates their DID, put the new one in `did` and the old one at the end of `previous_dids`: their `sub` in each
app stays what it was. The file is re-read when its modification time changes. A file that does not parse refuses every
sign-in until it is fixed; a removed DID is refused at the next step.

### 3. `provider.toml` and the apps

`provider.toml` is described in [plan §1.2](../docs/05-design-notes/oidc-provider-plan.md); `setup` writes the `[server]`,
`[identity]`, `[store]`, `[secrets]` and `[admission]` tables. Add one `[[clients]]` table per app: its `client_id`, the
SHA-256 of its secret (from `vti-oidc-provider clients new-secret`, which prints the secret once and the digest to put here), its `redirect_uris` (absolute `https`,
no fragment), and optionally `sector_identifier`, `id_token_signed_response_alg` (`ES256`, the default, `EdDSA` or
`Ed25519`; **never RS256**: an app that accepts only RS256 cannot sign in), `refresh_tokens`, `groups` and `email`.

```sh
vti-oidc-provider clients new-secret --client-id app-1     # the secret is shown once; configure the digest
vti-oidc-provider check --config /etc/vti-oidc-provider/provider.toml
```

An app is configured with the issuer (`public_url`; it finds the rest by discovery), its client id and secret, the scopes
`openid` (and `email` when it wants the synthetic address), PKCE `S256`, and an ID-token algorithm of ES256 or EdDSA
(never RS256). Admission is asked again at every step, so removing a DID from the allow list stops its next code, token,
refresh and `/userinfo` answer; an ID token already issued stays valid until it expires (300 s) and an app's own session
is the app's.

`check` validates every rule (https URLs without a port; redirect URIs; a sector identifier for redirects on several
hosts; `link_host` apart from the provider's domain; unknown keys refused), opens the allow file, and opens the secret
store to confirm it holds the DID's three keys and the subject secret.

### 4. Key rotation (the provider's DID)

Rotating the provider's DID in the VTA replaces the service identity key and both ID-token keys at once (design note
§3.8). **Between the rotation and the import below, wallet sign-in fails closed**, because the provider still signs its
`auth/oob` steps with a key the DID document no longer lists. Plan the import right after the rotation.

```sh
vti-oidc-provider keys request --config provider.toml --out request.json     # keeps the request's secret in the store
pnm keys bundle <context> --recipient request.json > bundle.armor            # at the VTA; note the digest it prints
vti-oidc-provider keys import --config provider.toml --bundle bundle.armor --digest <digest>   # provider stopped
```

The old ID-token public keys stay in the JWKS for `tokens.id_token_ttl_secs`, so tokens signed with them still verify. An
app that meets an unknown `kid` fetches the JWKS again (OIDC Core §10.1.1); one that does not fails until its cache
expires. On suspicion of compromise add `--drop-old-keys`, which removes the old public keys at once. Where the DID log is
self-hosted, republish it, then start the provider. The subject secret is not derived from the keys, so rotation changes
no `sub`. Assumption (design note §3.8, read in code, not yet run against a VTA): the export after a rotation carries every
slot's new key; if it does not, run `setup` again into a new DID (every `sub` is kept only if you copy the subject secret,
which `setup` does not do, so treat that as a new provider).

### 5. Per-app signing algorithm

Each `[[clients]]` table sets `id_token_signed_response_alg`: `ES256` (the default, a P-256 key), `EdDSA` or `Ed25519`
(both the Ed25519 ID-token key; RFC 9864 names the second). Discovery lists all three. **RS256 is never offered**: an app
whose library accepts only RS256 cannot use this provider (broker it behind an identity provider that signs RS256). Set the
algorithm the app's OIDC library accepts, then run `check`; a client that asks for any other value is refused at load. A
change takes effect when the provider restarts; an ID token already issued keeps its algorithm until it expires.

### 6. When a person's DID changes

Put the new DID in `did` and move the old one to the end of `previous_dids` (section 2). Their `sub` in every app is derived
from the first DID in that history, so it does not change, and the old DID alone is no longer admitted. This needs the
subject secret to be the one the `sub`s were first made with (section 8).

### 7. Health, metrics and logs

Probes (unauthenticated, on the public port, as the VTA's and VTC's; see
[`health-probes.md`](../docs/04-reference/health-probes.md)):

| Route | Answers | Fails when |
|---|---|---|
| `GET /livez` | `200 {"status":"ok"}` | `503 storePoisoned` once the store is poisoned (a restart is the cure) |
| `GET /readyz` | `200 {"status":"ready","storage":"ok","signer":"ok","allowList":"ok"}` | `503` while the store is unusable, the ID-token signers did not load, or the allow file does not parse |
| `GET /health` | `200 ok` | never |

A missing allow file is an empty list: ready, and nobody can sign in. Bodies say which check failed, never why; the cause
is in the log. Kubernetes:

```yaml
livenessProbe:  { httpGet: { path: /livez,  port: 8443 }, periodSeconds: 10, failureThreshold: 3 }
readinessProbe: { httpGet: { path: /readyz, port: 8443 }, periodSeconds: 5,  failureThreshold: 2 }
```

(Use the port of `server.listen`; behind a TLS-terminating proxy probe the plain port the provider binds.)

Metrics are off unless you set a second address, which must not be `server.listen`:

```toml
[metrics]
listen = "127.0.0.1:9464"      # loopback or a private network only: the listener has no authentication
```

`GET /metrics` on that address returns Prometheus text: `vti_oidc_sign_ins_started_total`,
`vti_oidc_sign_ins_approved_total`, `vti_oidc_sign_ins_refused_total{reason}` (`not_allowed`, `admission_unavailable`,
`declined`, `expired`, `cancelled`, `proof_failed`) and `vti_oidc_tokens_issued_total{token}` (`id`, `access`, `refresh`).
No DID, `sub`, client id or token is ever a label or value. A refusal is counted where it happens, so a removed DID can
add one at each step it meets; read the series as "how often", not "how many people". The public port has no `/metrics`.

Audit: every `auth/oob` step is one structured log line on the target `vti_oidc_provider::audit` (stage, request id,
the DID as a short reference, reason; never a token or a code). Keep it apart with
`RUST_LOG=info,vti_oidc_provider::audit=info` and a log pipeline that routes by target.

### 8. Backup and restore

Back up exactly two things: the **secret store** and the **allow list**. Nothing in the provider's own store
(`<data_dir>/store`) needs a backup: it holds only codes, sessions and tokens that last minutes to hours.

- The secret store holds the DID's keys, the retired public keys and the **subject secret**. Losing the subject secret
  changes every `sub` in every app, which each app sees as a new person. Back it up where the backend allows (the
  keyring's export, a cloud secret's versions, the encrypted seed file `seed.enc` plus its passphrase kept elsewhere).
- The allow list is one file: copy it. Keep `previous_dids` with it; they are what keep `sub`s across DID changes.
- `provider.toml` holds no secret and is the third file worth keeping (or regenerate it from your configuration management).

**Restore test** (do it once, before you need it): on a spare directory, copy the secret store file and the allow list,
point a copy of `provider.toml` at them, run `vti-oidc-provider check --config <copy>` (it opens the secret store and the
allow file and must pass), start the provider on a spare port and sign in as a known person: the `sub` the app receives is
the one it had. `tests/restore.rs` runs the same test in code: a copied secret gives the same pairwise `sub` in every
sector, and a different secret changes all of them. Sign-ins in flight at the moment of a restore fail and are started
again.

### 9. When the provider is down

Wallet sign-in to the apps that use it **fails closed**: an app's redirect to the provider gets an error or no answer, and
no one is signed in on an app they were not already signed in to. The provider's outage does not touch what the app has
already decided: **a person with a live session in an app stays signed in until the app's own session ends** (the
provider has no back channel to the app before step 5), and an app's own sign-in (a local password, another identity
provider) keeps working, so keep one in place for administrators. After the provider returns, in-flight authorizations are
gone and people start again. If the allow file is broken or unreadable the provider is up but refuses everyone, and
`/readyz` says `allowList: unavailable`. An ID token already issued stays valid until it expires (300 s by default).

## Development

```sh
cargo test -p vti-oidc-provider
cargo clippy -p vti-oidc-provider --all-targets -- -D warnings
cargo tree -p vti-oidc-provider -e normal -i rsa          # must find nothing
cargo tree -p vti-oidc-provider -e normal -i openssl-sys  # must find nothing
```

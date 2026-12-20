# vti-oidc-provider

The optional OIDC provider: a person signs in to an existing web app with their wallet. The app talks OpenID Connect to
this provider; the provider talks `auth/oob` to the wallet. Only the DIDs on an allow list can sign in.

Design: [`docs/05-design-notes/oidc-provider.md`](../docs/05-design-notes/oidc-provider.md). Plan:
[`oidc-provider-plan.md`](../docs/05-design-notes/oidc-provider-plan.md). This crate is `publish = false` and not a
default member of the workspace.

**Status: tasks 1a, 1b, 1b', 1c, 1d, 2a and 2b.** The configuration, the allow list, the store, the keys and setup, the `auth/oob`
door, the ID-token signer and the pairwise subject are in. The sign-in page (`web/`, a script with no dependencies and no
build step) and the QR route `GET /signin/qr/<request id>` are in, and `serve` serves the page and the OIDC endpoints:
discovery (`/.well-known/openid-configuration`), `/jwks.json`, `/authorize` and `/authorize/resume`, `/token` and
`/userinfo`. The linking page `/link` and the claim rules of note §3.5 are in (step 2, below).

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

### 4. Key rotation

Rotating the provider's DID in the VTA replaces the service identity key and both ID-token keys at once. Between the
rotation and the import below, wallet sign-in fails closed.

```sh
vti-oidc-provider keys request --config provider.toml --out request.json     # keeps the request's secret in the store
pnm keys bundle <context> --recipient request.json > bundle.armor            # at the VTA; note the digest it prints
vti-oidc-provider keys import --config provider.toml --bundle bundle.armor --digest <digest>   # provider stopped
```

The old ID-token public keys stay in the JWKS for `tokens.id_token_ttl_secs`, so tokens signed with them still verify. On
suspicion of compromise add `--drop-old-keys`. Where the DID log is self-hosted, republish it, then start the provider.

### 5. Connecting existing accounts

The provider never links accounts by email, and an app that does so would be wrong to trust it: the provider asserts no
`email_verified` (not `true`, not `false`), sends no `email` unless the client is configured `email = "synthetic"`, and the
synthetic address (`u-<32 hex>@<synthetic_email_domain>`) is unique per person and per app and never in a domain the app's
people have real addresses in (`check` refuses a `synthetic_email_domain` that is the app's own host or a parent of it).
So a person who signs in to an app that already has an account for them gets a **new** account, unless an administrator
has connected the two. To connect them, by `sub`:

1. The person signs in to any app with their wallet, then opens `https://<provider>/link` in the same browser. The page
   works for ten minutes after the sign-in; later, sign in again. It shows, for each app, the person's `sub` for that
   app, with a copy button, and the line "Give this code to the administrator of <app> to connect your existing account."
   It shows nobody else's `sub` and no DID.
2. The person gives that code to the administrator of the app.
3. The administrator adds the link in the app: the account is identified by (issuer, `sub`) where the app's OpenID
   Connect settings allow it (for `mod_auth_openidc`, map the `sub` claim; most apps have an "external identity" or
   "link provider" field per user). Do not match on `email`.

The `sub` is stable across a recorded DID rotation (note §3.6) and differs between apps on different sectors. Anyone who can
write the app's link table can enter any of its accounts, which is the administrator's trust, not the provider's.

### 6. Backup

Nothing in the provider's store needs a backup. Back up the secret store (the subject secret above all: losing it changes
every `sub`) and the allow list.

## Development

```sh
cargo test -p vti-oidc-provider
cargo clippy -p vti-oidc-provider --all-targets -- -D warnings
cargo tree -p vti-oidc-provider -e normal -i rsa          # must find nothing
cargo tree -p vti-oidc-provider -e normal -i openssl-sys  # must find nothing
```

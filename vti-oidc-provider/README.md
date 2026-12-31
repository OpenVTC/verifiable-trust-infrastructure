# vti-oidc-provider

The optional OIDC provider: a person signs in to an existing web app with their VTA. The app talks OpenID Connect to
this provider; the provider talks `auth/oob` to the person's wallet app, which holds their VTA sign-in. Only the DIDs on
an allow list can sign in.

Design: [`docs/05-design-notes/oidc-provider.md`](../docs/05-design-notes/oidc-provider.md). Plan:
[`oidc-provider-plan.md`](../docs/05-design-notes/oidc-provider-plan.md). This crate is `publish = false` and not a
default member of the workspace.

**Status:** tasks 1a, 1b, 1b', 1c, 1d, 2a and 2b, and steps 4 (operations), 5 (back-channel logout) and 6 (admission from
a VTC). The configuration, the allow list, the store, the keys and setup, the `auth/oob` door, the sign-in page (`web/`,
a script with no dependencies and no build step) with its QR route `GET /signin/qr/<request id>`, the ID-token signer and
the pairwise subject are in. `serve` serves the page, the OIDC endpoints (discovery at
`/.well-known/openid-configuration`, `/jwks.json`, `/authorize`, `/authorize/resume`, `/token`, `/userinfo`), the linking
page `/link`, `/livez` and `/readyz`, and a separate metrics listener. It has not been used with a wallet on a phone.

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
webvh_server   = "prod"                          # a registered DID-hosting server; omit and `serve` answers the log

[secrets]
keyring_service = "vti-oidc-provider"            # or another backend; `config_seed` is refused
```

Setup keeps the DID's keys (the service identity key and the two ID-token keys) and a new subject secret in the
`[secrets]` store, writes `provider.toml` (mode 0600) and an empty `allow.toml`. The provider holds no VTA credential.

**The DID log.** Without `webvh_server` the DID resolves to this provider's own host, and `serve` answers it at the DID's
path (`https://signin.example.org/.well-known/did.jsonl` for the file above) from `<data_dir>/did/provider.jsonl`, which
setup writes. A TLS proxy in front must pass that path through. The file is read on each request.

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
`Ed25519`; **never RS256**: an app that accepts only RS256 cannot sign in), `refresh_tokens`, `groups` and `email`,
`app_name` (what the sign-in and confirmation pages call the app, for example `"Lakeside School"`; 1 to 80 characters,
no control characters; without it the pages show the `client_id`; display only, never a claim), and
for an app that can receive a logout token, `backchannel_logout_uri` and `backchannel_logout_session_secs` (section 12).

```sh
vti-oidc-provider clients new-secret --client-id app-1     # the secret is shown once; configure the digest
vti-oidc-provider check --config /etc/vti-oidc-provider/provider.toml
```

An app is configured with the issuer (`public_url`; it finds the rest by discovery), its client id and secret, the scopes
`openid` (and `email` when it wants the synthetic address), PKCE `S256`, and an ID-token algorithm of ES256 or EdDSA
(never RS256). Admission is asked again at every step, so removing a DID from the allow list stops its next code, token,
refresh and `/userinfo` answer; an ID token already issued stays valid until it expires (300 s, and never past the end of
the wallet's approval) and an app's own session is the app's. While admission cannot answer (a VTC that is down, an allow
file that is broken or absent) every step is refused but nothing is revoked: `/token` answers 503
`temporarily_unavailable`, and the app's refresh token works again once admission does.

`check` validates every rule (https URLs without a port; redirect URIs; a sector identifier for redirects on several
hosts; `link_host` apart from the provider's domain; unknown keys refused), opens the allow file, and opens the secret
store to confirm it holds the DID's three keys and the subject secret.

### 4. Key rotation (the provider's DID)

Rotating the provider's DID in the VTA replaces the service identity key and both ID-token keys at once (design note
§3.8). **Between the rotation and the import below, wallet sign-in fails closed**, because the provider still signs its
`auth/oob` steps with a key the DID document no longer lists. Plan the import right after the rotation.

**Restart the mediator after the rotation** if `[vtc] transport` uses DIDComm or TSP. Mediator 0.57.0 keeps the old DID
document cached and answers the provider's new keys with 403 until it is restarted.

```sh
vti-oidc-provider keys request --config provider.toml --out request.json     # keeps the request's secret in the store
vta keys bundle -c <vta-config.toml> --context <context> --recipient request.json > bundle.armor   # on the VTA host; note the digest it prints
pnm did-mgmt dids get-log <provider DID> --out did.jsonl                                    # where `serve` answers the log
vti-oidc-provider keys import --config provider.toml --bundle bundle.armor --digest <digest> --did-log did.jsonl   # provider stopped
```

Export the bundle with the offline `vta keys bundle` on the VTA host. `pnm keys bundle` is refused over REST ("a private key
is released only over a channel confidential end to end, DIDComm or TSP, or sealed to its recipient"), also with `--recipient`,
so it works only when `pnm` reaches the VTA over DIDComm or TSP (not tried in the lab run). A VTA set up by `vta setup` is sealed
against offline commands: run `vta unseal -c <vta-config.toml>` first, and answer its challenge with `pnm auth sign-challenge
<challenge>` (an admin key). Neither `pnm` nor `vta` has a command that rotates a DID's keys: send the
`vta/webvh/dids/rotate-keys/1.0` Trust Task with `ext["org.openvtc.holder-break"] = {"acknowledge": true}`.

The old ID-token public keys stay in the JWKS for `tokens.id_token_ttl_secs`, so tokens signed with them still verify. An
app that meets an unknown `kid` fetches the JWKS again (OIDC Core §10.1.1); one that does not fails until its cache
expires. On suspicion of compromise add `--drop-old-keys`, which removes the old public keys at once; run the same
command again with it if you have already imported without it.

**The DID log follows the keys.** Where `serve` answers the log, `--did-log` installs the current one. The import is
refused, changing nothing, if the log that would be served does not list the new keys, and `--did-log` is refused if it
does not continue the log the provider has. The import does not check the log's proofs; a wallet does. A log hosted
anywhere else is republished there. Then start the provider. The subject secret is not derived from the keys, so rotation changes
no `sub`. In a lab run (2026-12-28, VTA 0.111.0) a rotation
followed by this import kept every `sub`, and the export carried the new keys.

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

### 6. Per-app signing algorithm

Each `[[clients]]` table sets `id_token_signed_response_alg`: `ES256` (the default, a P-256 key), `EdDSA` or `Ed25519`
(both the Ed25519 ID-token key; RFC 9864 names the second). Discovery lists all three. **RS256 is never offered**: an app
whose library accepts only RS256 cannot use this provider (broker it behind an identity provider that signs RS256). Set the
algorithm the app's OIDC library accepts, then run `check`; a client that asks for any other value is refused at load. A
change takes effect when the provider restarts; an ID token already issued keeps its algorithm until it expires.

### 7. When a person's DID changes

Put the new DID in `did` and move the old one to the end of `previous_dids` (section 2). Their `sub` in every app is derived
from the first DID in that history, so it does not change, and the old DID alone is no longer admitted. This needs the
subject secret to be the one the `sub`s were first made with (section 9).

### 8. Health, metrics and logs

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

### 9. Backup and restore

Back up the **secret store** and the **allow list**. With the allow list, nothing in the provider's own store
(`<data_dir>/store`) needs a backup: it holds only codes, sessions and tokens that last minutes to hours. With VTC
admission (section 11) it also holds the `vtc_subjects` keyspace (the continuity ledger): back up `<data_dir>/store`
together with the secret store, or a lost ledger gives every member who rotated a new `sub` (a member who never rotated
keeps theirs). Stop the provider, or use a filesystem snapshot, when copying it.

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

### 10. When the provider is down

Wallet sign-in to the apps that use it **fails closed**: an app's redirect to the provider gets an error or no answer, and
no one is signed in on an app they were not already signed in to. The provider's outage does not touch what the app has
already decided: **a person with a live session in an app stays signed in until the app's own session ends** (back-channel logout, section 12,
reaches only the apps that can receive it, and only when the provider can tell the person was removed), and an app's own sign-in (a local password, another identity
provider) keeps working, so keep one in place for administrators. After the provider returns, in-flight authorizations are
gone and people start again. If the allow file is broken or unreadable the provider is up but refuses everyone, and
`/readyz` says `allowList: unavailable`. An ID token already issued stays valid until it expires (300 s by default).

### 11. Admission from the members of a VTC

Instead of an allow list, the members of one community can sign in. Set `[admission] source = "vtc"` and a `[vtc]` table
(design: `docs/05-design-notes/oidc-provider-vtc-admission.md`; keys: `did`, `rest_url`, `transport`, `refresh_secs`,
`max_age_secs`, `request_timeout_secs`, `refresh_timeout_secs`, `admit_roles`, `continuity_file`, `decide_cache_secs`,
`[vtc.group_map]`). `allow_file` and `[vtc]` are not both allowed.

**Transport.** With `transport = "auto"` the provider takes TSP, then DIDComm, then HTTPS, by what the VTC's DID
advertises; it never replaces a messaging session that fails with HTTPS. Set `"tsp"`, `"didcomm"` or `"https"` to use only
that one. Over TSP and DIDComm the session authenticates the VTC's reply. Over HTTPS every reply must carry a proof by the
VTC's DID for the request that was sent, or it is refused, so a VTC that answers unsigned (one not yet provisioned) admits
nobody. With `"https"` the provider signs with the key its own DID document lists for authentication, so it resolves its own
DID first. That lookup uses the resolver named in the environment variable `PNM_RESOLVER_URL`, or resolves by itself; it
does not use `[identity.did_resolver]`. If the provider's DID is hosted at a private address, set
`VTA_ALLOW_PRIVATE_ENDPOINTS=1` for the provider. For a client that picks "the best transport both documents
advertise" to find the provider, set `mediator_did` in the setup file so the provider's own DID document lists
`TSPTransport` and `DIDCommMessaging` (only for a mediator that routes both protocols to the provider).

**Give the provider an entry at the VTC.** The provider reads as its own service DID, so its entry is that DID, with a role
that can read the member list and nothing else:

1. Define the role once, as a community administrators' action (`vtc/roles/define/0.1`): `name = "oidc-provider-read"`,
   `ceiling = []`, `approveScope = []`.
2. Add the entry: `vtc acl add --did <service DID> --role custom:oidc-provider --admin-role oidc-provider-read --label "OIDC provider"`.

`members/list` and `members/show` need only an administrator of any role, so the entry reads both and is refused
everything else (`audit/verify`, every member write): a stolen provider key can see who the members are, not change them.
`vti-oidc-provider check --config provider.toml --online` resolves the VTC's DID, makes one `members/list` and one
`audit/verify`, and fails if the second is not refused.

**What the provider can read, and keeps.** From each member: DID, community role, join time and status-list slot. The
roster `label` and `extensions` are dropped before they reach memory beyond the reply. The role becomes the `groups` claim
(through `[vtc.group_map]`; `application` is never admitted). A snapshot of DID and role is kept in memory only, replaced
by a complete walk every `refresh_secs`.

**Removal latency.** Every step after the first sign-in page (`/authorize/resume`, each use of the provider session,
`/token`, `/userinfo`) asks the VTC about that one DID live, so a removed member is refused at the next step. Only the
page's first look is answered from the snapshot. The provider does not poll the VTC's event stream, so a removal reaches
the local snapshot (`known`) within `refresh_secs`.

**When the VTC is down.** Every sign-in step that must ask is refused (never "not a member": only the VTC's `notFound` is
that), and `known` turns false for everyone once the snapshot is older than `max_age_secs`. Nobody is logged out for an
outage. The provider reports not ready until the VTC answers again.

**Continuity and migration from an allow list.** A member's `sub` is derived from the first DID the provider saw for them.
After a rotation at the VTC the row keeps its join time and status-list slot, and the ledger (`vtc_subjects`) follows that,
so a rotation needs no operator step. A member added by hand (no slot) has no automatic continuity. To move people from an
allow list, or to cover a member without a slot, name them in `[vtc] continuity_file`:

```toml
[[continuity]]
did = "did:webvh:…:alice"          # the DID the VTC knows now
previous_dids = ["did:key:z6Mk…"]  # oldest first; the oldest is the subject_key
```

The file admits nobody; it only supplies the key where the ledger has none. It is read at start-up (and by `check`): a
change needs a restart, a DID listed twice is refused, and an entry that contradicts the ledger makes that member's
sign-ins fail (`subject_conflict`) rather than change a `sub`. The reason, with what to do, is written to the provider's log and audit line; the person is told only that the account is not allowed (a refusal that cannot be answered is never explained to the person; a refusal decided after they approved says "This account is not allowed to sign in here."). A member removed and admitted again gets a new slot and join
time, so a new `sub` unless the file names their old DID.

### 12. Back-channel logout

When the provider withdraws a person's access it tells each app that can receive it to end the session it made, by sending
a signed logout token (OpenID Connect Back-Channel Logout 1.0). Registering an app is two keys in its `[[clients]]` table:

```toml
backchannel_logout_uri = "https://app.example.org/backchannel-logout"   # https, a public host
backchannel_logout_session_secs = 28800                                 # the longest session the app keeps
# backchannel_logout_session_required = true                            # accepted; sid is always sent
```

Configure the same URI in the app (`mod_auth_openidc`: `OIDCBackChannelLogoutPath`; most libraries call it "back-channel
logout URL"). `backchannel_logout_session_secs` must be at least the longest session the app keeps (1 to 30 days): the
provider remembers which `sub` and `sid` each app was given for that long after the last ID token, which is longer than
the provider's own session. An app with no URI is never sent anything. Discovery says `backchannel_logout_supported` and
`backchannel_logout_session_supported`.

**What starts it.** (1) The person is **definitely** no longer admitted: they were taken off the allow list (the file is
looked at every 15 seconds, so an edit is seen at the next pass), or, with a VTC source, they are no longer a member in a
fresh member list. (2) The person chose "Not me" on the confirmation page, which ends their provider session early. A
source that **cannot say** (an allow file that does not parse, a VTC that cannot be reached, a member list too old) never
sends a token: an outage or an attacker blocking the link logs nobody out, and sign-in is refused meanwhile.

**What is sent.** A `POST` of `logout_token=<JWT>` (form-encoded) to the configured URI only, from the provider, through the
workspace's hardened outbound client (`https` only; no redirects; no proxy; a name that resolves to a private, loopback or
link-local address is refused unless the process is started with `VTA_ALLOW_PRIVATE_ENDPOINTS=1`). The token is signed
with the app's `id_token_signed_response_alg`, header `typ: logout+jwt`, and holds `iss`, `aud`, `sub`, `sid`, `iat`, `exp`
(two minutes), `jti` and `events` and nothing else (no `nonce`, no DID, no email). A `2xx` answer is success. No answer,
`408`, `429` and `5xx` are retried after 30 s, 2 min, 10 min and 1 h (five attempts in all, each with a new `jti`); any
other answer, a redirect, or a URI the address rule refuses is not retried. A failing app delays no other app and does not
affect the removal itself. Pending logouts are kept in the provider's store, so a restart does not drop them (the store is
otherwise ephemeral and not backed up, so a restore loses them).

**What it does not reach.**

- An app that cannot receive a logout token (no back-channel logout support, or a URI the provider cannot reach from where
  it runs), and an app that is down for the whole retry window (about 72 minutes).
- API tokens and data an app already holds; and an access token the app has stays valid until it expires (10 minutes by
  default) unless the app checks `/userinfo`.
- A change the provider does not learn of: one made in the wallet, at the VTA, or (with a VTC source) between two member
  list refreshes. The VTC source adds up to `refresh_secs` plus 15 seconds to the allow-list case.
- A person who is still admitted: signing out in the app does not sign the person out of the provider (RP-initiated
  logout is out of scope, note §1).

Short app sessions are still the main control; this is the second.

### 13. What a person sees, and what logging out does not do

The sign-in page names the app (`app_name`, else `client_id`), shows the QR code and an **Open on this device** button
(the same link the QR encodes), and the number to enter once the phone has scanned. A code nobody scans expires after about
two minutes; the page then offers **Get a new code**. The confirmation page names the app, shows the person's DID
shortened (the full value is under "Show the full identifier") and has **Continue** and **Not me**. Every page carries a
viewport and the provider's own stylesheet; there is no script on the confirmation and error pages and no asset from
another site.

**Sign-out is not end-to-end.** The provider has no end-session endpoint. An app's own "Log out" ends the app's session
only; the provider session (up to `session_max_secs`, default one hour) stays, so the next person at the same browser can
sign in to that app again with one click and without a phone. Only **Not me** on the confirmation page ends the provider
session (and tells the apps that can receive a logout token). The confirmation page says so. On a shared computer, use
`prompt=login` in the app's authorization request, or set `session_max_secs = 0`, to require the phone every time.

## Development

```sh
cargo test -p vti-oidc-provider
cargo clippy -p vti-oidc-provider --all-targets -- -D warnings
cargo tree -p vti-oidc-provider -e normal -i rsa          # must find nothing
cargo tree -p vti-oidc-provider -e normal -i openssl-sys  # must find nothing
```

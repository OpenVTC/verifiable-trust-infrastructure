# Provision-Integration

A single path for standing up any VTA-managed integration — DIDComm
mediators, webvh-hosting servers, custom template-driven services —
against a VTA that may be online, offline, or air-gapped at the
integration's first boot.

This chapter covers both the **operator how-to** (three transports,
phase-by-phase walkthrough) and the **wire-format reference** (VP
shape, sealed payload shape, VC shape) in one place. Operators can
stop reading after [Operating](#operating); engineers and auditors
should continue into [Wire format](#wire-format) and beyond.

---

## What it is

The integration's operator ends up with an armored sealed bundle
that contains:

- A VTA-issued VC stating the integration's admin authorization at the VTA.
- Private key material for any DIDs the VTA minted on the integration's
  behalf (rendered from a DID template the operator named).
- Any template-produced side outputs the integration needs to boot
  (e.g. `did.jsonl` for webvh DIDs, DIDComm service-endpoint config).
- The VTA's own trust material (DID doc + log) so the integration can
  verify the bundle contents offline.

Three transports carry the same VP-and-sealed-bundle exchange:

1. **File** — air-gapped / offline at *both* ends. Operator
   hand-carries the request and the bundle as files between two
   disconnected hosts.
2. **REST** — PNM-bridged. Operator runs `pnm bootstrap
   provision-integration` from a REST-connected `pnm` session.
   Pass `--create-context` to create the target context inline
   if it doesn't already exist (super-admin only; idempotent).
3. **DIDComm** — same `pnm bootstrap provision-integration`
   command when the operator's `pnm` is connected via DIDComm.
   `VtaClient::provision_integration` dispatches based on how
   the client was constructed.

The sealed bundle returned is identical across all three. Both
REST and DIDComm support the **operator-as-relayer** flow.

### Auth model — onion layers

The authentication model is layered the same way on both
transports:

* **Outer (transport):** the *relayer* is authenticated by the
  bearer token (REST) or the authcrypt sender DID (DIDComm). The
  VTA's ACL gates whether the relayer is allowed to call
  `provision-integration` against the target context.
* **Inner (VP):** the *holder* is authenticated by the
  BootstrapRequest's `DataIntegrityProof`. The VTA HPKE-seals
  the issued bundle to the holder's X25519 derivation, so only
  the holder can open it.

Relayer and holder may legitimately differ. The canonical
example is **air-gap onboarding**: a third-party integration on
a disconnected network signs a BootstrapRequest using its own
ephemeral did:key, transfers the request to the operator's host,
the operator's PNM relays it to the VTA over DIDComm (or REST),
and the operator carries the (encrypted) bundle back across the
air-gap. The relayer doesn't gain anything — they can't decrypt
the bundle, and the VP signature requires the holder's private
key, so they can't forge a VP claiming to be a third party.

The only authorization gate is the relayer's ACL membership in
the target context. It is enforced identically on both
transports.

The sealed bundle returned is identical across all three. Only the
transport differs.

## Preconditions

The provisioning call fails fast (400) if any of these aren't already
true at the VTA:

1. **The target context exists.** `provision-integration` doesn't
   create contexts — that's `vta context provision`'s job. The
   integration lands *inside* an existing context.
2. **The template named in the request is registered.** The error
   suggests the fix: `template '{name}' is not registered on this
   VTA. Register it via 'pnm did-templates create --file <path>
   --context <ctx>' (the file's `name` must be '{name}') then retry`.
3. **The calling operator has admin role in the target context.** ACL
   check is `require_admin` with `allowed_contexts` containing the
   target. Super-admin passes through.
4. **A webvh template has the shape a bundle carries.** The sealed bundle
   gives the integration its signing key and its key-agreement key, each
   under the `verificationMethod` id its published DID document uses. A
   template whose signing key is kept out of the document (`publish: false`),
   or that has no `ka` slot, is refused before anything is minted, with the
   commands that do mint it. `swiyu-verifier` is one: the Swiss Profile Anchor
   forbids both, and a verifier identity is not an integration with an admin.
   Mint it with `pnm did-mgmt dids create --template swiyu-verifier` and hand
   it to the VTC with `pnm keys bundle` → `vtc oid4vp install`, or keep its key
   in the VTA with `vtc oid4vp attach` (`docs/03-vtc/oid4vp-verifier.md`).
5. **At key assurance level 2 or 3, the caller holds `sign-attestation`
   for the VTA's own identity.** When the VTA's own DID has an `attestation`
   role, the authorization credential is an attestation artefact of that
   identity, signed through `vta/dids/attest/0.1` from the caller of the
   provisioning (VTI-VTA-009, Appendix C.2). For the VTA's own identity only an
   administrator with unrestricted act scope holds the capability by its role,
   so in practice provisioning then runs from a super-admin's session. A
   context administrator is refused (403) before anything is minted, the
   refusal is audited as `did.attest`, and the error names the fix. A
   super-admin whose own entry was narrowed past `sign-attestation` is refused
   the same way; another super-admin restores it with
   `pnm acl update <did> --capabilities-all`. At level 1 nothing changes.

Integrations do not rotate keys on their own. The VTA mints the
integration's signing and key-agreement keys once, at provisioning
time, and the integration uses them for the lifetime of the DID. If a
rotation is ever needed — compromised key, operator policy — it's an
admin operation: revoke the old ACL entry and run
`provision-integration` again with a fresh request.

## When a run fails: which half is wrong

Three failures look alike from the operator's chair — the wizard stops
somewhere after "connected" — and each sends you to a different place. The
checklist separates them deliberately.

**"Open TSP session" / "Open DIDComm session" is not an authorization
result.** Opening a TSP session seals to the VTA's mediator; DIDComm's connect
sets this client's ACL *at the mediator*. Neither reads the VTA's ACL, so
neither can tell you the grant landed. Only the REST leg authenticates against
the VTA (`/auth/challenge` runs `check_acl_full`), which is why only that row
says "Authenticate".

**"Verify authorization with the VTA" is the row that asks.** It dispatches
`trust-task-discovery/0.3` — any authenticated caller, answered from the VTA's
own dispatch table — before anything is minted:

| what you see | what it means | what to do |
|---|---|---|
| `<did> is not authorized on <vta>` | no ACL entry for the setup DID **on the VTA you reached** | run `pnm acl create --did <did> --role admin --claim-by 1h` against *that* VTA, and check it is the one you meant |
| `<vta> serves …/0.2 but this client dispatches …/0.3` | version skew | upgrade the VTA, or point the client at one that serves the version it dispatches |
| `<vta> does not serve …, or anything else in that family` | the VTA has no provisioning surface | it is built without the `webvh` feature, or it is not the VTA you meant |
| `Skipped` | the probe could not be answered (old VTA, transport error) | not a failure — the provisioning call still decides |

A grant is per-VTA. The most common version of "it worked yesterday" is a
grant created against one VTA and a wizard pointed at another; the DID in the
error is the one that needs the grant, and the DID beside it is where.

**A skew is readable from the version in the message.** `provision/integration`
moved 0.2 → 0.3 in vta-service 0.22.0 (#1147) with no dual-accept window — 0.2
requires a bare-hex `digest` and forbids the `digestMultibase` 0.3 requires,
and both close their response with `additionalProperties: false`, so no single
response could satisfy the two. If a rejection names **0.2**, the client is
behind; if it names **0.3**, the VTA is.

A VTA new enough to carry this change answers the skew as `unsupportedVersion`
rather than `unsupportedType`, and names the versions it does serve in the
rejection itself (`message`, and `details.servedVersions` for a client). An
older one sends only `unsupportedType` with the URI you asked for — which is
why the client-side probe above exists: it reads the answer from the VTA's task
list instead of from the refusal.

## Built-in templates

Pick the template that matches the integration's deployment role.
Each template emits one fixed DID-document shape — there is no
conditional logic in the renderer, so the template name is a
1:1 promise of what comes out.

| Template | DID-document services | Required vars (renderer) | Required at provision time | Use for |
|---|---|---|---|---|
| `didcomm-mediator` | `DIDCommMessaging` URL endpoint | `URL` | — | DIDComm v2 routing mediator |
| `did-host-http-didcomm` | `WebVHHosting` + `DIDCommMessaging` | `URL`, `MEDIATOR_DID` | `URL` or `WEBVH_SERVER` | Control-plane node — hosts DID logs **and** accepts DIDComm (admin RPC, witness coordination, control-plane traffic) |
| `did-host-http` | `WebVHHosting` only | `URL` | `URL` or `WEBVH_SERVER` | Pure hosting daemon — publishes DID logs over HTTP, no DIDComm. If you also need DIDComm, use `did-host-http-didcomm` |
| `did-host-didcomm` | `DIDCommMessaging` only | `MEDIATOR_DID` | `URL` or `WEBVH_SERVER` | Witness, watcher, or any service consumed via DIDComm only — no public HTTP endpoint |
| `vta-admin` | (none) | (none) | — | Long-term admin DID for `--admin-template` rollover |

Legacy `webvh-control` / `webvh-daemon` / `webvh-server` names are **no longer
accepted** — their one-release alias window has closed. Use the canonical names
in the table above; a stale name is now rejected rather than silently
resolved.

"Required at provision time" applies in addition to the renderer's
`requiredVars`. Any webvh-method template needs to know where its
`did.jsonl` log will be published — pass `--var URL=<host>` for
serverless mode, or `--var WEBVH_SERVER=<id>` to route through a
hosting server registered with `vta did-mgmt servers add`.

---

## Operating

### When to use which transport

| Scenario | Transport |
|---|---|
| First-time setup of a brand-new VTA + first mediator on isolated hosts | **File** |
| Adding an integration to an existing VTA, file-based ops pipeline | **File** |
| VTA reachable over HTTPS from an authenticated PNM workstation | **REST** |
| Already-admin DID provisioning further integrations in the same context | **DIDComm** |

Pick by what the operator has access to, not by what the VTA
supports — all three pass through the same shared library function.

### The principle

- `vta setup` stands up a VTA with no integrations. Done in
  isolation, no network, no dependencies.
- `vta bootstrap provision-integration` runs as a **local CLI**
  against the VTA's own keystore on disk — no HTTP server, no
  DIDComm, no live mediator. Same shared library function that backs
  the REST route; only the I/O differs.
- The integration emits a signed VP request, the VTA produces a
  sealed bundle, the integration opens it. Three files move between
  the two hosts.

Once both endpoints are running and the operator has a hosting
server live, every DID's `did.jsonl` can be published there. Until
then, both DIDs self-host their own logs. No circular dependency.

### File-transport flow

```
┌──────────────────────────┐            ┌──────────────────────────┐
│  Integration host        │            │  VTA host                │
│  (future mediator /      │            │  (already `vta setup`)   │
│   DID-hosting server)          │            │                          │
└──────────────────────────┘            └──────────────────────────┘
            │                                        │
  ┌─────────▼─────────┐                              │
  │ 1. generate VP    │                              │
  │  request.vp.json  │                              │
  │  (signs with      │                              │
  │   ephemeral       │                              │
  │   did:key)        │                              │
  └─────────┬─────────┘                              │
            │     request.vp.json                    │
            └──────────────────────────► ┌───────────▼───────────┐
                                         │ 2. provision-         │
                                         │    integration:       │
                                         │    mint keys, render  │
                                         │    template, issue    │
                                         │    VC, seal bundle    │
                                         └───────────┬───────────┘
            ┌──────────────────────────────── bundle.armor + digest
            │
  ┌─────────▼─────────┐
  │ 3. open bundle    │
  │  verify digest,   │
  │  unseal, install  │
  │  keys + trust     │
  │  bundle + log     │
  └───────────────────┘
```

### Phase 1 — Generate the request (integration host)

On the host that will run the mediator (or DID-hosting server, or whatever).
No VTA contact, no network.

**Mediator example:**

```bash
vta bootstrap provision-request \
    --template       didcomm-mediator \
    --var            URL=https://mediator.example.com \
    --context-hint   mediator-prod \
    --admin-template vta-admin \
    --validity-hours 168 \
    --label          mediator-prod-bootstrap \
    --out            mediator-request.vp.json
```

**`did-host-http` example** (a hosting daemon: DID logs over HTTP, no DIDComm):

```bash
vta bootstrap provision-request \
    --template       did-host-http \
    --var            URL=https://webvh.example.com \
    --context-hint   webvh-host-prod \
    --admin-template vta-admin \
    --validity-hours 168 \
    --out            webvh-host-request.vp.json
```

**`did-host-http-didcomm` example** (a control plane: DID logs **and** DIDComm —
admin RPC, witness coordination, etc.):

```bash
vta bootstrap provision-request \
    --template       did-host-http-didcomm \
    --var            URL=https://webvh.example.com \
    --var            MEDIATOR_DID=did:webvh:mediator.example.com \
    --context-hint   did-hosting-control-prod \
    --admin-template vta-admin \
    --validity-hours 168 \
    --out            did-hosting-control-request.vp.json
```

**`did-host-didcomm` example** (witness/watcher — DIDComm only, no public HTTP):

```bash
vta bootstrap provision-request \
    --template       did-host-didcomm \
    --var            MEDIATOR_DID=did:webvh:mediator.example.com \
    --var            URL=https://logs.example.com \
    --context-hint   did-hosting-witness \
    --admin-template vta-admin \
    --validity-hours 168 \
    --out            did-hosting-witness-request.vp.json
```

`URL` is required for any webvh-method template at provision time so
the VTA knows where the DID's `did.jsonl` log will be published —
even on `did-host-didcomm`, which advertises no hosting endpoint; there `URL`
only gives the node its wallet sign-in entries (`TrustTaskHTTPS` and
`SignInPortal` on its origin, see
[DID templates](did-templates.md#wallet-sign-in-on-a-did-hosting-node-signinportal)).
The TSP shapes are `did-host-http-tsp` (HTTP + `TSPTransport`,
`URL` and `MEDIATOR_DID`) and `did-host-tsp` (`TSPTransport` only,
`MEDIATOR_DID`). Pass `--var WEBVH_SERVER=<id>` instead to route through a
hosting server already registered with `vta did-mgmt servers add`.

What this does:

1. Mints a fresh ephemeral Ed25519 keypair — this is the VP's
   `holder` DID. Scoped to this one bootstrap round-trip; the
   long-term admin DID you end up with is minted by the VTA in
   Phase 2 if you pass `--admin-template vta-admin` (recommended).
2. Persists the seed under
   `~/.config/vta/bootstrap-secrets/<bundle_id>.key` (mode 0600 on
   Unix, ACL-hardened on Windows). You'll need it in Phase 3 to
   decrypt the returned bundle.
3. Signs a VP (W3C Verifiable Presentation) carrying the template
   name, variables, and context hint. The VP is valid for 168 hours
   (7 days) by default — widen or narrow with `--validity-hours`.
4. Writes the VP to `--out` as JSON.

Also available as `pnm bootstrap provision-request ...` — same
shape, different binary, different default seed directory
(`~/.config/pnm/bootstrap-secrets/`).

| Flag | Required | Notes |
|---|---|---|
| `--template` | yes | Built-in (`didcomm-mediator`, `did-host-http`, `did-host-http-didcomm`, `did-host-didcomm`, `did-host-http-tsp`, `did-host-tsp`, …; `pnm did-templates list-builtins` lists them all) or operator-uploaded template name. |
| `--var KEY=VALUE` | varies | Template-specific. Values are parsed as JSON when possible (`true`, numbers, arrays, objects, quoted strings); unquoted values are treated as strings. |
| `--context-hint` | recommended | The VTA context the integration will live in. The VTA operator confirms; mismatch is rejected, not silently normalized. |
| `--admin-template` | recommended | Typically `vta-admin`. The VTA mints a long-term admin DID under its own key custody and binds authorization to it — the ephemeral key stays throwaway. Omit only if you intentionally want the ephemeral `client_did` to remain the admin. |
| `--validity-hours` | default 168 | 7 days. Setup-file shuffling is slow; don't set too low. |
| `--label` | optional | Shows up in the VTA's audit log. |
| `--seed-dir` | optional | Override the default `~/.config/vta/bootstrap-secrets/` for CI or sealed images where `$HOME` isn't writable. |
| `--out` | yes | Path to write the signed VP. |

**Hand off:** copy `mediator-request.vp.json` (or equivalent) to the
VTA host. Any transport is fine — `scp`, USB, carrier pigeon. The VP
is not secret; its value is operator-signed intent.

### Phase 2 — Provision (VTA host)

On the VTA host. The VTA process does **not** need to be running;
this command operates directly on the store on disk.

```bash
vta bootstrap provision-integration \
    --request  mediator-request.vp.json \
    --context  mediator-prod \
    --out      mediator-bundle.armor
```

(Omit `--context` if the request's `contextHint` is authoritative.
Add `--create-context` to provision the context inline if it does
not yet exist — idempotent, equivalent to running
`vta context create --id mediator-prod` first.)

What it does:

1. Loads the VTA's config + opens the store.
2. Verifies the VP: signature (against the ephemeral `holder`),
   types, freshness (`validUntil`), context agreement.
3. Resolves the target context (must already exist, or pass
   `--create-context` to allocate it inline; `--context` must match
   the request's `contextHint` if one is set).
4. Mints the integration's DID + keys via the named template. In
   greenfield setup — no webvh hosting server exists yet — this runs
   in **serverless mode**: the VTA writes `did.jsonl` to its own
   store and the operator publishes it wherever (S3, nginx, GitHub
   Pages) later.
5. Mints the long-term admin DID if `adminTemplate` is set.
6. Issues a `VtaAuthorizationCredential` signed with the VTA's key.
7. HPKE-seals a `TemplateBootstrapPayload` (integration keys, admin
   keys, webvh log, VTA trust bundle, VC) to the VP holder's X25519
   derivation.
8. Writes the admin ACL row, once the bundle is sealed.
9. Writes the armored bundle to `--out` and prints the SHA-256 digest
   plus provisioning summary.

**Preconditions** (call fails fast if):

- The calling operator isn't admin of the target context (on the
  CLI path this is synthesised as super-admin — the operator running
  the CLI has root access to the keyspace; ACL gating is enforced on
  the REST endpoint where it actually matters).
- The template isn't registered or known as a built-in.
- The request has expired (`validUntil` past, ±5 min skew).
- The request's signature doesn't verify against the holder DID.

**Hand off:** copy `mediator-bundle.armor` to the integration host.
Communicate the printed SHA-256 digest **out-of-band** — different
channel than the bundle file itself. Examples:

- Print the digest on the VTA-host terminal, type it into a Signal
  message to the integration operator.
- Drop the bundle on shared storage, text the digest.

The digest is the trust anchor. Without it, a bundle tampered in
flight is undetectable.

**Publish the `did.jsonl` files.** Both DIDs are in serverless mode
at this point. The VTA wrote:

- `data/vta/...<vta_did>.../did.jsonl` — the VTA's own log. Publish
  at the URL in `[vta_did] url` from `setup.toml`.
- The integration's `did.jsonl` is inside the sealed bundle as a
  `WebvhLog` output. Phase 3 installs it; the integration operator
  publishes at the URL they supplied in `--var URL=...`.

### Phase 3 — Open the bundle (integration host)

Back on the integration host. Verify and install.

```bash
vta bootstrap open \
    --bundle         mediator-bundle.armor \
    --expect-digest  <digest-from-OOB-channel>
```

(Or `pnm bootstrap open` if you used the `pnm` side in Phase 1.)

What it does:

1. Verifies the OOB digest matches the armored bundle's hash. Aborts
   loudly on mismatch; there is no silent TOFU.
2. Looks up the stashed seed by `bundle_id`
   (`~/.config/vta/bootstrap-secrets/<bundle_id>.key`).
3. Derives the X25519 HPKE secret from the Ed25519 seed.
4. Decrypts the sealed bundle.
5. Prints the payload summary — template name, kind, secret count,
   outputs, VTA URL.

`vta bootstrap open` today **prints** the payload contents; it does
not automatically install them into the integration's keystore. That
install step is integration-specific and lives in the integration's
own setup wizard (mediator repo, did-hosting-daemon repo, etc.).
Those wizards use the SDK directly — see [SDK surface](#sdk-surface).

**What the integration installs:**

| Field | Install into |
|---|---|
| `secrets[integration_did]` | Integration's signing + key-agreement keys — persist into its own keystore (keyring, file, TEE). |
| `secrets[admin_did]` (if admin rollover) | Long-term admin DID keys — persist as the integration's admin identity. |
| `outputs: [WebvhLog { did, log_content }]` | Save `log_content` to disk; operator publishes at the URL from Phase 1's `--var URL=`. |
| `vta_trust_bundle` | VTA DID + root key + context id. Persist so the integration trusts incoming DIDComm from that VTA. |
| The inner VC | Archive for audit. The VTA's ACL is the authoritative authorization source in steady state — this VC is bootstrap-transport only and never re-verified after first open. |

### REST transport (PNM bridge)

When the VTA is reachable over HTTPS from the operator's
workstation, skip the file shuffle:

```bash
pnm bootstrap provision-integration \
    --request    mediator-request.vp.json \
    --vta        prod                       # which VTA (from PNM config)
    --context    mediator-prod \
    --out        mediator-bundle.armor
```

Sends the signed `provision/integration/0.3` Trust Task over the
session's transport (TSP, DIDComm, or HTTPS on `/trust-tasks`). PNM
authenticates to the VTA with the operator's session; the VTA does
the provisioning server-side using the same library function the
offline CLI uses. The returned armored bundle is identical.

### DIDComm transport

Used when an integration that already holds admin role in a context
provisions further integrations in the same context over its own
DIDComm session. The integration calls
`vta_sdk::provision_integration::didcomm::provision_integration_didcomm`,
which packs an authcrypt'd DIDComm message carrying the same VP and
parses the same sealed-bundle response.

Protocol URI (canonical Trust Task registry):
`https://trusttasks.org/spec/provision/integration/0.3`, the only version
served. The handler verifies the VP over the bytes as received so the
holder's casing survives. The legacy
`firstperson.network/protocols/provision-integration/1.0/*` URI and the
earlier 0.1 / 0.2 versions are retired.

The VTA checks two layers. The Trust Task spine authenticates the
*relayer* — the transport-proven sender, bound to the document's issuer
(`auth_for_trust_task_envelope` over DIDComm) — and its ACL entry; the
operation then verifies the VP's `DataIntegrityProof`, which authenticates
the *holder*. Relayer and holder may differ (the air-gap flow relies on it):
the bundle is sealed to the holder, so a relayer cannot open it.

Precondition: `client_did` must already hold admin role in the
target context. This is the expected shape for an admin DID minted
in a prior provision-integration rollover provisioning further
integrations.

### Repeat for additional integrations

Every integration goes through the same three phases with the same
CLI. Different `--template`, different `--var` values, different
`--context-hint`. Provision a second mediator in another context,
add a webvh hosting server, then a custom integration from an
operator-uploaded template — all one flow.

Once a hosting server is live and both the VTA's and earlier
integrations' `did.jsonl` files are published there, subsequent
integrations can use `--var WEBVH_SERVER=<registered-id>` (and
optionally `--var WEBVH_PATH=<path>`) to have the VTA publish the
new integration's log directly to that server instead of
self-hosting.

`WEBVH_PATH` is the **only** input to the DID's path — the integration's
service `URL` (its DIDComm endpoint) never influences the DID name. The
value resolves as:

- **omitted** → the hosting server auto-assigns a random path. This is
  the default; re-running provisioning mints a fresh name each time
  rather than colliding on a deterministic one.
- **a label** (e.g. `--var WEBVH_PATH=acme`) → `did:webvh:<scid>:<host>:acme`.
- **`.well-known`** (the root DID, served at `/.well-known/did.jsonl`) →
  rejected on a shared hosting server, because a domain's root slot can
  belong to only one tenant. Root DIDs are available only in **serverless**
  mode (omit `WEBVH_SERVER` and self-host at the bare `URL`).

An already-taken explicit path returns a clean `409 Conflict` ("path
already taken"), not a server error.

On a multi-tenant hosting server, add `--var WEBVH_DOMAIN=<name>` to
pin which tenant domain the DID is allocated under (the
`did:webvh:<scid>:<host>` host slot). Omit it to let the server run
its own resolution chain (the caller's ACL default → system default).
Like `WEBVH_SERVER` / `WEBVH_PATH`, `WEBVH_DOMAIN` is transport
metadata consumed VTA-side — it never reaches the template renderer.
Discover legitimate domain values with
`pnm did-mgmt dids list-domains --server <id>`. The `vtc setup`
wizard surfaces this as an interactive picker after the ACL grant.

### Exporting existing context state (offline admin handoff)

A second offline scenario: the operator has an
**already-provisioned** context and wants to hand it — its DID material
and an admin identity — to a new or backup admin host. Same
sealed-transfer envelope, different payload shape —
`SealedPayloadV1::ContextAdminGrant` (for a recipient that can take it up),
`SealedPayloadV1::ContextProvision` or `SealedPayloadV1::DidSecrets`
instead of `TemplateBootstrap`.

```bash
# Hand a context to a new admin: all DID keys + DID document + log,
# and the recipient's own request key enrolled as the context's admin.
# The DID's operational keys (signing, KA, pre-rotation) are
# auto-included — the operator doesn't name them.
vta context reprovision \
    --id        mediator-prod \
    --recipient new-admin-request.json \
    --out       mediator-prod-handoff.armor

# Export all active keys in a context as a portable DID secrets bundle
# (DID + keys only, no admin credential).
vta keys bundle \
    --context   mediator-prod \
    --recipient backup-admin-request.json \
    --out       mediator-prod-keys.armor
```

The consumer generates their bootstrap request with `pnm bootstrap
request` (or `vta bootstrap request`; v1 or v2 shape — any recipient
keypair, not the VP-framed one the `provision-*` flow uses), hands the
JSON to the VTA-host operator, and opens the returned armored bundle
with `pnm bootstrap open`.

Same flags work with `pnm contexts reprovision` / `pnm keys bundle`
on an admin workstation that can reach the VTA — the wire shapes and
sealing logic are shared via `vta-cli-common`.

#### Where the admin identity comes from

A client mints its own key and its private key never leaves it
(VTI-CLT-001, VTI-CLT-002). A reprovision therefore offers three
sources, most secure first:

| Flag | Admin identity | Private key in the bundle | ACL entry |
|---|---|---|---|
| `--grant` | the recipient's own request key (`client_did`) | **none** | bootstrap: `claimBy` 24 h (`--admin-expires`), no expiry |
| `--mint-admin-key` | a key minted by the reprovisioning command, outside the keystore | yes, sealed | permanent |
| `--admin-key <id>` | an existing VTA-held key (`pnm`: no id = pick from the context's admin credential keys) | yes, exported (`keys/export-secret`) | permanent (written if absent) |

**The default picks by what the recipient can take up.** A bootstrap
request may declare, signed by its own key, the payload kinds its
consumer can take up (`accepts`, with `accepts_proof` over the domain
tag, the key, the nonce and the list). `pnm bootstrap request` declares
`context_admin_grant`. With the declaration the default is the grant;
without it — an older pnm, an inline `--recipient-did`, mediator setup,
a trust registry, anything that installs a credential file — the
default is `--mint-admin-key`, and the command says so. `--grant`
refuses a request without the declaration, with the fix. The signature
means a relay cannot add a declaration; a relay that strips one only
moves the recipient back to the minted bundle it can install.
`pnm bootstrap request --no-admin-grant` leaves the declaration out, for
a producer too old to read it (such a producer refuses the request as
`unknown field accepts`; a Fig producer also needs `--classical` — see
[Upgrading](#upgrading-a-current-pnm-with-a-fig-vta--pnm)).

**The grant: the recipient's own key.** The bootstrap request already
names an Ed25519 `did:key` the recipient minted and holds — the key
the bundle is sealed to (a v2 request's X-Wing key is signed by it). The
reprovision enrols that `did:key` as an admin acting in the context
alone, as a bootstrap entry: a claim deadline (`claimBy`) 24 h out, or
`--admin-expires`, and no expiry (VTI-CLT-012, VTI-CLT-014), and seals a
`ContextAdminGrant`: the context,
the VTA's DID and URL, the enrolled DID, the entry's expiry and label,
and the DID material — no admin private key. The recipient takes it up
with:

```bash
pnm bootstrap open --bundle mediator-prod-handoff.armor \
    --expect-digest <sha256-hex> --out admin-credential.json
```

which checks that the grant names this request's own key, mints a
fresh long-term `did:key` and keeps it in `pnm`'s bootstrap secret
store beside the request seed, bound to the bundle id
(`bootstrap-secrets/<bundle_id>.successor.key`, 0600; VTI-CLT-033),
signs in as the request key, and rotates the bootstrap entry onto the
long-term key with `acl/swap-key` (VTI-CLT-025 – 030). The rotation
clears `claimBy` and keeps everything else exactly — role, context,
label, and the absent expiry — so the long-term admin is standing; until
it is claimed the entry may write no entry for another subject
(VTI-ACL-053) and lapses at `claimBy`. `pnm` then
confirms, whatever the rotation answered: it signs in as the long-term
key and, as that key, checks that it is an admin of the context and
that the request key's entry is gone (VTI-CLT-031). Only then does it
write `--out` and delete the staged key and the request seed
(VTI-CLT-034), and report success.

An interrupted take-up is resumed by running the same command again
before the entry lapses at `claimBy` (VTI-CLT-035): the request seed and the staged
key are kept on any failure, and the retry uses that same key — to the
same `--out` path or another one. If the rotation went through but
`--out` could not be written, `pnm` says so, names the new admin DID,
and the retry writes it.

`--out` must not exist. The take-up never uses a key it finds in an
existing file — a credential left by an earlier provisioning, still an
admin or since revoked, is not this grant's, and rotating the grant onto
it would re-enrol it (#3248). An existing `--out` is refused before
anything is sent, unless it holds exactly the staged key (this take-up
wrote it and was stopped before cleaning up); `--force` replaces it,
once the take-up has succeeded, with the staged or a freshly minted
key. A provisional entry that is never taken up — an undelivered
bundle, or a crash between the ACL write and the bundle write — lapses
by itself at its `claimBy`.

The take-up needs the VTA running and reachable at its public URL.
Confirm the recipient's `did:key` with them over a channel other than
the one that carried the request (VTI-CLT-015): enrolment is what it
authorizes. A request key is single-use: reprovisioning to one that
already has an entry is refused, with the `acl delete` that frees it.

**`--mint-admin-key`** is what a consumer that can only install a
credential file gets by default, and forces it for any recipient — for
one that is set up before the VTA can be reached, say (the *seal last*
order in [Sealing and unsealing](seal-and-unseal.md)), where a grant
could not be taken up yet.
The key is minted in the command, as `pnm contexts provision` does: the
VTA keeps no key record for it and never exports it; only its public
`did:key` is registered, and the private key leaves the command only
inside the sealed `CredentialBundle`. Because such a key has no record
at the VTA, a later reprovision cannot offer it for reuse.

**`--admin-key <id>`** reuses an already-stored identity — rotation,
backup recovery, or a deliberate multi-admin setup. That key's private
half is held by the VTA and exported into the bundle, so it remains in
the VTA's custody. A verification method of a DID is refused, since
one key does not serve as both a DID's key and an administrator's
identity (VTI-KEY-021).

Every path seals before it writes: a failure before the ACL write
leaves nothing behind, and if the bundle then cannot be emitted, the
entry is removed again. The DID's operational keys are always included
and are never the admin credential.

#### Revoking earlier reprovisions

Every entry a reprovision creates is labelled `admin-reprovision`
(`--admin-label X` gives `admin-reprovision: X`), so a later reprovision
of the same context can find them — admins acting in exactly that
context and nowhere else, with that label. Once the new bundle is
handed out, they can be revoked:

- on a terminal, they are listed and the command asks (default: revoke);
- `--revoke-previous` revokes them without asking;
- `--keep-previous`, or no terminal and no flag, keeps them and prints
  the `acl delete` for each.

Keeping is the non-interactive default because revoking cannot be
undone: a script reprovisioning a second recipient must not lock out
the first, and a new default entry is only provisional until its
recipient takes it up. The caller's own entry, an admin acting in any
other or any wider scope, and an entry with another label are never
candidates. Online, nothing is offered when the client's own DID is
unknown.

#### Upgrading: a current pnm with a Fig `vta` / `pnm`

Two request fields arrived after VTI-Fig: the version 2 (X-Wing) key
(#3090) and the admin-grant declaration (#3204). Ginkgo is the first named
release to read them. Every Fig `vta` and `pnm` predates both.

**Symptom.** A Fig producer — `vta contexts reprovision` (offline),
`pnm contexts reprovision`, `vta` / `pnm keys bundle` — refuses a request
file made by a current `pnm bootstrap request`:

```text
parse BootstrapRequest: unknown field `kem_key`, expected one of `version`, `client_did`, `nonce`, `label` …
parse BootstrapRequest: unknown field `accepts`, expected one of `version`, `client_did`, `nonce`, `label` …
```

The first is a default request; the second, one made with `--classical`.

**Cause.** Fig's `BootstrapRequest` is `deny_unknown_fields` and knows
only version 1, so it refuses the whole request at the first field it
does not know rather than ignoring it. By default a current
`pnm bootstrap request` writes a version 2 request (`kem_key`,
`kem_key_proof`) and declares, signed by the request key, that it can
take up a `ContextAdminGrant` (`accepts`, `accepts_proof`, above). The
refusal is printed by the producer's tool, on the producer's machine:
the request file is never sent anywhere the current `pnm` would see the
error.

**Workaround.** Make a version 1 request without the declaration, and
hand the new file over:

```bash
pnm bootstrap request --out new-admin-request.json --classical --no-admin-grant
```

The Fig producer then seals what it always has: a bundle carrying an
admin key, opened with `pnm bootstrap open` as before. The bundle is not
post-quantum (version 1). Upgrading the producer's `vta` / `pnm` removes
the need for both flags. The other direction needs nothing: a request
from a Fig `pnm` is version 1 with no declaration, and a current producer
seals it a bundle carrying a minted admin key.

**Reprovision defaults changed too.** With a current `vta` / `pnm` on the
producer's side, `contexts reprovision`:

- sends a **no-key grant** to a request that declares it can take one up,
  and an admin key minted in the command (#3200) only to one that does
  not. Fig sealed an admin key into every bundle, minted at the VTA. The
  recipient takes the grant up with `pnm bootstrap open … --out
  <credential>`, which needs the VTA reachable; until then the entry is
  provisional and lapses after 24 h (`--admin-expires`). See
  [Where the admin identity comes from](#where-the-admin-identity-comes-from);
- takes `--grant` (refuse a request without the declaration),
  `--mint-admin-key` (a key in the bundle, for any recipient) or
  `--admin-key [<id>]` (export a key the VTA holds) to choose explicitly;
- offers to revoke the admin entries earlier reprovisions left
  (`--revoke-previous` / `--keep-previous`; keep when there is no
  terminal). See [Revoking earlier reprovisions](#revoking-earlier-reprovisions).

A script that reprovisions a recipient set up before its VTA is reachable
should pass `--mint-admin-key`, since a grant cannot be taken up yet.

---

## Wire format

### Request: Verifiable Presentation

A JSON file the integration's operator hands to the VTA admin (or
submits via PNM). Signed by the ephemeral key behind `client_did`.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://openvtc.org/contexts/bootstrap-v1"
  ],
  "type": ["VerifiablePresentation", "BootstrapRequest"],
  "holder": "did:key:z6Mk...",
  "id": "urn:uuid:...",
  "nonce": "base64url-16-bytes",
  "validUntil": "2026-04-20T12:00:00Z",
  "label": "mediator/conf/mediator.toml",
  "ask": {
    "type": "TemplateBootstrap",
    "template": { "name": "didcomm-mediator", "vars": { "URL": "..." } },
    "adminTemplate": { "name": "vta-admin", "vars": {} },
    "contextHint": "prod-mediator",
    "note": "optional human-readable hint"
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "verificationMethod": "did:key:z6Mk.../#...",
    "proofPurpose": "authentication",
    "created": "2026-04-20T11:00:00Z",
    "proofValue": "z..."
  }
}
```

Enforcements at `.verify()` time:

- Proof verifies against `holder`'s DID doc (resolve `did:key`,
  extract key, verify signature over JCS-canonicalized bytes).
  `verificationMethod` must reference the same DID as `holder` —
  forged holder substitution rejected.
- `validUntil` is in the future (with ±5 minutes clock-skew tolerance —
  W3C-typical verifier default, applied symmetrically to `validFrom`
  when present).
- Cryptosuite must be `eddsa-jcs-2022` — widens when we intentionally
  accept new suites, not as a side effect.
- `@context` is present but not processed (JCS canonicalizes the JSON
  structure directly, no JSON-LD expansion).
- `proofPurpose == "authentication"`.
- At most one of `kemKey` and `mlKem1024Key` (below), each decoding to a
  key of its suite; a key that does not decode is refused, never sealed
  with another suite.

**The sealed-transfer suite.** The VP names the suite its bundle comes
back under, covered by the proof. `kemKey` (an X-Wing key) asks for the
post-quantum v2 and is what every request carries by default;
`mlKem1024Key` (an ML-KEM-1024 key) asks for v3; neither asks for v1. The
holder refuses a bundle of any other version, so a relay cannot downgrade
it. Pick the suite with `--suite v1|v2|v3` on `vta` / `pnm bootstrap
provision-request` (`ProvisionRequestBuilder::sealed_transfer_v3` in the
SDK). v3 is opt-in: a VTA that serves no `provision/integration/0.5`
refuses the request.

### Payload: `SealedPayloadV1::TemplateBootstrap`

```rust
pub enum SealedPayloadV1 {
    AdminCredential(Box<CredentialBundle>),
    ContextProvision(Box<ContextProvisionBundle>),
    DidSecrets(Box<DidSecretsBundle>),
    AdminKeySet(Vec<LabeledKey>),
    RawPrivateKey(RawPrivateKey),
    /// Generic template-driven integration bootstrap.
    TemplateBootstrap(Box<TemplateBootstrapPayload>),
}

pub struct TemplateBootstrapPayload {
    /// VTA-issued VC: "holder is admin of context X at VTA Y, operator
    /// of DID Z". Short-lived (validUntil ~1h), verifiable offline via
    /// the trust bundle below.
    pub authorization: VerifiableCredential,
    /// Private key material for DIDs the VTA minted for the holder.
    /// Keyed by DID. Secrets are `Zeroizing<[u8;32]>` at use.
    pub secrets: BTreeMap<String, DidKeyMaterial>,
    /// Non-credential first-boot config the integration needs.
    pub config: TemplateBootstrapConfig,
}

pub struct DidKeyMaterial {
    pub did: String,
    pub signing_key: KeyPair,   // ed25519
    pub ka_key: KeyPair,        // x25519
}

pub struct KeyPair {
    pub key_id: String,                 // DID URL with fragment
    pub public_key_multibase: String,
    pub private_key_multibase: String,  // Zeroizing at rest
}

pub struct TemplateBootstrapConfig {
    pub template_name: String,
    pub template_kind: String,
    pub did_document: serde_json::Value,
    pub outputs: Vec<TemplateOutput>,
    pub vta_url: Option<String>,
    pub vta_trust: VtaTrustBundle,
}

pub enum TemplateOutput {
    /// webvh `did.jsonl` content. Integration writes to
    /// `/.well-known/did.jsonl` at first boot.
    WebvhLog(String),
    /// DIDComm service-endpoint advertisement.
    DidCommService { url: String, accept: Vec<String>, routing_keys: Vec<String> },
    // Grow here as new template kinds need new side-outputs.
}

/// Proves nothing by itself: whoever makes the bundle chooses all three.
/// Checked against the VTA DID known from elsewhere, see below.
pub struct VtaTrustBundle {
    pub vta_did: String,
    pub vta_did_document: serde_json::Value,
    /// For `did:webvh` VTAs — raw `did.jsonl`, which the document is
    /// verified by. None for self-resolving methods like `did:key`.
    pub vta_did_log: Option<String>,
}
```

### Payload: `SealedPayloadV1::TemplateBootstrapKeyRoles` (level 2)

A key-role template (`schemaVersion` 3, e.g. `vtc-key-roles`) provisions a
level-2 `did:webvh`, created exactly as `vta/dids/create` creates one: its
keys by role, its first log entry signed by its own `update` key. The bundle
carries the integration's keys by role:

```rust
pub struct TemplateBootstrapKeyRolesPayload {
    pub authorization: serde_json::Value,
    /// The integration DID's `operational` and `messaging` keys.
    pub integration: RoleKeyMaterial,
    /// A rolled-over admin DID's pair, when one was minted.
    pub secrets: BTreeMap<String, DidKeyMaterialV2>,
    pub config: TemplateBootstrapConfig, // document + did.jsonl
}

pub struct RoleKeyMaterial {
    pub did: String,
    pub assurance_level: u8,
    pub keys: Vec<RoleKeyPair>, // role, keyType, key_id, public, private
}
```

It never carries the integration's `attestation` keys, its `update` key or
the committed successor (VTI-VTA-033): those stay in the VTA, never
exportable. The holder refuses a bundle carrying any of them
(`RoleKeyMaterial::check_deliverable`). The operator's out-of-band grant of
the context to the holder counts as the step-up a level-2 creation otherwise
asks for (VTI-KEY-180) **only when the holder sends its own request**: the
caller must be the holder the signed request names, and an admin of the
target context. A relayer that is not the holder is refused before anything
is minted; grant the holder the context (`pnm acl create --did <holder>
--role admin --contexts <context> --expires 1h`) and let it send the request,
or create the identity with `vta/dids/create`, which holds for the step-up.
A resubmission of the same signed request resumes a creation an earlier
submission left unfinished rather than minting a second DID. Once a bundle is
sealed it is kept for an hour, and the same request sent again in that time
(a response lost on the way back) gets that same bundle, never one sealed
again; after the hour the request is refused and the holder signs a new one.
A request reusing an earlier one's nonce for another context, template,
variables or recipient key is refused `vta/dids:previewStale`, never answered
with the earlier identity. With an admin rollover the holder's claim
rotation onto the long-term admin (a `--claim-by` grant), or its retirement,
happens only once the answer is recorded: the rotation is checked before the
bundle is sealed and written after, so a holder whose response was lost still
authenticates, sends the request again, gets the same bundle, and the
rotation completes then, once. A response lost after the rotation cannot be
fetched again: the rotation moves the holder's entry off its key. A rollover that fails
is retried by the reconciler from its record; one nobody attempted is
performed after five minutes. An expired answer's nonce is spent before the
answer is dropped. A request that is never sent again leaves its creation to
the reconciler: once its claim is `APPLY_LEASE_SECS` + 600 seconds old, a
self-published creation is set aside and its keys destroyed; a hosted one only
when its hosting service names no head and serves no log, on two reads at
least 600 seconds apart. One its hosting service serves is kept and alerted
for an operator, never dropped, and so is a creation whose publish failed on
this side while the host may have stored it. `DID_METHOD=webs`,
`DID_METHOD=scid` and `SCID_ALSO_KNOWN_AS=true` are refused for a key-role
template. A level-1 template is provisioned exactly as before.

### VC: `VtaAuthorizationCredential`

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://openvtc.org/contexts/vta-authorization-v1"
  ],
  "type": ["VerifiableCredential", "VtaAuthorizationCredential"],
  "issuer": "did:webvh:vta.example.com",
  "validFrom": "2026-04-20T11:00:00Z",
  "validUntil": "2026-04-20T12:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6MkVtaMintedAdminDid...",
    "adminOf": {
      "vta": "did:webvh:vta.example.com",
      "context": "prod-mediator",
      "role": "admin"
    },
    "operatorOf": {
      "did": "did:webvh:mediator.example.com",
      "template": "didcomm-mediator"
    }
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "verificationMethod": "did:webvh:vta.example.com#assertion-key",
    "proofPurpose": "assertionMethod",
    "created": "2026-04-20T11:00:00Z",
    "proofValue": "z..."
  }
}
```

`credentialStatus` is deliberately absent — this VC is not revocable
via a status list. Lifecycle is entirely expiry-based.

At key assurance level 2 or 3 the VTA signs this credential with every
active key of its own identity's `attestation` role, so `proof` is an array
(a proof set: `eddsa-jcs-2022` and `mldsa44-jcs-2024` with the built-in
templates), or an object when the role holds one key. Each signing is
recorded (`did.attest`, and a record naming the provisioning task, the
caller and the credential's digest — never the credential). A verifier holds
the set to the VTA's DID document (`verify_vta_authorization_credential_against`,
VTI-KEY-100 – 102, VTI-KEY-222).

`credentialSubject.id` is **the long-term admin DID** — equal to
`client_did` when no rollover was requested, or to the VTA-minted
DID when the request carried `adminTemplate`. The two cases are
distinguishable from the response summary (`admin_rolled_over`,
`admin_did`) but indistinguishable on the VC itself: holders simply
look up `secrets[credentialSubject.id]` to find the matching keys.

## Verification at integration first-boot (offline)

1. Parse the armored bundle, run sealed-transfer integrity checks
   (digest matches `--expect-digest`).
2. Verify sealed-transfer producer assertion: `DidSigned` by `vta_did`.
   The integration must know `vta_did` from elsewhere; the one in the
   bundle is compared with it. Work its document out from that DID
   ([what an offline check covers](#what-an-offline-check-covers)),
   and verify the signature by it.
3. Open the HPKE envelope (integration's X25519 secret, derived
   from the Ed25519 seed it kept at request-creation time).
4. Deserialize `TemplateBootstrapPayload`.
5. Verify `authorization` VC: same trust anchor as step 2. Check
   signature, `validUntil`, subject matches `client_did`.
6. Verify `config.did_document` matches the bundled `operatorOf` DID
   (sanity check: "the doc describes the DID the VC says I operate").
7. Write `did.jsonl` if the template emitted one; install keys from
   `secrets` keyed by the DIDs the VC authorizes; write VTA URL +
   trust bundle.
8. VC stashed for audit; never re-verified. ACL is the authority
   from here on.

Everything above happens with no network access. The integration's
subsequent VTA interactions use the installed credentials against
the VTA's native auth, where the VTA's ACL governs.

**Bundle open is not VTA-authoritative.** Bundle verification
confirms the VTA *issued* the authorization — not that it
*currently* holds. Between issuance and open, the VTA's ACL can
change (admin revokes the entry, operator decides not to proceed). A
verified bundle install is tentative until the integration's first
successful VTA interaction. If the ACL has been withdrawn before
first call, the VTA returns 403 and the integration logs the
inconsistency and halts. This is working as intended — the cost of
the tentative window is bounded (zero operation succeeds without ACL
approval), so we accept it rather than introduce a second
authoritative channel.

**Clock-skew note.** The VC's `validUntil` check uses the same ±5min
tolerance as the VP's. The VC's `validFrom` is checked with the same
skew. This is a verifier-library default; we rely on
`affinidi-data-integrity`'s defaults rather than overriding.

### What an offline check covers

`verify_template_bootstrap` in `vta-sdk` works the VTA's document out from
the DID the integration expects, and never takes it from the bundle as it is:

- `did:webvh`: the log in the bundle is replayed. The bundle is refused if
  the log is missing, does not verify, belongs to another DID, says that the
  DID is deactivated, or gives another document than the one in the bundle.
- `did:key`: the DID is the key.
- Any other method: refused, because its document has to be resolved.

Its limits:

- An old log verifies too. A log that ends before a later key change still
  gives the earlier key, and nothing in the bundle shows that. The
  out-of-band digest, or resolving the DID, does.
- The witness proofs of a DID log are not in the bundle, so
  `verify_template_bootstrap` refuses a log that names witnesses.
- A `did:key` VTA signs bundles as `#sealed-transfer-0`, a key that a
  `did:key` does not give. The VC can be checked, that signature cannot.

`pnm bootstrap open` and `vta bootstrap open` with `--expect-vta-did` say
which of these were checked. What could not be checked, such as a DID with
witnesses, is accepted only with `--expect-digest` and is not called
verified. Without the digest nothing is called verified.

## Admin-DID rollover (optional)

The VP's `ask.adminTemplate` field is an **optional** second template
reference that promotes the bootstrap from "issue a VC to the
ephemeral `client_did`" to "mint a long-term admin DID under VTA key
custody and bind the VC + ACL row to *that*". The ephemeral
`client_did` keeps its role as the sealing recipient but gains no
steady-state authority — it's purely a transport key.

Motivation: the ephemeral `client_did` is a `did:key` the holder
generated locally to author the VP. Making that DID the long-term
admin principal ties the ACL row to a short-lived private key that
may have been handled outside the VTA's custody. Rolling over to a
VTA-minted admin DID at bootstrap time puts the admin identity under
the same BIP-32 / keystore / audit infrastructure as every other DID
the VTA manages.

How it works:

1. Request includes `"adminTemplate": { "name": "vta-admin", "vars": {} }`
   (built-in) or a custom operator-registered template with
   `kind: "admin"`.
2. VTA's `provision_integration` library fn renders the admin template,
   mints a fresh Ed25519 key via the normal BIP-32 derivation under
   the target context's base path, registers a `KeyRecord` at
   `{admin_did}#{multibase}`, and returns `(admin_did, priv_mb)`.
3. Admin DID is added as a second entry in `payload.secrets`, keyed
   by the admin DID. Both the Ed25519 signing key and the canonical
   X25519 key-agreement derivation are populated so holders that
   DIDComm-authenticate as the admin DID don't need to derive X25519
   themselves.
4. The authorization VC's `credentialSubject.id` is set to the
   VTA-minted admin DID, not `client_did`.
5. The ACL row is written for the VTA-minted admin DID, and the
   ephemeral `client_did`'s own row (if the operator granted one) is
   retired — or, when the ephemeral is the caller and holds a bootstrap
   entry, that entry is rotated onto the admin DID (see below). No transient ACL row is created for `client_did` by the
   VTA — if bundle open fails, there's nothing to clean up.

### Who writes the long-term row: the claim rotation

When an **operator** (or a relayer) runs provision-integration, the
long-term admin row is an ordinary grant, bounded by the operator's own
entry (VTI-ACL-053).

When the **ephemeral itself** is the authenticated caller — the usual
online flow — the VTA does not write a new row for the long-term admin;
it *rotates* the ephemeral's own entry onto the VTA-minted admin DID (a
**claim rotation**, audited as `acl.swap`). Rotation keeps an entry's
expiry exactly (VTI-CLT-029), so the ephemeral must be granted as a
**bootstrap entry**: a short claim deadline (`claimBy`, VTI-CLT-014)
and no expiry, rather than a short expiry:

```sh
pnm contexts create --id <ctx> --name "…" \
    --admin-did <ephemeral> --admin-claim-by 1h
# or, for an existing context:
pnm acl create --did <ephemeral> --role admin --contexts <ctx> \
    --claim-by 1h
```

(`cnm contexts create --admin-claim-by` and the offline
`vta contexts create --admin-claim-by` do the same.) `claimBy`
(VTI-ACL-002, VTI-ACL-004; carried as `ext["org.openvtc.claim-by"]` on
the acl 0.3 wire):

- is set **only by the writer, at grant time**, and is earlier than any
  `expiresAt`; no update sets, moves or clears it;
- until the entry is claimed, bars it from creating or modifying an entry
  for any other subject (`writerUnclaimed`, VTI-ACL-053), and the entry
  lapses at `claimBy` — a removal, not a revocation (VTI-ACL-083);
- is cleared by the rotation, which keeps everything else exactly: role,
  contexts, capabilities, keys, approve scope, purposes, `expiresAt`,
  entry id and creator (VTI-CLT-025 – 030). The claim rotation may
  narrow the entry to the template's admin, never widen it.

An ephemeral entry with no `claimBy`, expiring or not, is refused before
anything is minted, with a hint to grant a new setup key with
`--claim-by 1h` (or have the operator run the provisioning itself). The old `--handoff` / `--admin-handoff` flags
remain only as hidden, deprecated aliases: the `--expires` /
`--admin-expires` value becomes the claim deadline and the entry gets no
expiry. The one-time hand-off marker and its rollover (VTI-ACL-054 –
058, VTI-CLT-017) are withdrawn; a grant still asking for either is
refused with a validation error pointing at `claimBy`.

#### A service whose administrator entry is suspended

From vta-service 0.112.0 until the refusal above was added, a setup key
with neither a `claimBy` nor an expiry was accepted. The setup completed,
but the service's administrator entry was suspended when the setup key's
entry was removed, because the setup key had written it (VTI-ACL-075). The
service runs, and the VTA refuses everything it asks for with
`ACL entry suspended: <did>`. Granting `<did>` again changes the entry and
leaves the suspension.

An administrator lifts it, at a running VTA:

```sh
pnm acl re-establish <did>
```

It shows the entry, whose entry wrote it and until when this is possible,
and asks. The service keeps its DID and its keys. The administrator is the
entry's writer from then on: removing the administrator's own entry later
asks what happens to this one.

A pnm without that command cannot do it. The commands on the `vta` host
can, with the VTA stopped:

```sh
vta unseal                                   # asks for `pnm auth sign-challenge <hex>`
vta acl delete <did>
vta acl lift-revocation <did> --reason "setup key without a claim window"
vta bootstrap-admin --did <new admin DID>    # seals the VTA again
```

Sealing needs a DID that has no entry yet, and makes it a second super
administrator; `vta bootstrap-admin` refuses a present administrator's DID
and leaves the VTA unsealed. Use a DID whose key you hold. Then start the
VTA, grant the entry anew, and remove the second administrator if you do
not want it. The VTA stays sealed:

```sh
pnm acl create --did <did> --role admin --contexts <ctx>
pnm acl delete <new admin DID>
```

This is possible for 30 days from the setup. After that the VTA removes the
suspended entry; the DID is not revoked, so the same `pnm acl create`
gives the service its access back.

### Without a rollover

Absent `adminTemplate`, behaviour is unchanged: VC subject =
`client_did`, ACL row for `client_did`.

Phase 1 only supports `did:key` admin DIDs. Templates that target
other methods are accepted at registration time but rejected by the
mint path until the corresponding mint code lands. Templates with
`methods: []` (no restriction) are accepted.

The holder's install glue (typically an integration setup wizard,
e.g. the mediator tool in `affinidi-tdk-rs`) reads the VC's
`credentialSubject.id`, looks up that DID in `secrets`, installs the
signing + KA keys, and discards `client_did` after the first
successful call to the VTA as the new admin DID.

## Client SDK (`vta_sdk::provision_client`)

Setup tools that drive the **online** provisioning flow on the
integration side (mediator-setup, webvh-* setup wizards, future apps)
build on `vta_sdk::provision_client` rather than re-implementing the
orchestration. The module sits **above** `vta_sdk::provision_integration`
(wire types) and below the consumer-side UI (TUI, headless CLI, custom).
Enable the `provision-client` feature on `vta-sdk` to get it.

### Provisioning vs runtime startup

`provision_client` is *one-shot, first-boot*: it mints a setup `did:key`,
asks the VTA to provision a new integration via a DID template, opens the
sealed response bundle, returns the integration DID + private keys + admin
credential. Runs once per integration.

`integration::startup` (different module) is *every-boot, runtime*: loads
already-provisioned credentials and opens a steady-state authenticated
session with the VTA. Runs on every process start.

Setup tooling wants `provision_client`. The integration itself wants
`integration::startup`.

### Workflow at a glance

```rust
use std::sync::Arc;
use vta_sdk::prelude::*;

// 1. Mint a setup did:key. Persist if you need a two-phase split
//    (operator runs `pnm acl create` between phases).
let key = EphemeralSetupKey::generate()?;

// 2. Resolve the VTA's transport endpoints.
let resolved = resolve_vta(&vta_did).await?;

// 3. Build a ProvisionAsk. Curated builders cover the four built-in
//    templates; for_template handles custom templates.
let ask = ProvisionAsk::didcomm_mediator("prod-mediator", "https://m.example.com");

// 4. Pick (or implement) an OperatorMessages.
let messages: Arc<dyn OperatorMessages> = Arc::new(MediatorMessages);

// 5. Drive the workflow. Events stream to your channel; the result
//    comes back via the Result.
let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
let reply = run_provision(
    VtaIntent::FullSetup,
    vta_did,
    key.did.clone(),
    key.private_key_multibase().to_string(),
    ask,
    /* force_transport */ None,
    messages,
    tx,
).await?;
```

### `ProvisionAsk` — curated vs `for_template`

Seven curated builders (`vta_sdk::provision_client::ask::ProvisionAsk`) mirror
built-in templates shipped with the SDK:

| Builder | Template | Required vars |
|---|---|---|
| `ProvisionAsk::didcomm_mediator(ctx, url)` | `didcomm-mediator` | `URL` |
| `ProvisionAsk::did_host_http_didcomm(ctx, url, mediator_did)` | `did-host-http-didcomm` | `URL`, `MEDIATOR_DID` |
| `ProvisionAsk::did_host_http(ctx, url)` | `did-host-http` | `URL` |
| `ProvisionAsk::did_host_didcomm(ctx, mediator_did)` | `did-host-didcomm` | `MEDIATOR_DID` |
| `ProvisionAsk::did_host_http_tsp(ctx, url, mediator_did)` | `did-host-http-tsp` | `URL`, `MEDIATOR_DID` |
| `ProvisionAsk::did_host_tsp(ctx, mediator_did)` | `did-host-tsp` | `MEDIATOR_DID` |
| `ProvisionAsk::vta_admin(ctx)` | `vta-admin` | (none) |

For an operator-supplied template, use
`ProvisionAsk::for_template(name, vars, context)` and pass the
`requiredVars` the template declares.

**Adding a built-in template to `vta-service` without adding the
matching curated builder is an SDK-side bug.** An equivalence test in
`vta_sdk::provision_client::ask::tests` pins the two sides together —
each curated builder must produce a `BootstrapRequest` byte-equal to
`for_template(name, expected_vars, ctx)`.

### `OperatorMessages` — per-integration strings

The library never hardcodes integration nouns ("mediator", "WebVH
server") or full PNM commands. Each consumer implements
`OperatorMessages` and passes an `Arc<dyn OperatorMessages>` into
`run_provision` and the headless `driver` helpers. Two default impls
ship: `MediatorMessages` and `WebvhServerMessages`.

```rust
use vta_sdk::prelude::*;

struct MyAppMessages;
impl OperatorMessages for MyAppMessages {
    fn integration_label(&self) -> &str { "MyApp" }
    fn integration_label_lower(&self) -> &str { "myapp" }
    fn pnm_admin_command_hint(&self, ctx: &str, did: &str) -> String {
        format!(
            "pnm contexts create --id {ctx} --name \"MyApp\" \\\n  \
             --admin-did {did} --admin-claim-by 1h"
        )
    }
}
```

### `VtaEvent` — the channel protocol

The runner emits a typed event sequence on a consumer-owned
`mpsc::Sender<VtaEvent>`:

```
CheckStart(ResolveDid)
CheckDone(ResolveDid, Ok(...))
Resolved(ResolvedVta)
CheckStart(EnumerateServices)
CheckDone(EnumerateServices, Ok(...))
... transport-specific check rows ...
AttemptCompleted { protocol, outcome }
[ PreflightDone { servers, ... } ]   // FullSetup over DIDComm only
CheckDone(ProvisionIntegration, Ok(...))
Connected { protocol, reply, ... }   // success terminal
```

Or, on failure: `CheckDone(..., Failed(...))` followed by `Failed(reason)`
as the terminal event. Variants are stable; new variants are
**additive only** — match exhaustively and treat unknown variants as
forward-compat noise once the channel grows past v1.

### Headless driver

`provision_client::driver` ships a non-interactive helper that takes a
`&mut dyn Write` and renders the event stream as text. Two phases:

- `run_phase1_init` — mint key, persist, write the `pnm contexts
  create` command for the operator.
- `run_phase2_connect` — reload key, drive `run_provision`, render
  diagnostic checklist lines.

The library is fully TUI-agnostic — `provision_client` has no
`ratatui` / `crossterm` / `dialoguer` dep, and no `print!` / `println!`
appears anywhere in the module (`driver` writes to the supplied
`&mut dyn Write` only). TUI consumers route the same `VtaEvent` stream
into their state machine.

### Test fixtures (`test-support` feature)

Enable both `provision-client` and `test-support` to reach
`vta_sdk::provision_client::test_helpers::sample_provision_result` for
seeding integration tests with a populated `ProvisionResult` without
standing up a live VTA.

## CLI + HTTP surface

### VTA host (offline flow)

```
vta bootstrap provision-integration \
    --request    <request.vp.json>       # required
    --context    <id>                    # required if request has no contextHint
    --out        <bundle.armor>          # required
    [--assertion <did-signed|pinned-only>]  # default: did-signed
```

Uses `vta_did` (assertion key) to sign both the VC and the
sealed-transfer producer assertion. Mints key material, renders
template, writes bundle to disk, prints digest + summary.

The integration operator generates the request side with:

```
vta bootstrap provision-request \
    --template       <name>               # didcomm-mediator | did-host-http | did-host-http-didcomm | did-host-didcomm | …
    --var KEY=VALUE                       # repeat for each template variable
    --context-hint   <id>                 # recommended
    --admin-template vta-admin            # recommended (long-term admin rollover)
    --validity-hours 168                  # default: 7 days
    --out            <request.vp.json>
```

`--assertion pinned-only` is a dev/test-only escape hatch for
environments where `vta_did` is not yet configured. Production flows
must use `did-signed`.

### PNM bridge (online flow)

```
pnm bootstrap provision-integration \
    --request    <request.vp.json>
    --vta        <slug>                   # which VTA (from PNM config)
    --context    <id>
    --out        <bundle.armor>
    [--assertion <did-signed|pinned-only>]
```

Sends the `provision/integration/0.3` Trust Task. PNM authenticates to
the VTA with the operator's session.

### Trust Task

```
type:     https://trusttasks.org/spec/provision/integration/0.3   (v1 request)
          https://trusttasks.org/spec/provision/integration/0.4   (VP carries kemKey)
          https://trusttasks.org/spec/provision/integration/0.5   (VP carries mlKem1024Key)
payload:  { request: <VP JSON>, context: <id>, assertion: <variant>, ... }
response: { bundle: <armor string>, digestMultibase: <digest>, summary: {...} }
```

Over TSP, DIDComm, or HTTPS (`POST /trust-tasks`); the earlier
`POST /bootstrap/provision-integration` route is removed.

ACL: the Admin role first (a non-admin is refused before the target
context is looked up), then admin scoped to the target context.
Super-admin passes through. If the caller is context-admin but the request's
`context_hint` disagrees with `context`, reject (don't silently
normalize).

### `did.jsonl` retrieval

```
vta did-mgmt dids get-log <did> [--out <file>]
pnm did-mgmt dids get-log <did> --vta <slug> [--out <file>]

GET /did/{did}/log      # public, unauthenticated, rate-limited
```

Returns raw `did.jsonl` bytes. 404 if the VTA doesn't know the DID.
Public because webvh logs are world-readable by design — security is
cryptographic (signatures, SCID anchoring), not access-gated.

**Snapshot semantics.** The VTA's copy of an integration's
`did.jsonl` is the provisioning-time snapshot. Once the integration
boots and publishes the log at its own webvh host, the integration
becomes the live source of truth and may extend the log (key
rotation, service updates) without re-syncing to the VTA. Use this
endpoint for audit and as a bootstrap/recovery fallback when the
integration's webvh host is unreachable. Don't treat it as a live
resolver — live resolution goes to the integration's own host per
standard webvh semantics.

## SDK surface

Integration setup wizards (the mediator binary's own setup, the
DID-hosting server's own setup, any custom operator glue) should import
the SDK directly rather than shelling out to the CLI.

### Generate a request

```rust
use chrono::Duration;
use vta_sdk::provision_integration::ProvisionRequestBuilder;

let signed = ProvisionRequestBuilder::new("didcomm-mediator")
    .var("URL", "https://mediator.example.com")
    .context_hint("mediator-prod")
    .admin_template("vta-admin")
    .validity(Duration::days(7))
    .label("mediator-prod-bootstrap")
    .sign_ephemeral()
    .await?;

// Persist signed.seed under signed.bundle_id (hex) wherever your
// integration stores secrets. Serialize signed.request as JSON and
// hand to the VTA operator.
```

For integrations that already have a long-lived keypair they want
to reuse as the bootstrap identity, use `sign_with(&seed,
&client_did)` instead of `sign_ephemeral()`.

### Open a bundle

```rust
use vta_sdk::sealed_transfer::{armor, open_bundle, ed25519_seed_to_x25519_secret};

let armored = std::fs::read_to_string(&bundle_path)?;
let bundles = armor::decode(&armored)?;
let bundle = &bundles[0];

// Re-load the seed you persisted in Phase 1 (look up by bundle.bundle_id).
let x_secret = ed25519_seed_to_x25519_secret(&ed_seed);
let opened = open_bundle(&x_secret, bundle, Some(&oob_digest_hex))?;

// opened.payload is a SealedPayloadV1::TemplateBootstrap(...). Install
// its secrets, outputs, and vta_trust_bundle per your integration's
// keystore layout.
```

The CLI-common layer (`vta_cli_common::sealed_consumer`) wraps these
calls with the `~/.config/<tool>/bootstrap-secrets/` persistence
convention. Integrations with their own secret-storage strategy
(keyring, TEE, custom dir) should call the SDK directly.

### Provision-integration over DIDComm

For an admin-DID provisioning further integrations from inside the
network:

```rust
use vta_sdk::provision_integration::didcomm::provision_integration_didcomm;

let bundle = provision_integration_didcomm(
    &session,         // already-connected DIDCommSession with admin DID
    request_vp_json,
    context_id,
).await?;
```

## Trust model

- **In-flight integrity**: SHA-256 digest communicated out-of-band.
  The bundle armor is public; the digest is the anchor.
- **Producer assertion**: `did-signed` (default) — the VTA signs the
  sealed-transfer envelope with its `{vta_did}#key-0` key. The
  integration can verify once the VTA DID is resolvable (may require
  both `did.jsonl` files to be published first).
- **VC verification**: the inner `VtaAuthorizationCredential` is
  verified at first open if the VTA DID is resolvable. In greenfield
  setup neither DID is published yet — use `--assertion pinned-only`
  on the provision-integration side, or defer VC verification until
  first live handshake.
- **Steady state**: the VC is bootstrap-only. After first open, the
  VTA's ACL is the authoritative authorization source. Revocation
  is ACL removal, not VC status change.

### Security note on signing-key reuse

`vta_did`'s assertion key signs both the VC (Data Integrity proof
over JCS-canonicalized VC bytes, `proofPurpose = "assertionMethod"`)
and the sealed-transfer producer assertion (Ed25519 signature over
`producer_pubkey || bundle_digest` in a framed context). This reuse
is safe: the two signed targets are structurally disjoint —
different canonicalization, different byte prefixes, different
framing — so a signature produced for one cannot be verified as
valid in the other's verifier. Standard cross-protocol replay
analysis applies. No separate issuer key is needed.

If at any point we introduce a third signed-by-`vta_did` artifact,
the same disjointness analysis must be re-run. The DID doc
explicitly marks the reused key as `assertionMethod`; anything
claiming `authentication` or other purposes should use a distinct
verification method on the same DID, not conflate purposes on one
key.

## Implementation reference

### JSON-LD context files

Ship in `vta-sdk/src/sealed_transfer/contexts/`:

- `bootstrap-v1.jsonld` — defines `BootstrapRequest` type, `nonce`,
  `ask`, `label`, `validUntil` terms.
- `vta-authorization-v1.jsonld` — defines
  `VtaAuthorizationCredential` type, `adminOf`, `operatorOf` terms
  with their sub-properties.

Both marked `@protected: true`. Baked at compile time via
`include_str!` and registered with `ssi-json-ld`'s context loader.
Tests include an offline-verification sanity check that fails if
the loader touches the network.

Publishing at `https://openvtc.org/contexts/...` is an operational
follow-up. No code change required when it happens.

### Shared library entry point

Both CLI and HTTP handler route through:

```rust
// vta-service core library
pub async fn provision_integration(
    state: &AppState,
    auth: &AuthClaims,  // from PNM session or CLI local auth
    request: VerifiedBootstrapRequest,
    context: ContextId,
    assertion_mode: AssertionMode,
) -> Result<ProvisionIntegrationOutput, AppError>;

pub struct ProvisionIntegrationOutput {
    pub armored: String,       // sealed bundle, armored
    pub digest: String,        // sha256 of ciphertext
    pub summary: ProvisionSummary,  // admin did, integration did, log bytes, vta did
}
```

Inside:

1. Auth / ACL check (`require_admin` + `allowed_contexts`).
2. Resolve `context` — must already exist.
3. Resolve template (reject if template references an unregistered
   name).
4. Render template (existing `did_templates::render` path). Mint
   signing + KA keys. Capture `did.jsonl` for webvh, service
   endpoint for DIDComm, etc. as `TemplateOutput` values.
5. Mint admin credential for `client_did` in `context` (existing
   `operations::acl::create_acl` — role=admin, contexts=[context]).
6. Build + sign `VtaAuthorizationCredential` with `vta_did`'s
   assertion key. Set `validUntil` per operator config (default 1h).
7. Assemble `TemplateBootstrapPayload`. Secrets map keyed by
   integration DIDs. Config includes `VtaTrustBundle`.
8. Seal payload to `client_did`'s X25519 pubkey (derived from
   Ed25519 via `affinidi_crypto::did_key`). `ProducerAssertion` =
   `DidSigned` by `vta_did`. Fresh `bundle_id`, persistent nonce
   store to prevent replay.
9. Armor, digest, return.

Persistence: the admin ACL row is written once the bundle is sealed, so a
run that fails before then leaves the caller's own entry as it was. Integration DID + log cached in
the VTA's webvh store (existing schema) so `GET /did/{did}/log` can
serve it later.

## Design decisions, at a glance

| # | Decision | Chosen |
|---|---|---|
| 1 | DID ownership / caller-vs-VTA key custody | DID templates always; VTA always mints keys |
| 2 | Payload variant shape | Generic `SealedPayloadV1::TemplateBootstrap` with typed `TemplateOutput` enum |
| 3 | Request format | VP (VC Data Model 2.0, `eddsa-jcs-2022`) |
| 4 | VC subject (admin authorization) | `client_did` by default; VTA-minted long-term admin DID when `ask.adminTemplate` is present |
| 5 | VC revocation | Short-lived VC only (1h default); no StatusList; revocation = ACL removal |
| 6 | VTA issuer DID | Reuse `vta_did`; template marks an `assertionMethod` key |
| 7 | VC claim shape | `adminOf` always, `operatorOf` when template mints an integration DID |
| 8 | Command name | `provision-integration` |
| 9 | HTTP endpoint ACL | `require_admin` scoped to target context |
| 10 | `GET /did/{did}/log` auth | Public, unauthenticated, per-IP rate-limited |
| 11 | Sealed-transfer producer assertion | `DidSigned` by `vta_did`; `--expect-digest` mandatory; `--assertion pinned-only` escape hatch |
| 12 | JSON-LD context hosting | Bake locally; publishing at canonical URL is operational follow-up |
| 13 | VP `proofPurpose` | `authentication` (VC `proofPurpose` stays `assertionMethod`) |
| 14 | Transport for the VP→bundle round-trip | File + REST + DIDComm (same VP, same payload, shared library fn) |
| 15 | DIDComm steady-state auth | Authcrypt-as-auth, no JWT |
| 16 | Admin-DID mint method (phase 1) | `did:key` only — Ed25519 via BIP-32 under the context base path |

## Non-goals

- **VC for other `SealedPayloadV1` variants.** `AdminCredential`,
  `ContextProvision`, `DidSecrets`, etc. stay as bespoke structs.
  Their VC migration is a separate design conversation.
- **Inline template JSON in requests.** Templates must be registered
  on the VTA via the existing authed endpoint first.
- **Federation / cross-VTA trust.** `VtaTrustBundle` is single-VTA
  in phase 1; federation is future work.
- **Integration key rotation.** The integration uses its minted keys
  for the lifetime of the DID. Rotation, if ever needed, is an admin
  operation (revoke + reprovision), not a built-in feature.
- **StatusList2021 or any VC revocation infrastructure.** Revocation
  is ACL removal.
- **VC-v2 post-rotation on the admin side.** Admin auth rotation
  updates the ACL entry's DID; no new VC issued.
- **`webvh` admin-DID templates in phase 1.** The admin mint path
  rejects templates whose `methods` list excludes `"key"`. Adding
  webvh-hosted admin DIDs is a follow-up.
- **Custom `TemplateOutput` variants without a workspace PR.** Phase
  1 has `WebvhLog` and `DidCommService` only; new variants require a
  core change.

## See also

- [`did-templates.md`](did-templates.md) — how templates are
  authored, uploaded, resolved (context → global → built-in).
- [`integration-guide.md`](integration-guide.md) — building an
  application that consumes a provisioned integration's keys.
- [`../02-vta/cold-start.md`](../02-vta/cold-start.md) —
  interactive VTA setup walkthrough and admin seeding.
- [`../02-vta/non-interactive-setup.md`](../02-vta/non-interactive-setup.md) —
  `vta setup --from <file>` for the pre-provision VTA stand-up step.

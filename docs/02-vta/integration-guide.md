# VTA Integration Guide

This guide walks through integrating a 3rd-party application or service with a
Verifiable Trust Agent (VTA). By the end you will have a service that:

- Authenticates to a VTA using a credential bundle
- Fetches its DID and private keys for signing or DIDComm
- Caches secrets locally for offline resilience
- Refreshes credentials automatically

## Prerequisites

- A running VTA instance (local or remote)
- A **credential bundle** (base64url string) issued by the VTA admin
- Rust 1.94.0+ (or use the REST API directly from any language)

## Concepts

| Term | Description |
|------|-------------|
| **VTA** | Verifiable Trust Agent — manages keys, DIDs, and access control |
| **Context** | A logical namespace within the VTA (e.g., `my-app`, `mediator`) |
| **Credential bundle** | A portable base64url token containing your DID, private key, and VTA endpoint |
| **`DidSecretsBundle`** | A JSON bundle containing a DID and its associated private keys |

## Step 1: Provision a Context and Credential

The VTA admin creates a context for your application and issues a credential:

```sh
# Using the PNM CLI (admin)
pnm contexts provision \
  --id my-service \
  --name "My Service" \
  --admin-label "Service Admin"
```

This outputs a base64url credential string. Store it securely — it grants
access to the `my-service` context.

## Step 2: Add the SDK Dependency

```toml
[dependencies]
vta-sdk = { version = "0.4", features = ["integration"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
tracing = "0.1"
tracing-subscriber = "0.3"
```

The `integration` feature enables the unified startup module, which
includes the HTTP client, session management, and offline caching support.

## Step 3: Implement a Secret Cache

The `SecretCache` trait lets your service persist secrets locally so it can
start even when the VTA is temporarily unreachable. The simplest
implementation writes to a file:

```rust,ignore
use std::path::PathBuf;
use vta_sdk::integration::{KeptSecrets, SecretCache};

struct FileCache {
    path: PathBuf,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl SecretCache for FileCache {
    async fn store(&self, secrets: &KeptSecrets) -> Result<(), BoxError> {
        // KeptSecrets is plain serde. For at-rest secrecy, layer your own
        // encryption (e.g. age, AES-GCM keyed off OS-keyring) or front this
        // with a secret manager.
        let encoded = zeroize::Zeroizing::new(serde_json::to_string(secrets)?);
        tokio::fs::write(&self.path, encoded.as_bytes()).await?;
        Ok(())
    }

    async fn load(&self) -> Result<Option<KeptSecrets>, BoxError> {
        match tokio::fs::read_to_string(&self.path).await {
            Ok(data) => Ok(Some(serde_json::from_str(&data)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            // An error, not `None`: there may be keys that cannot be read.
            Err(e) => Err(e.into()),
        }
    }

    async fn clear(&self) -> Result<(), BoxError> {
        match tokio::fs::remove_file(&self.path).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}
```

A cache written by an earlier SDK, which stored a `DidSecretsBundle`, reads as a
`KeptSecrets` without conversion.

For production, consider encrypting the cached file or using your platform's
secret manager (AWS Secrets Manager, GCP Secret Manager, OS keyring, etc.).

## Step 4: Start Up with the Integration Module

```rust,ignore
use vta_sdk::integration::{startup, KeyRelease, SecretSource, VtaServiceConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::init();

    let config = VtaServiceConfig::new(
        load_credential()?,               // Load from env, file, or secret manager
        "my-service",
        KeyRelease::Sealed,                // See "A service that serves its own DID document"
    );

    let cache = FileCache {
        path: "/var/lib/my-service/vta-secrets.cache".into(),
    };

    let result = startup(&config, &cache).await?;

    match result.source {
        SecretSource::Vta => tracing::info!("Started with fresh secrets from VTA"),
        SecretSource::Cache => tracing::warn!("Started with CACHED secrets (VTA unreachable)"),
    }

    tracing::info!(did = %result.did, secrets = result.bundle.secrets.len());

    // Use result.bundle.secrets for DIDComm or signing
    // Use result.client (if Some) for additional VTA API calls

    Ok(())
}
```

### What `startup()` Does

1. **Connects** to the VTA over the first transport it answers on, in the order
   TSP, DIDComm, REST (see below)
2. **Fetches** the latest `DidSecretsBundle` from the VTA context
3. **Caches** the bundle locally via your `SecretCache` implementation
4. **Falls back** to the cached bundle if the VTA is unreachable

With `KeyRelease::Sealed` the keys come by `vta/contexts/secrets/2.0`, sealed to a
key made for the one request. `startup` checks them against the DID's document,
resolved afresh, and follows the rules for keys that a release withdraws or
lacks:

- `result.bundle` has the keys to use. `result.set_aside` has keys that at most
  decrypt (`SetAsideKey::may_decrypt`); never sign with one.
- `result.missing` names keys the release lacked although the document still
  lists them. They are kept. Alert on it (the log event is
  `vta_release_incomplete`) and start or refresh again later. An operator who
  knows that one is meant to be gone removes it from the cache with
  `KeptSecrets::forget`; the other keys stay.
- `result.cache_error` says why the cache could not be read or written. It may
  then hold keys that the release ended, so `result.loaded` is `None`: send no
  `adopted`.
- A key that the document marks `revoked` is not used, also when the VTA cannot
  be reached or refuses. For did:webvh and did:scid the DID's log proves the
  mark: the key is destroyed, and its public key is remembered, so that neither
  an older document nor a later release brings it back. For other methods the
  key is kept and not used. When the document cannot be read either, the service
  goes on with its cached keys, and a warning is logged.
- `VtaIntegrationError::KeysWithdrawn` means: stop operating as the DID. Look at
  `cached`. The cached keys were destroyed if this VTA had released them for this
  context. Otherwise they are kept and not used until a release brings them
  again, because a wrong context id gives the same error: **check the id first.**
  `CachedKeys::Unchanged` means that the cache could not be changed: remove the
  keys by hand, or a later start without the VTA uses them.
- `VtaIntegrationError::OtherDid` means: the context has another DID than the
  service's, so the context id is a wrong one. Nothing was stored, and the cached
  keys are as they were. Do not start; in a periodic refresh, keep the keys in use
  and warn. The service's DID is `config.context.expected_did` or,
  without that, the one of the cached keys. **Set `expected_did` from the
  service's own settings where they have its DID:** without a cache nothing else
  tells a wrong context. To give the service another DID on purpose, set
  `expected_did` to the new one; its keys then replace the cached ones.
- `startup_with_reason` gives `FallbackReason::NotInstalled` when the VTA's keys
  were not taken, because they did not match the document, it could not be read,
  or the release is older than the one loaded.

A document older than the one last seen is refused only while the process runs,
not after a restart. A key once seen as revoked stays out all the same.

`SecretCache::load` must return an error, and not `None`, for an entry it cannot
read, and must return an entry however old it is: what is held is compared with
the release.

#### A service that serves its own DID document

Such a service cannot resolve that document before it runs. With
`KeyRelease::Sealed` it would start on its cached keys, and not at all without
them. Only for it there is `KeyRelease::UnsealedForSelfServedDid`, which asks by
`vta/contexts/secrets/1.0`: the transport alone protects the keys, nothing checks
them, they replace what is cached, and the credential needs `key-export`. If the
document is also served elsewhere, choose `Sealed`. A context with another DID is
an error (`OtherDid`) here too, before anything is stored.

`startup` never goes from one to the other: a refused 2.0 request is not repeated
as 1.0.

#### First run

On first run (no cache), the VTA must be reachable, and the error says why it
gave no keys. On subsequent runs, the
service can start with cached secrets and refresh them later.

### Which transports are used

`startup()` and `authenticate()` read the VTA's DID document and try, in this
order:

| Transport | Used when |
|---|---|
| TSP | the `tsp` feature is on and the document has a `TSPTransport` service naming a mediator |
| DIDComm | the document has a `DIDCommMessaging` service naming a mediator, or `context.mediator_did` is set |
| REST | the credential or `auth.url_override` has a URL |

When the VTA does not answer on one, the next is tried, and a warning with
`event = "transport_downgrade"` is logged. `auth.timeout` (30 seconds by
default) covers all of them together, and each gets an equal share of the time
left. When a mediator's rate limiter refuses (HTTP 429), the start waits as long
as the mediator asks, at most 10 seconds at a time, and tries the same transport
again within its share. A refusal from the VTA is an answer: it is returned, not retried on
another transport. When an earlier transport went unanswered, the error is
`VtaError::NotReached` with each transport's own error: a VTA that releases keys
only over TSP or DIDComm refuses over REST, and that refusal doesn't mean the
credential is wrong.

Setting `context.mediator_did` names the DIDComm mediator. It no longer makes
DIDComm the first choice: a VTA that advertises TSP is tried over TSP first.

**Whoever can silence the VTA's mediators can bring a service down to REST.** To
prevent that, or when the VTA has no public REST API, set
`context.transport_preference` to allow only the other two:

```rust,ignore
use vta_sdk::integration::TransportPreference;

config.context.transport_preference = TransportPreference::Allow("tsp,didcomm".parse()?);
```

The VTA's REST API is then never called, and the credential does not need its
URL. Resolving the VTA's DID may still contact the host the DID is published on,
which is the VTA's own if it hosts its DID itself.

## Step 5: Use Keys for Signing

The `DidSecretsBundle` contains private keys that you can use directly:

```rust,ignore
use vta_sdk::did_key::secret_from_key_response;

// The bundle contains SecretEntry items with key_id and private_key_multibase
for entry in &result.bundle.secrets {
    tracing::info!(
        key_id = %entry.key_id,
        key_type = %entry.key_type,
        "Available key"
    );
}
```

Or use the VTA as a remote signing oracle (keys never leave the VTA):

```rust,ignore
if let Some(ref client) = result.client {
    let signature = client.sign("my-key-id", b"payload to sign", "EdDSA").await?;
    tracing::info!(signature = %signature.signature, "Signed payload");
}
```

## Alternative: Direct Client Usage

If you don't need offline resilience, use the client directly:

```rust,ignore
use vta_sdk::prelude::*;

// One-line auth from a credential bundle
let client = VtaClient::from_credential(&credential_b64, None).await?;

// Token refresh is automatic — no manual token management needed

// Create keys
let key = client.create_key(
    CreateKeyRequest::new(KeyType::Ed25519)
        .label("signing-key")
        .context("my-app")
).await?;

// List keys
let keys = client.list_keys(None, 50, None, None).await?; // pass keys.next_cursor for the next page

// Get a key's private material (for local signing)
let secret = client.get_key_secret(&key.key_id).await?;

// Server-side signing (key never leaves VTA)
let sig = client.sign(&key.key_id, b"hello", "EdDSA").await?;

// An SSHSIG signature (git's SSH commit-signing format) over a digest. The VTA
// builds the signed data itself, so this needs only `sign-sshsig`, not `sign`.
let sig = client
    .sign_sshsig(&key.key_id, SignSshsigAlgorithm::EdDsa, "git",
                 SshsigHashAlgorithm::Sha512, &sha512_of_commit)
    .await?;

// A compact JWS — an OpenID4VP request object — from a key that stays in the
// VTA. The VTA sets `alg` from the key and serialises header and payload
// itself, so use the returned `jws` as it is. Needs `sign-jws`.
let signed = client.sign_jws(&key.key_id, header, claims).await?;

// A PKCS#10 request (PEM) for an access certificate, for the same key.
// Needs `sign-csr`.
let request = client.sign_csr(&key.key_id, subject, Some(alt_names)).await?;

// Fetch all secrets for a context as a portable bundle
let bundle = client.fetch_did_secrets_bundle("my-app").await?;
```

### Who may fetch a context's secrets

`get_key_secret` and `fetch_did_secrets_bundle` (`vta/contexts/secrets/1.0`)
take private keys **out** of the VTA, and VTI-VTA-003 requires every such
export to be gated by a capability separate from the one to *use* the key.
Both are gated on `key-export`, which **only `admin` derives**. The signing
oracle (`sign`) is the use-the-key path and needs only `sign`.

The SDK binds every `vta/contexts/secrets` reply (1.0, 1.1 and 2.0) to the
request it answers, on every transport, before reading it: its `threadId`
must be the request's `id` and its `recipient` this client, so a VTA-signed
refusal to another request or client — a `failedPrecondition` that would make
a holder destroy its keys — cannot be replayed into this call. This holds for
a caller using `dispatch_trust_task_document`, which never sees the request's
id itself. A refusal is believed only from a signed `trust-task-error`: an
unsigned reply carrying a `code` is `VtaError::UnsignedReply` even under
`trusting_unsigned_replies`, and a `#response` whose payload reads as an error
is refused. When the VTA's DID document lists an ML-DSA method under
`authentication`, the reply's proof must include an ML-DSA proof by one of
them; a classical proof alone is `VtaError::ClassicalReplyProof` (2.0
producer item 4, applied to every version). Such a VTA signs every reply with
a proof set — its operational key's proof and its ML-DSA key's (2.0
Conformance item 10) — so an SDK client opens them unchanged; a verifier of
VTA replies outside the SDK must accept a `proof` array and verify every
member.

**Compatibility before raising a VTA to `hybrid`.** Once a VTA's own DID lists
an ML-DSA authentication key, every reply it sends carries a `proof` array whose
ML-DSA member must verify. A client on `vta-sdk` before 0.113, or one without
ML-DSA support, refuses every reply from that VTA — successes and refusals
alike — so it can no longer talk to it at all. The browser plugin and
`vta-mobile-core` need their own fixes, and services built on `vta-sdk` (cierge,
vti-message-bridge, did-hosting) need a `vta-sdk` bump. Do not raise a VTA to
`hybrid` until every client that talks to it is updated; a classical VTA keeps
signing one proof and is unaffected.

A commit signer needs neither. `keys/sign-sshsig/0.1` signs an SSHSIG statement
— the VTA builds the bytes from a digest and a namespace — so its result verifies
as an SSHSIG signature and as nothing else, and it is gated on its own narrow
capability, `sign-sshsig` (every role that derives `sign` derives it).
`did-git-sign` uses it; narrow its credential to it with
`pnm acl update <did> --capabilities sign-sshsig`. Each signature is audited
as `keys.sign-sshsig` with the namespace and the digest.

An entry whose list names `sign` but not `sign-sshsig` still signs SSHSIG for
now: the VTA logs a warning once a day for each such caller, with the command to
run, and marks the audit rows `capability=sign`. **A later release refuses it.**
`sign` cannot otherwise yield an SSHSIG signature, because `keys/sign` payloads
are framed under the VTA's own signing domain. The VTA changes no entry itself.
`--capabilities` replaces the list, so state what the entry should keep:

```bash
pnm acl get <did>                                        # what it lists now
pnm acl update <did> --capabilities <existing>,sign-sshsig
pnm acl update <did> --capabilities sign-sshsig          # if it only signs commits
```

Nor does a verifier whose key stays in the VTA. `keys/sign-jws/0.1`
returns a compact JWS: the VTA sets `alg` from the key (ES256 for P-256, EdDSA
for Ed25519), refuses the header members it sets or never signs (`alg`, `crit`,
`b64`, `jwk`, `jku`, `x5u`), checks that an `x5c` certifies the named key, and
builds the signing input itself. `keys/sign-csr/0.1` returns a PKCS#10 request
for a P-256 or Ed25519 key, built from a structured subject and optional
alternative names, so a CA can certify a key that never leaves. Each is gated on
its own capability — `sign-jws`, `sign-csr` — and **`sign` is not
accepted in their place**: this VTA frames `keys/sign` payloads under its own
signing domain, so `sign` cannot yield a JWS or a certificate request, and the
specifications say such a custodian should not widen it into one. Every role that
derives `sign` derives both; narrow a verifier's credential with
`pnm acl update <did> --capabilities sign-jws,sign-csr`. Each signature is audited
as `keys.sign-jws` (`alg`, `typ`, the SHA-256 of the signing input — never the
payload) or `keys.sign-csr` (subject, alternative names, the SHA-256 of the
signed request).

An issuer whose key stays in the VTA uses `keys/sign-document/0.1`: an
`eddsa-jcs-2022` Data Integrity proof over a JSON document — a credential, or a
member's external directory card — made **only as the DID the document names**
in `issuer` or `controller`. The VTA reads that DID's document itself (from the
identifier for a `did:key` or `did:peer`, from its own log for a `did:webvh` it
minted, otherwise by resolving it — never from the request), refuses a key that
is not one of its verification methods (`issuerMismatch`) or not listed under the
requested purpose (`purposeNotAuthorized`, `assertionMethod` by default), refuses
a document that already carries a proof, and builds the proof configuration and
hash data itself. A key that authorizes the log of a `did:webvh` this VTA holds
(an update key or a pre-rotation key) signs only as that `did:webvh`, never as
its own `did:key`: a proof by `did:key:<update key>` is exactly a log entry's, so
signing a caller's document that way would let any holder of `sign-document` in
the context rewrite the DID. It is refused as `failedPrecondition` (item 6, a key
bound to another protocol). The VTA reads this from the logs it holds — every
key any entry names in `updateKeys` or commits to in `nextKeyHashes`. The answer is the document exactly as sent with the proof
attached; use it as it is. Gated on `sign-document`, and `sign` is not accepted
in its place. Each proof is audited as `keys.sign-document` (signer, method,
purpose, the document's `id` and `type`, and the SHA-256 of the hash data —
never the document).

An agent or client that authenticates its HTTP requests (or a server its
responses) with a key that stays in the VTA uses `keys/sign-http-message/0.1`:
an RFC 9421 HTTP message signature from an Ed25519 key (`ed25519`) or a P-256
key (`ecdsa-p256-sha256`). The request names each covered component with its
canonicalised value (RFC 9421 §2.1, §2.2) and a `lifetime` of up to a day; the
VTA checks every component (its name, the message type, its parameters, no
duplicates, the value's form), requires `@authority` or `@target-uri` among
them (`originNotCovered`), writes `created` from its own clock, `expires`,
`alg` and `keyid` — the key's DID URL unless the request names one — and builds
the signature base itself. The content is signed only through its
`content-digest` (RFC 9530), so the body never reaches the VTA. Add the
answer's `signatureInput` and `signature` to the message as they are, as
`Signature-Input` and `Signature` dictionary members; `signatureBase` is what
was signed, for verifying before sending. A refused component is
`componentInvalid` with its `index`. Gated on `sign-http-message`, and `sign`
is not accepted in its place. Each signature is audited as
`keys.sign-http-message` (algorithm, origin, component names, tag, `created`
and the SHA-256 of the base — never a component's value, which may be a
credential).

```rust
use vta_sdk::protocols::key_management::sign_http_message::{Component, MessageType};
let signed = client
    .sign_http_message(
        "agent-http",
        MessageType::Request,
        &[
            Component::new("@method", "POST"),
            Component::new("@authority", "api.example.com"),
            Component::new("@path", "/orders"),
            Component::new("content-digest", content_digest),
        ],
        300,
    )
    .await?;
// signed.signature_input → Signature-Input, signed.signature → Signature
```

**No row, no signature.** Every signing door (`keys/sign`, `sign-sshsig`,
`sign-jws`, `sign-csr`, `sign-document`, `sign-http-message`,
`derive-and-sign*`) writes its audit
row before it returns the signature, and returns no signature if it cannot
write the row (VTI-VTA-006: a VTA records what it signed, for which caller,
under which authority). The caller gets a `503` over REST, or `internalError`
as a Trust Task, and may retry once the VTA's audit log accepts writes again.
The VTA logs each one on the `audit.write_failure` target and counts it in
`audit_sink_write_failures_total`. Alert on that counter: while it rises, the
VTA is not signing.

```rust
let signed = client.sign_document(&key.key_id, credential, None).await?;
// signed.document carries the proof; signed.signer_did is the DID it names.
```

From the command line, `pnm keys sign-csr` writes the request:

```sh
pnm keys sign-csr <key-id> --country DE --organization "Example e.V." \
  --organization-identifier VATDE-123456789 --common-name "Example Community" \
  --dns vtc.example.org --out access.csr
```

The flags become the subject in encoded order (`C`, `ST`, `L`, `O`, `OU`,
`organizationIdentifier`, `serialNumber`, `CN`, `emailAddress`) whatever order
they are given in. Before writing the request, `pnm` checks that the VTA
certified the key it named.

So an integration that operates its context's DID, and loads that DID's keys
at startup (a mediator, a room host, anything using
`vta_sdk::integration::startup`), must be an admin **scoped to that context**:

```sh
pnm acl create --did <integration-did> --role admin --contexts <context>
# offline, VTA stopped:
vta import-did --did <integration-did> --role admin --context <context>
```

`provision-integration` already mints this shape. Always name the context:
an admin with no context is a super-admin of the whole VTA.

An admin whose capabilities were narrowed without `key-export` is refused,
and so is an `application` or `initiator` entry: `permissionDenied`
(`VtaError::Forbidden` in the SDK). To make one an admin of the context:

```sh
pnm acl change-role --did <integration-did> --from application --to admin
```

or restate an admin's narrowing with `key-export` added
(`pnm acl update <did> --capabilities <existing>,key-export`).

### Without administrative authority: `context-secrets-release`

The process that fetches a context's keys for a service often runs unattended
on a host that faces the network, so it should hold least. The additive
capability `context-secrets-release` (VTI-CTX-030 – VTI-CTX-038) lets an entry
of any role fetch the keys of **one** context's DID, without `key-export`:

```sh
pnm acl create --did <fetcher-did> --role initiator --contexts <context> \
  --capabilities context-secrets-release
```

Give a service only what it needs. One that does nothing but fetch its keys can
have the role `reader` in place of `initiator`. One that cannot use 2.0 yet has to
be an administrator of the context; list its capabilities then, `key-export` among
them, and leave out `key-mint` unless the service changes keys itself:
`pnm acl update <did> --capabilities key-export,<others it needs>`.

> **2.0 only.** A release under the capability is answered only by
> `vta/contexts/secrets/2.0`, which seals the keys with sealed transfer v3 to
> the fresh ML-KEM-1024 `sealingKey` the request names (one key per request: a
> key presented with another request is `sealingKeyInvalid`). 1.x, which
> carries keys in the clear, is always refused to it. A duplicate request is
> evaluated again, against the DID's current keys; `bundleVersion` rises
> whenever the released set changes.
>
> A `key-export` holder may use 2.0 too: an entry holding `key-export` for the
> context is answered under `key-export` (whether or not it also holds this
> capability), as an export audited under that authority, with the DID's
> active keys alone. Sealed, so it is also served over HTTPS. `key-export`
> held only for other contexts does not take a request for this one.
>
> A `messaging` key in its **decryption hold** goes to the holder of record as
> `state: retiring`, with its `holdUntil`, for decryption only (VTI-KEY-236,
> VTI-CTX-033 item 4). A rotation's `messaging` predecessor after its switch
> carries its planned hold (`overlapUntil` plus the cache horizon and the
> delivery wait) until the change removing it is published. That change records
> the key's `holdUntil` — its publication time plus its own cache horizon and
> the delivery wait — and the holders of record at publication. The delivery
> wait covers messages still queued at a mediator: 7 days where the DID's
> document names one for DIDComm or TSP, none where it does not. A mediator is
> recognised by its DID as the service endpoint or by routing keys: one named
> by a plain `https` address without routing keys cannot be told from the
> service itself and gets **no** wait, so name mediators by DID. The cache
> horizon is at least 24 hours and otherwise the document's `ttl`, which may be
> set to at most 30 days. A longer one already published still counts in full:
> `vta/webvh/dids/update` can shorten it on a single-key DID, but nothing can yet
> on one with key roles. Until that `holdUntil` the key is reported
> `retiring` (by `vta/dids/keys/retire/1.5` and `keys/list`) and goes only to
> a holder named there; never after it, never to an
> entry that became a holder later, and never under `key-export`. A key
> revoked for compromise has no hold and is released to no one. A retiring
> signing key (nothing to decrypt), and a key a change being published removes,
> are withheld. While such a change is unfinished and the DID's document still
> lists the key for a use no other active key serves, the answer is the
> framework's `unavailable` instead of a bundle without it: the holder keeps
> its keys and asks again. When the plan that was removing the key is gone and
> its mark stayed, only that key is withheld; an alert and an audit row name
> `vta key-roles marks lift`. A planned rotation's staged successor goes to the holder of
> record, as `state: staged`, so it holds the key before the switch.
>
> A DID for which this VTA holds no key material is answered with an empty
> `secrets` array, as 2.0 requires; `failedPrecondition` is kept for a DID
> whose every held key is withdrawn, because it tells the holder to stop
> operating as the DID and destroy its keys.

From the SDK (features `client` and `sealed-transfer`):

> **Call `release.check_against(&did_document)` with the DID's resolved
> document before installing any key** (producer item 6). It checks every
> active key's `keyId` is a verification method of the DID and that each key's
> public half, derived from the released private key, is that method's.
> Opening the bundle does not resolve the DID.

```rust,ignore
use vta_sdk::client::ReleasedKeyState;
use vta_sdk::error::VtaError;

match client.fetch_context_secrets_sealed("my-app", Some(&expected_did)).await {
    // An empty release: no releasable key yet. An answer, not a failure.
    Ok(release) if release.is_empty() => {}
    Ok(release) => {
        // Producer item 6, against the DID's resolved document.
        release.check_against(&did_document)?;
        for key in release.keys() {
            match key.state() {
                ReleasedKeyState::Active => { /* sign and decrypt */ }
                ReleasedKeyState::Staged => { /* decrypt only, until told to switch */ }
                ReleasedKeyState::Retiring { hold_until } => {
                    /* decrypt only; destroy at hold_until */
                }
                _ => { /* a state this SDK does not know: do not install */ }
            }
        }
    }
    // `failedPrecondition`: stop operating as the DID and destroy its keys.
    Err(VtaError::ContextKeysWithdrawn(_)) => {}
    // `notReleasable`: the VTA releases this material to no caller.
    Err(VtaError::KeysNotReleasable(_)) => {}
    // A reply of another type carried keys in the clear: rotate them.
    Err(VtaError::KeysExposed(_)) => {}
    Err(e) => return Err(e.into()),
}
```

These duties stay with a holder that calls the client itself, because the
client does not keep your keys (`startup` with `KeyRelease::Sealed` does them for
you):

- **A newer bundle supersedes the older one** (producer item 7). For a release
  whose `bundle_version()` is higher than the one you hold, pass every key you
  hold of the DID, with its state, and the DID's document, **resolved afresh**,
  to `release.withdrawn(&held, Some(&document))`. `Ok` names the keys to destroy
  at once, whatever `holdUntil` an earlier bundle or a
  `vta/contexts/secrets/changed` notice gave; destroy no other. A release with a
  lower version is not installed.
- **A bundle can be incomplete** (2.0 "An incomplete bundle"). `withdrawn`
  returns `Err(IncompleteRelease)` when the release lacks a key that the
  document still lists, or when you have no current document (`None`). Then
  destroy nothing, change the state of no key, do not record the
  `bundle_version()`, and send no `adopted`. Tell the operator which keys are
  `missing`, and ask again after a delay. Do install the `active` keys it
  carries, after `check_against`, beside those you hold.

  What a missing key shows depends on whom the release was made to, which the
  answer does not say; `withdrawn` decides it. A release that carries a
  `staged` or `retiring` key was made to the holder of record
  (`shows_holder_of_record()`), and every key it leaves out counts, a `retiring`
  key before its `holdUntil` included. Any other release shows only which keys
  are `active`. `bundleVersion` counts the DID's whole key set, not what any one
  caller is given, so it can rise while your keys and `bundle_digest()` stay the
  same.
- **Install, then drop** (producer item 8). Copy the keys into your key
  storage and drop the release, which zeroizes its cleartext; never keep the
  cleartext or write it anywhere else. `ContextSecretsSealed` implements
  `Serialize` for the sealing side, and serializing one writes every private
  key in the clear.

Each call makes a fresh ML-KEM-1024 key pair, names its encapsulation key as
`sealingKey`, keeps the decapsulation key in memory only until the answer is
opened (destroyed and zeroized then), and sends the request over the client's
own transport (TSP, DIDComm, or HTTPS for a `key-export` holder). The reply is
bound to that request on every transport before anything in it is read: its
`threadId` is the request's `id`, its `recipient` is this client, its type is
the 2.0 `#response` or a `trust-task-error`, and it carries the VTA's proof. A
reply of another type is a failure even when signed; one carrying keys in the
clear (a 1.x response) is `VtaError::KeysExposed` once its proof verifies as
the VTA's, and a protocol error before that. An unsigned reply,
result or `vta/contexts/secrets:*` refusal, is `VtaError::UnsignedReply` even
under `trusting_unsigned_replies`, since that proof is the sealed bundle's only
anchor and the only thing that makes a `failedPrecondition` worth acting on; a
VTA-signed reply to another request or another client is refused, so a
refusal cannot be replayed into this one. The answer opens only as one sealed transfer v3
bundle to that key: a v2 or v1 bundle, or one sealed to another key, is
refused unopened. The SDK then refuses the whole bundle, installing nothing,
unless its `did` and `bundleVersion` equal the response's, the DID is the one
you name (pass `None` only when you do not know it yet), `bundleDigest` is the
SHA-256 of the RFC 8785 form of the opened `secrets`, every `keyId` is a DID
URL under the DID named once, and `holdUntil` is on exactly the `retiring`
keys. `notFound` arrives as `VtaError::NotFound`,
`permissionDenied` as `VtaError::Forbidden`, and `sealingKeyInvalid` and
`responseTooLarge` as `VtaError::Rejected` with their code. A transport's
resend carries the same document, so the same key; never wrap the call in a
retry loop of your own, which would ask again with a new key.

A caller that carries the documents itself (a mediator self-mediating its VTA)
uses `DetachedTrustTasks::context_secrets_sealed_request`, whose returned
request holds the sealing key, and `open_context_secrets_sealed_reply`, which
opens the reply against it with the same checks. A reply shown to be the VTA's
answer — a release or a refusal — ends the request and destroys the key, so a
second answer to the same request is refused; one that is not (another
request's, unsigned, another signer's) leaves the key for the genuine reply.

- Granting it needs an unrestricted administrator, and it is held only by an
  entry acting in exactly one context. A later change to that entry's act
  scope, expiry, `stepUp`, key narrowing or role needs an unrestricted
  administrator too, unless it drops the capability (`acl update`,
  `acl change-role` and every `acl/*/0.3` writer alike). It follows a rotation of the entry, is
  never carried by a hand-off, and does not come back for a new entry of the
  same DID.
- It serves only a context an administrator has given a durable DID: a
  `did:webvh` (or `did:scid`) whose log this VTA holds, never a `did:key`, and
  never the VTA's own DID (a VTA with no DID configured releases nothing). Released keys are derived under the context's own
  base (not a parent's, child's or sibling's — a deleted child's base included,
  known from the context's child counter), derived to the very public key the
  record holds, in force, exportable, not the
  log's update authority, within the entry's key narrowing, and no identifier
  of the DID or a key is an ACL subject — a key's `did:key` (an Ed25519 key's
  X25519 `did:key` included), or a `did:jwk`, `did:peer:0`, `did:peer:2` or
  `did:peer:4` naming it in any form (an ML-DSA key's AKP JWK included). `attestation` and `update` keys, and
  revoked, retired or withheld retiring keys, are left out.
- It is carried over TSP or DIDComm only, never HTTPS. The entry's `stepUp`
  applies, and an approval rule on the task can add consent.
- A refusal for a condition the capability adds is the same `permissionDenied`
  whatever failed; the reason is in the audit trail (`key.secret_export`,
  `denied`, `condition=…`). A key out of force, like a never-exportable one, is
  the task's own `notReleasable`, because no caller may take it. Every release
  is audited as an export naming this authority, the entry, the key ids and
  the bundle's digest, and so is every refusal, including one after the
  release was decided (`response-too-large`, `seal-failed`).
- Not implemented yet (each a SHOULD): a warning when a later ACL entry's
  subject would authenticate with a released key (VTI-CTX-033), second-party
  consent on the grant beyond what an approval rule adds (VTI-CTX-032), and a
  witness or watcher for the DIDs whose keys were released (VTI-CTX-038).
- The entry is recorded as a holder of the DID's keys, so a later key change
  waits for it. Removing the capability or the entry — an update, a delete, a
  revocation, expiry, a context's deletion or a hand-off — removes that record
  in the same write, records the removal, and raises an alert recommending a
  rotation of the DID's keys. Each removal reaches the audit trail as
  `acl.context_secrets_release.removed` (entry, context, granter, the remover
  where known, and `record=`, the id by which a rare duplicate row is known).
- When the administrator who wrote the entry departs (is revoked, lapses, or
  is withdrawn), the entry is **transferred** to an adopting administrator or
  **suspended** (VTI-ACL-075). An adopter must be able to write the entry as
  it stands, and only unrestricted act authority grants this capability
  (VTI-ACL-033), so an adopter scoped to contexts is ineligible: the entry is
  suspended (`adopterIneligible`) with the capability and its holder-of-record
  rows kept, and every release is refused (`condition=entry-suspended`) until
  an unrestricted administrator re-establishes it. See
  [When a writer departs](../05-design-notes/acl-writer-departure.md).

### Key-agreement keys only: `context-messaging-release`

A service that signs as a context's DID through the VTA (`keys/sign`, so its
signing keys never leave the node) but must decrypt that DID's traffic itself
needs only the DID's key-agreement keys. The additive capability
`context-messaging-release` (VTI-CTX-044) releases exactly those:

```sh
pnm acl create --did <service-did> --role initiator --contexts <context> \
  --capabilities context-messaging-release
```

- It is bound and granted exactly as `context-secrets-release` is (above):
  unrestricted administrator to grant, one context, every widening change held
  to the grant's authority, never carried by a hand-off, 2.0 over TSP or
  DIDComm only, holder of record per DID, every refusal the one
  `permissionDenied`.
- It releases only a key the VTA's key-role record gives the `messaging` role
  and whose only relationship in the DID's document is `keyAgreement` — never
  an `operational`, `attestation` or `update` key, whatever the document
  lists. Every other key is left out without refusing, so a level-1 identity
  (which has no key-role record) is answered with an empty `secrets` array,
  never `failedPrecondition`.
- Where the entry also holds `context-secrets-release` the request is answered
  under that; where it holds `key-export` for the context, under `key-export`.
  Audit rows name the authority relied on (`authority=context-messaging-release`).
- A holder of a `messaging` key can read everything encrypted to the DID and,
  under DIDComm authcrypt, send messages that authenticate as the DID
  (VTI-CTX-045 item 3, VTI-KEY-152). Grant it with that in mind.
- Within a service (below) it reaches the context its entry names and every
  descendant (VTI-CTX-040); elsewhere, exactly the one context.

### A service and its sub-services: `service-owner`

A service that runs its own sub-contexts — a gateway with one context per
agent — is given **`service-owner`** (VTI-CTX-039) on one context, its
*service root*:

```sh
pnm acl create --did <service-did> --role initiator --contexts gw \
  --capabilities service-owner,context-messaging-release
```

- Granted only under unrestricted act authority, and never on an entry whose
  act scope is not exactly one context, whose role is `admin`, or whose
  effective set holds `key-export` (VTI-CTX-039 item 2). It is bound to its
  entry like the release capabilities: never carried by a hand-off, and a
  change to the entry's act scope, expiry, `stepUp`, key narrowing or role
  removes it or is made under the grant's authority.
- Its **reach** is the service root and every context beneath it, those
  created later included; nothing above or beside (VTI-CTX-040). It is
  decided from the entries at each request, and refused when they cannot be
  read. `pnm` (and `cnm`) print what the grant reaches and ask
  `Proceed? [y/N]` before sending it, defaulting to no (VTI-CTX-045 item 3).
  `--yes` answers for scripts and still prints the notice; with no terminal
  and no `--yes` the command refuses. `vta-mcp`'s `vta_call` asks the
  operator before any `acl/grant` or `acl/update` naming `service-owner`,
  whatever `--confirm` says, and refuses where the host cannot ask.
- Within that reach it creates contexts without `context-create`, and
  creates, modifies and removes entries — never the administrator role,
  `key-export`, its own entry, or an entry reaching outside (VTI-CTX-041).
- An entry it writes acting in exactly one context strictly beneath its root
  is a **sub-service delegation** (VTI-CTX-042): it may carry
  `service-owner`, `context-did-create`, `context-messaging-release` or
  `context-secrets-release`
  where the owner holds them, without unrestricted authority, and it stands
  only while the owner does — remove `service-owner` from the owner, or the
  owner's entry, and every delegation written under it ends at once
  (VTI-CTX-045 item 2; audited `acl.service_owner.removed`, with an alert to
  rotate the DIDs whose keys they held). A sub-service carrying
  `service-owner` may delegate again, beneath its own context.
- Audit: `acl.service_owner.granted` / `.removed` (entry, service root,
  granter) and `acl.service.delegation.written` (writer entry, delegated
  entry, context, additive capabilities).
- A service owner's removal — of its entry, or of `service-owner` from it —
  is a departure for the sub-services it wrote (VTI-ACL-074 – 078,
  VTI-CTX-045 item 2). Revoking the entry may name another service owner of
  the same service as adopter (`pnm acl delete <DID> --adopt <OWNER-DID>`):
  every dependant whose reach lies within the adopter's is transferred to it
  and stays a sub-service, so replacing a service's entry does not take its
  connection points down; the rest are suspended. An administrator adopter
  takes a sub-service as its own grant. Removing only `service-owner` (an
  update) suspends its sub-services; re-establish them with
  `acl/suspended/re-establish`.
- **`context-did-create`** (VTI-CTX-043, additive) lets a service owner, or
  a sub-service it was delegated to, give a context in its reach that has
  **no primary DID** a new identity as that DID, without an administrator:

  ```sh
  pnm acl update <service-did> --capabilities service-owner,context-did-create
  # then, as the service, on a context with no DID:
  pnm webvh create-did --context gw/agent-7 --server <server-id>
  ```

  Only a did:webvh (or its did:scid presentation) that the VTA mints in that
  create, every key derived under the context's own base and key agreement
  on its own key: a create naming a signing or key-agreement key, a
  document or a log is refused, and so is any template but the built-in
  `context-signer-ml-dsa-87` without variables, which gives a context that
  only signs an ML-DSA-87 key.

  A create through `vta/webvh/dids/create` makes a level-1 identity, which has
  no `messaging` key for `context-messaging-release` to release. A service that
  needs those keys creates a level-2 identity with `vta/dids/create`: preview,
  then apply with the `previewId`. On a context in its reach with no primary
  DID the new identity becomes it, and no step-up is asked for: VTI-KEY-180
  recommends one at level 2, and this grant is for opening contexts
  unattended (VTI-CTX-043).

  The set is audited
  `context.primary_did_set` (entry, context, DID); a refusal
  `context.did_create_denied`, with a security alert. A sub-service holds
  the capability only while every writer up to the service root still does.
  Changing, clearing or deactivating that DID afterwards stays with an
  administrator (VTI-CTX-028). On an entry that is neither a service owner
  nor a sub-service the capability confers nothing.

> **Operator note: conditions that refuse every release.** Three conditions
> stop every release on the VTA, not one request, because each leaves a key
> that cannot be ruled out. Each is logged at error level with
> `security_alert = true`, a `condition`, the row at fault (`culprit`) and a
> `hint`:
>
> | `condition` | Cause | Fix |
> |---|---|---|
> | `keys-unreadable` | A `key:` record fails to deserialize, or holds another key's record | Restore the record from a backup, or delete the key |
> | `acl-subject-undecodable` (not a DID) | An ACL subject is not a DID — stored hashed, or written by another tool | Rewrite the entry under its DID, or `pnm acl delete` it |
> | `acl-subject-undecodable` (undecodable DID) | A `did:jwk` / `did:peer:0` / `did:peer:2` / `did:peer:4` subject cannot be decoded; a short-form `did:peer:4` carries only a hash | Re-enrol it under its long form or another DID, or `pnm acl delete` it |

## Alternative: REST API (Any Language)

The VTA exposes a standard REST API. Any HTTP client can integrate:

### Authentication

```
POST /auth/challenge
Content-Type: application/json
{"did": "did:key:z6Mk..."}

→ {"session_id": "...", "data": {"challenge": "..."}}

POST /auth/
Content-Type: text/plain
<DIDComm-packed authenticate message>

→ {"data": {"access_token": "...", "refresh_token": "..."}}
```

### Key Operations

```
# List keys
GET /keys?context_id=my-app&status=active
Authorization: Bearer <token>

# Create a key
POST /keys
Authorization: Bearer <token>
{"key_type": "Ed25519", "label": "my-key", "context_id": "my-app"}

# Sign a payload
POST /keys/<key_id>/sign
Authorization: Bearer <token>
{"payload": "<base64url>", "algorithm": "EdDSA"}

# Get private key material
GET /keys/<key_id>/secret
Authorization: Bearer <token>
```

### What authorizes a sign request

The VTA **does not inspect what it signs** — `POST /keys/{key_id}/sign` signs
the bytes you hand it. What stops a caller signing as something it isn't is
therefore entirely *which keys it may name*, and that is enforced. A sign
request passes four gates, in order:

1. **The caller's context scope.** If the key carries a `context_id`, the
   caller must be authorized in that context (or an ancestor of it). A caller
   scoped to `domain-b` naming a key in `domain-a` is refused `403`.
2. **The key's context policy.** `signable_keys` on the context restricts which
   key ids may be used for signing at all. This is *resource-bound*: it
   constrains the key's context **regardless of the actor, including a
   super-admin**. An operator relaxes it through policy CRUD, never by holding
   a bigger role. `quota_for("sign")` applies a daily cap the same way.
3. **Unscoped keys are super-admin only.** A key with no `context_id` has no
   context and therefore no policy to constrain it, so the role floor is the
   only guardrail — non-super-admin callers are refused.
4. **The caller's own key filter** (`allowedKeys` on its ACL entry, #818).
   Where gate 2 is resource-bound, this is *actor-scoped*: it names the key
   ids **this caller** may invoke the oracle on, and it only ever
   **intersects** with the context scope — a key named in the filter but
   outside the caller's contexts is still refused by gate 1, which runs
   first. Absent means every key the caller's contexts reach (every
   pre-existing entry behaves exactly as before); **present-but-empty means
   no keys at all** — emptiness is never a wildcard. The gate reads the
   stored ACL row on every request, so an operator narrowing a filter binds
   the subject's *next* sign call — no session revocation, no waiting out a
   token TTL.

The same four gates apply on **every** transport: the `keys/sign` Trust Task
arrives the same way over TSP, DIDComm or HTTPS (`/trust-tasks`) and funnels
through one enforcement point (`operations::keys::sign_payload`). (The older
REST route and the bare-DIDComm `key-management/1.0/sign-request` message are
gone.)

> **Granularity: per context by default, per key id on request.** Gate 1
> authorizes a caller for *every* key in a context it holds. If one credential
> signs for several domains, give **each domain its own context** — putting
> several domains' keys in one context and scoping the caller to it authorizes
> all of them. For a caller that legitimately needs *one key out of a shared
> context*, grant it `--allowed-keys <key-id>` (gate 4) instead of carving a
> context per key; and use gate 2 (`signable_keys`) when the restriction
> should bind every actor uniformly. Both narrowings are opt-in; neither is
> the default.

This is the property that makes a multi-tenant signer safe without the VTA
understanding the payload. Pinned by
`sign_payload_refuses_a_key_outside_the_callers_contexts`,
`sign_payload_restricts_unscoped_keys_to_super_admin`,
`sign_payload_honours_context_policy_signable_keys`,
`sign_payload_honours_acl_allowed_keys`, and
`sign_payload_allowed_keys_only_narrows_never_widens`.

### Context Operations

```
# List contexts
GET /contexts
Authorization: Bearer <token>

# Create a context
POST /contexts
Authorization: Bearer <token>
{"id": "my-app", "name": "My Application"}
```

See the [VTA Service README](../../vta-service/README.md) for the
complete API reference.

## Security Best Practices

1. **Store credentials securely** — Use your platform's secret manager
   (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, or OS keyring).
   Never commit credentials to source control.

2. **Encrypt cached secrets** — The `SecretCache` file contains private keys.
   Encrypt it at rest or use a secret manager backend.

3. **Use context scoping and least-privilege roles** — Each application
   should have its own VTA context with the minimum required role:
   - **Reader** — for services that only need to read keys and config
   - **Application** — for services that need to sign or write to cache
   - **Admin** — only for services that manage keys and DIDs
   Avoid sharing admin credentials across services. For a signer that acts for
   several identities, the context boundary *is* the security boundary — see
   [What authorizes a sign request](#what-authorizes-a-sign-request).

4. **Prefer server-side signing** — Use `POST /keys/{id}/sign` instead of
   exporting private keys when possible. This keeps keys inside the VTA's
   security boundary.

5. **Monitor token expiry** — `VtaClient` handles refresh automatically, but
   long-running services should monitor `client.token_expires_at()` for
   health checks.

6. **Handle offline gracefully** — The integration module's cache fallback
   ensures your service can start during VTA outages, but cached keys may be
   stale (e.g., after a key rotation). Log the `SecretSource::Cache` state
   prominently and refresh as soon as the VTA is reachable.

## Architecture Overview

```
┌─────────────────────────────────────┐
│          Your Application           │
│                                     │
│  ┌───────────┐  ┌───────────────┐   │
│  │ vta-sdk   │  │ SecretCache   │   │
│  │ integration│  │ (your impl)  │   │
│  └─────┬─────┘  └──────┬────────┘   │
│        │               │            │
└────────┼───────────────┼────────────┘
         │               │
         ▼               ▼
    ┌─────────┐   ┌────────────┐
    │   VTA   │   │ Local disk │
    │ Service │   │ / keyring  │
    └─────────┘   └────────────┘
```

1. On startup, `vta_sdk::integration::startup()` connects over TSP, DIDComm or REST and
   fetches secrets.
2. Fresh secrets are cached locally via your `SecretCache` implementation.
3. If the VTA is unreachable, cached secrets are loaded instead.
4. Your application uses the DID and keys for signing, DIDComm, or other operations.

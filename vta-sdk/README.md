# vta-sdk

SDK for [Verifiable Trust Agents](https://github.com/OpenVTC/verifiable-trust-infrastructure)
operating in Verifiable Trust Communities. Part of the
[First Person Network](https://www.firstperson.network/white-paper) project.

## Overview

`vta-sdk` provides the types, HTTP/DIDComm client, session management, and
protocol constants needed to interact with a VTA service:

- **Types** -- shared data models for keys, contexts, ACL entries, sessions, and
  audit records.
- **HTTP client** -- typed REST client for all VTA endpoints (requires `client`
  feature).
- **DIDComm** -- DIDComm v2 message construction and secrets resolution
  (requires `didcomm` feature).
- **Session management** -- credential import, challenge-response auth, and
  automatic token refresh (requires `session` feature).
- **Integration module** -- unified startup pattern for services that manage
  their DID and keys through a VTA (requires `integration` feature).

## Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `client` | No | VTA HTTP client (`reqwest`-based) with lightweight auth |
| `didcomm` | No | DIDComm v2 message support |
| `session` | No | Full session management (implies `client` + `didcomm`) |
| `integration` | No | Service startup module with offline resilience (implies `client` + `session`) |
| `keyring` | No | OS keyring session storage |
| `config-session` | No | File-based session storage |
| `azure-secrets` | No | Azure Key Vault secrets resolver |
| `specs-all` / `specs-*` | Yes (`specs-all`) | The Trust Task spec families — see [Spec families](#spec-families) |

### Spec families

The generated Trust Task wire types (`vti-specs`, re-exported as
`vta_sdk::specs`) come in six spec families, each a large generated crate —
rustc peaks at about 8.5 GB on `vti-specs-vtc`, 6.5 GB on `vti-specs-core` and
6 GB on `vti-specs-vta`. Each is a feature, and **the default (`specs-all`)
turns all six on**, so a plain `vta-sdk = "…"` compiles what it always did.

| Feature | Family | Brings |
|---------|--------|--------|
| `specs-core` | `vti-specs-core` | `auth`, `keys`, `acl`, `persona`, `external`, `vault`, `notifications`, `task_consent`, `vetting`, `provision`, … — every family not listed below |
| `specs-vta` | `vti-specs-vta` | `vta/*` |
| `specs-vtc` | `vti-specs-vtc` | `vtc/*` |
| `specs-vtn` | `vti-specs-vtn` | `vtn/*` |
| `specs-hcp` | `vti-specs-hcp` | `hcp/*` |
| `specs-rooms` | `vti-specs-rooms` | `rooms/*` |
| `specs-all` (default) | all six | |

To compile less, turn the default off and list the features you use. A feature
that needs a family turns it on itself:

| Feature | Families it enables |
|---------|---------------------|
| `client` (and so `session`, `integration`, `provision-client`, `acl-setup`, `test-support`) | `specs-core`, `specs-vta` |
| `vetting`, `openapi` | `specs-core`, `specs-vtc` |
| everything else (`http`, `proof-verify`, `sealed-transfer`, `provision-integration`, `didcomm`, `tsp`, …) | none |

Parts of the SDK that are there only with a family:

| Item | Needs |
|------|-------|
| `did_templates`, `protocols::did_template_management`, `protocols::did_management::passkey_vms`, the wire-type re-exports in `protocols::backup_management::chunked` | `specs-vta` |
| `task_consent`, `protocols::persona`, `protocols::key_management::sign_{csr,document,jws,sshsig}`, `notifications` (with `proof-verify`) | `specs-core` |
| `protocols::vetting` | `specs-core` + `specs-vtc` |
| `protocols::join_requests` (with `didcomm`) | `specs-vtc` |
| `VtaClient`'s `hcp/*` methods and `client::HoldPolicy` | `specs-hcp` |
| `VtaClient`'s `rooms/*` methods and the `client::Room*` helpers | `specs-rooms` + `specs-vtc` |
| `VtaClient::fetch_context_secrets_sealed`, `DetachedTrustTasks::context_secrets_sealed_request`, `client::ContextSecretsRelease` and the rest of the `vta/contexts/secrets/2.0` client | `client` + `sealed-transfer` |

`trust_tasks`' URI constants are always there, whichever families are on.
`specs::schema_index` covers only the families that are on: a Type URI from a
family that is off is not pinned by that build, so `notifications` refuses a
document of that type, and the client skips its local pre-send schema check
(the recipient still validates).

A service integration that only provisions and talks to its VTA, for example:

```toml
vta-sdk = { version = "…", default-features = false, features = ["integration"] }
```

compiles `vti-specs-core` and `vti-specs-vta` and none of the other four.

## Usage

Add to your `Cargo.toml`:

```toml
[dependencies]
# Types only (no network)
vta-sdk = "0.5"

# Full client with session management
vta-sdk = { version = "0.5", features = ["session", "keyring"] }

# Service integration with offline resilience
vta-sdk = { version = "0.5", features = ["integration"] }
```

### Quick Start: Service Integration

The `integration` module provides a one-call startup pattern for services
that delegate key management to a VTA:

```rust,ignore
use vta_sdk::integration::{startup, VtaServiceConfig, SecretCache};

// 1. Implement SecretCache for your storage backend
struct MyCache;
impl SecretCache for MyCache {
    async fn store(&self, bundle: &DidSecretsBundle) -> Result<(), Box<dyn Error>> { /* ... */ }
    async fn load(&self) -> Result<Option<DidSecretsBundle>, Box<dyn Error>> { /* ... */ }
}

// 2. Configure and start
let config = VtaServiceConfig {
    credential: std::fs::read_to_string("credential.b64")?,
    context: "my-service".into(),
    url_override: None,
};

let result = startup(&config, &MyCache).await?;
// result.did      — your service's DID
// result.bundle   — private keys for DIDComm/signing
// result.source   — SecretSource::Vta or SecretSource::Cache
// result.client   — Some(VtaClient) when VTA is reachable
```

See the [Integration Guide](../docs/02-vta/integration-guide.md) for the full walkthrough.

### Quick Start: Direct Client

```rust,ignore
use vta_sdk::prelude::*;

// Authenticate with a credential bundle
let client = VtaClient::from_credential(&credential_b64, None).await?;

// Create a key
let key = client.create_key(
    CreateKeyRequest::new(KeyType::Ed25519)
        .label("signing-key")
        .context("my-app")
).await?;

// Sign a payload
let sig = client.sign(&key.key_id, b"hello", "EdDSA").await?;
```

### A context's keys, sealed (`vta/contexts/secrets/2.0`)

With `client` and `sealed-transfer`, `fetch_context_secrets_sealed` asks for
the keys of a context's DID with a fresh ML-KEM-1024 key made for the one
request, over the client's own Trust Task transport, and opens the answer only
as a sealed transfer v3 bundle to that key (a v2 or v1 bundle, or one sealed to
another key, is refused). The bundle must agree with the signed response
(`did`, `bundleVersion`, `bundleDigest`), and with the DID you expect when you
name one. The VTA's proof on that response is required: an unsigned result, or
an unsigned `vta/contexts/secrets:*` refusal, is refused even under
`trusting_unsigned_replies`.

> **Check every `keyId` against the DID's current document before installing
> the key.** The SDK checks only that each `keyId` is a DID URL under the DID,
> named once; it does not resolve the DID.

```rust,ignore
use vta_sdk::client::ReleasedKeyState;

match client.fetch_context_secrets_sealed("my-app", Some(&expected_did)).await {
    Ok(release) if release.is_empty() => { /* nothing releasable yet: not an error */ }
    Ok(release) => {
        for key in release.keys() {
            // key.key_id() checked against the DID's current document first.
            match key.state() {
                ReleasedKeyState::Active => { /* sign and decrypt */ }
                ReleasedKeyState::Staged => { /* decrypt only, until told to switch */ }
                ReleasedKeyState::Retiring { hold_until } => { /* decrypt only; destroy at hold_until */ }
                _ => { /* a state this build does not know: do not install */ }
            }
        }
        // `release` is zeroized when it drops.
    }
    // failedPrecondition: stop operating as the DID and destroy its keys.
    Err(VtaError::ContextKeysWithdrawn(_)) => { /* … */ }
    // notReleasable: the VTA releases this material to no one.
    Err(VtaError::KeysNotReleasable(_)) => { /* … */ }
    Err(e) => return Err(e.into()),
}
```

A caller that carries the documents itself uses
`DetachedTrustTasks::context_secrets_sealed_request` and
`open_context_secrets_sealed_reply`, which keep the sealing key with the
request.

### Human Context Protocol (`hcp/*`)

Against a VTA built with its `hcp` feature, `VtaClient` has a typed
`hcp_*` method for every `hcp/*` task a client sends, at its current pinned
version: each takes the generated payload (`vta_sdk::specs::hcp::…`) and
answers the generated response. Context Client tasks carry the grant's
`accessToken`; the Management Client's tasks omit it (the request proof
authenticates the enrolled key). `hcp_grants_request` follows the provider's
hold under a `HoldPolicy`. An export or import too large for one document
moves in chunks with `hcp_export_chunked` / `hcp_import_chunked`, which verify
every chunk and end the transfer. A unit census fails when a newly pinned
client-sent task has no method. The token is the caller's to keep out of logs
and model context (HCP 10.5).

## License

Apache-2.0

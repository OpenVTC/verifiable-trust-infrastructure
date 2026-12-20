# DID resolution for holders (`vta/dids/resolve/0.3`)

A holder's wallet asks its own VTA to resolve **any** DID — not only one the
VTA holds — and gets the W3C DID Resolution result back. Specification:
[`vta/dids/resolve/0.3`](https://trusttasks.org/spec/vta/dids/resolve/0.3)
(trustoverip/dtgwg-trust-tasks-tf #1648), which extends
[`0.2`](https://trusttasks.org/spec/vta/dids/resolve/0.2) (#1552) and
[`0.1`](https://trusttasks.org/spec/vta/dids/resolve/0.1) (#1508); all three
are served. Handler: `vta-service/src/trust_tasks/did_resolve.rs`.

## Why it exists

Resolving a web-hosted DID (`did:webvh`, `did:web`, `did:webs`) means fetching
from a host the DID names. A browser extension cannot see what that name
resolves to before the browser connects, so a DID whose host rebinds to
`127.0.0.1`, the local network or `169.254.169.254` turns the wallet into a
request forger against the user's own machine (SSRF through DNS rebinding,
CWE-918 / CWE-350). The VTA can vet every address it connects to, so the
wallet hands it the fetch. A wallet that cannot vet addresses should use this
task rather than fetch a web-hosted DID itself.

## Wire

Any transport the VTA serves Trust Tasks on (TSP, DIDComm, `POST
/trust-tasks` with a bearer token). **Authentication is required** — the same
entitlement as any other wallet task (`vta/dids/methods/list`); no context
access is needed. An unauthenticated sender is refused before the handler.

Request type `https://trusttasks.org/spec/vta/dids/resolve/0.3` (or `/0.2`, `/0.1`):

```json
{ "did": "did:webvh:QmBobScid:bob.example" }
{ "did": "did:webvh:QmBobScid:bob.example", "versionTime": "2026-11-01T00:00:00Z" }
{ "did": "did:webvh:QmBobScid:bob.example", "versionId": "2-QmBobEntryHash" }
```

`did` is a DID, not a DID URL (no path, query or fragment), at most 8,192
characters at 0.3 (trust-tasks-tf #1648) — a post-quantum `did:peer:2` fits —,
at most 4,096 at 0.2 — every `did:key` fits, an ML-DSA-87 one (up to 3,552)
included — and at most 2,048 at 0.1, which refuses such a key's DID. The request may be
32,768 bytes at 0.2 (8,192 at 0.1), so a request an ML-DSA-87 `did:key` signs
fits. At most one of `versionTime` and `versionId`.

Response type `https://trusttasks.org/spec/vta/dids/resolve/0.3#response` (the
same shape at `/0.2#response` and `/0.1#response`):

```json
{
  "didDocument": { "id": "did:webvh:QmBobScid:bob.example", "...": "..." },
  "didDocumentMetadata": {
    "created": "2026-10-02T09:12:00Z",
    "updated": "2026-11-20T14:30:00Z",
    "versionId": "2-QmBobEntryHash",
    "deactivated": false,
    "scid": "QmBobScid",
    "portable": false
  },
  "didResolutionMetadata": { "contentType": "application/did+json" }
}
```

A deactivated `did:webvh` is a success with `deactivated: true`, not an
error. For methods other than `did:webvh`, `didDocumentMetadata` is `{}`.

## Methods

| Method | How | Versions |
|---|---|---|
| `did:webvh` | `didwebvh-rs`, log verified (hash chain, SCID, signatures, witnesses) | `versionTime`, `versionId` |
| `did:web`, `did:webs` | the VTA's DID resolver (never a network-mode sidecar) | none: `unsupportedMethod` |
| `did:key`, `did:peer`, `did:jwk` | derived from the identifier, no fetch | none: `unsupportedMethod` |
| anything else | not served | `unsupportedMethod` |

## Errors

| Code | When | Retry |
|---|---|---|
| `vta/dids/resolve:invalidDid` | not a valid identifier of a method that makes no request; both `versionTime` and `versionId`; a `did:webvh` that does not parse (an IP-literal host included — refused from the string alone) | no |
| `vta/dids/resolve:unsupportedMethod` | method not served, or a version selector for a method without versions | no |
| `vta/dids/resolve:notFound` | HTTP 404 from a vetted public host; a verified `did:webvh` log with no version at that time / id | no |
| `vta/dids/resolve:resolutionFailed` | **every** network, egress-policy, TLS, redirect, size, time and verification failure, with the fixed message `The DID could not be resolved.` and no details | yes |
| `vta/dids/resolve:rateLimited` | over the caller's rate; carries `retryAfter` | yes |

`resolutionFailed` deliberately does not say why: an answer that told a
refused address from an unreachable one would report what a name resolves to
inside the VTA's network. It is **not** evidence that the DID does not exist.
The cause is in the VTA's log (`vta/dids/resolve: … failed`, without the
caller).

## Egress policy and bounds

- **Public addresses only** (`HostPolicy::PublicOnly`): loopback, RFC 1918,
  link-local and cloud metadata, CGNAT, ULA, NAT64 / IPv4-mapped forms of
  those, multicast and reserved ranges, and metadata host names are refused.
  Every DNS answer is vetted and the connection goes to a vetted address, never
  a second lookup. Redirects are refused, proxies ignored, HTTPS with
  certificate verification.
- The only way to loosen it is the operator's development switch,
  `VTA_ALLOW_PRIVATE_ENDPOINTS=1` / `--allow-private-endpoints`, off by default
  and the same switch every resolver in the process obeys. Nothing in a request
  reaches it.
- Per fetch: 10 s. Whole resolution: 20 s. `did:webvh` bodies stop being read
  past 256 KiB; `did:web` bodies past the resolver's 1 MiB. The response payload
  is bounded to the specification's 256 KiB (less envelope) and to its
  `maxProperties`; a document over either is `resolutionFailed`.
- **Rate**: 60 resolutions per caller DID per minute, in memory (a restart
  resets it). The operation budgets (VTI-TRN-029) apply on top.

## SDK

`VtaClient::resolve_did_via_vta(did, version_time, version_id)` asks 0.2,
and 0.1 of a VTA that does not serve it, and returns the generated
`vti_specs::vta::dids::resolve::v0_2::Response`.

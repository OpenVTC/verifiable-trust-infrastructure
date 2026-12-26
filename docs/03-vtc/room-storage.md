# Room storage: where a community keeps its rooms' files

A **storage config** is one named backend — a directory on this host (`local`), an
S3-compatible bucket (`s3`) or a Google Cloud Storage bucket (`gcs`) — and how the
community authenticates to it. Every room is assigned to one config, which receives
its new uploads; every file remembers the config it was written to. Configs are
managed in the console (**Data rooms → Storage**), with `cnm storage …`, or with the
`vtc/storage/configs/*` Trust Tasks; every change is parked for another holder of
`vtc.rooms.admin`. The design is `docs/05-design-notes/data-rooms-files.md` §7.

## How a config authenticates

| Mode | What it is | Who permits it |
|---|---|---|
| `vta-account` (recommended, `s3`) | An external account at the community's VTA. The VTA keeps the key and signs one request per file for five minutes; the community holds nothing. | Always available. |
| `ambient` (`s3`, `gcs`) | This machine's own cloud identity (an instance role, workload identity). On `s3` it may name the IAM role it assumes (`roleArn`). | The host operator, `[rooms.files.auth] ambient = true`. |
| `sealed` (discouraged, `s3`, `gcs`) | A long-lived credential the community keeps, encrypted. | The host operator, `[rooms.files.auth] sealed = true`. |

With `ambient` and `sealed` the community does what the VTA would: for each room it
mints a credential limited to that room's prefix (`rooms/<32 hex of SHA-256(roomId)>/`
under the config's prefix) and to read, write or delete objects, for at most 15
minutes, and never uses one for another room or the bucket as a whole
(`vtc/storage/configs/create/0.3`, "Room-scoped credentials"). If it cannot get one,
the operation fails — it never falls back to the unscoped identity or key.

With `vta-account` the VTA seals each credential to the community: sealed transfer v3
(ML-KEM-1024) to a fresh key the community names in each `external/credentials/issue/0.5`
request and holds only in memory until it opens the answer; a VTA without `issue/0.5` is
asked `0.4` and then `0.3`, sealed to the community's X25519 key-agreement key (v1). The
community's DID publishes no sealing key. What a VTA's floor refuses is under
[the sealed-transfer floor](#the-sealed-transfer-floor).

**`sealed` does not protect the credential from whoever operates this machine.** The
process must be able to use the key, so an operator with access to the process or
its secret store can reconstruct it. It protects against every administrator through
every surface the community offers. Where administrators and operators are the same
people, leave it off.

## Host configuration

Absent, neither `ambient` nor `sealed` is offered: an upgraded community starts with
exactly the modes it had.

```toml
[rooms.files.auth]
# Configs on this machine's own cloud identity.
ambient = true
# Configs with a stored credential (discouraged).
sealed = false
# The IAM role an `ambient` `s3` config assumes when it names none. Absent, the
# ambient identity's own role (which must trust itself to be assumed).
aws_role_arn = "arn:aws:iam::123456789012:role/community-rooms"
# This host's stable egress, added to every AWS session policy as `aws:SourceIp`.
aws_source_ip = "203.0.113.7/32"
# The service account an ambient Google token is minted for, with a 900-second
# lifetime. Absent, the ambient token itself, used for at most 15 minutes.
gcs_service_account = "rooms@northwind.iam.gserviceaccount.com"
```

Turning a mode off later keeps the configs that use it: each reports its credential
`notAllowed` and stores nothing until an administrator changes its authentication.

### What the cloud side needs

- **`s3`, `ambient`**: the role the community assumes allows `s3:PutObject`,
  `s3:GetObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload` and
  `s3:ListMultipartUploadParts` on `arn:aws:s3:::<bucket>/<prefix>rooms/*` and
  `…/<prefix>probe/*`, and its trust policy lets this machine's identity assume it.
  Each session is narrowed further by an inline policy naming one room.
- **`s3`, `sealed`, AWS**: the IAM user's key may call `sts:GetFederationToken` and
  holds the same object permissions; each federated session names one room.
- **`s3`, `sealed`, R2 / B2 / MinIO**: an access key for the bucket. These stores have
  no STS, so the key only presigns single objects under a room's prefix for at most
  15 minutes.
- **`gcs`**: the identity (or the sealed service account) holds
  `roles/storage.objectUser` on the bucket; for `gcs_service_account`, this machine's
  identity holds `roles/iam.serviceAccountTokenCreator` on it. Each token is narrowed
  by a Credential Access Boundary naming one room's prefix.

## Setting a sealed credential

On the config's page in the console, **Set the credential** (or **Replace the
credential**) takes an S3 access-key pair, or the service-account key file exactly as
Google issued it, and a reason. The browser seals it to the community before anything
is sent, to the key the page asks of the community itself
(`vtc/storage/credentials/recipient/0.4`): the post-quantum sealed transfer v3 to its
ML-KEM-1024 key, or — from a community that offers none — v1 to the X25519 derivation
of its Ed25519 signing key. It asks rather than resolves because a browser cannot resolve and verify every DID method — a `did:webs`, or a
`did:webvh` on a DID host. The community answers only with the key its DID document
publishes, so a rotation not yet published there is refused rather than sealed past.
The page forgets the key the moment it is sealed. If the browser cannot seal — that
refusal, or no console key enrolled — the page says so and shows the terminal command
instead.

The community serves the task at 0.1, 0.2 (which adds `kemKey`, the X-Wing key for the
post-quantum sealed transfer v2), 0.3 (0.2 with the verification method bounded at
8,192 characters rather than 1,200) and 0.4 (0.3 plus `mlKem1024Key`, the ML-KEM-1024
key for the post-quantum sealed transfer v3). Both KEM keys are derived from the
community's signing seed, so they change only when it does. A community whose
verification method is longer than 1,200 characters answers only at 0.3 and 0.4 and
refuses 0.1 and 0.2, naming 0.3. `cnm` asks 0.4 first, then 0.3, then 0.2, and seals to
the newest key the answer carries: v3, else v2, else v1. The console asks 0.4 and seals
v3, else v1 (it does not implement v2); an `mlKem1024Key` that fails FIPS 203's checks is
refused, never a reason to seal v1 instead.

### The sealed-transfer floor

`[crypto] min_sealed_transfer_version` (the [security model](../01-concepts/security-model.md)
describes it) limits what a node **seals**. The community seals nothing here — it opens
what administrators seal to it, of any version — so its own floor changes nothing on
this page. The floor that matters for a `vta` config is the **community's VTA's**: it
seals every short-lived credential it issues. Asked at `issue/0.5`, it seals v3 to the
key the request names, which passes either floor. A VTA that serves only `0.4` or `0.3`
seals to the key-agreement key the community's DID publishes; with that VTA's floor at
2 or 3 the community is refused every credential, since it publishes no X-Wing key.
Either refusal fails closed: nothing is sealed to a weaker key.

From a terminal holding an administrator's `cnm` profile:

```sh
# s3: {"accessKeyId": "…", "secretAccessKey": "…"[, "sessionToken": "…"]}
# gcs: the service-account key file exactly as Google issued it
cnm storage credentials set --config r2-archive --file ./r2-key.json --reason "evaluation"
```

`cnm` reads the config, resolves the community's DID and seals the credential the
same way.

Either way, `vtc/storage/credentials/set/0.3` is sent after your passkey gesture
carrying only the sealed block and its digest, and another administrator approves it
like any storage change; approvers see the digest, never the credential. The community opens it, checks it is a
credential for that config and kind, stores it encrypted, probes the config with it
and shows it from then on only as a fingerprint. Setting another replaces — destroys —
the one before.

A backup never carries a sealed credential, and importing one destroys every
credential this community holds: after a restore each `sealed` config reports
`credential required` until it is set again.

## Versions

`vtc/storage/configs/{list,get,create,update}` are served at 0.1 and 0.2, each
answered at its own version; the console speaks 0.2. A 0.1 reader is shown a config
without its `roleArn` and a `notAllowed` credential as `required` (0.1 has neither).
`vtc/storage/credentials/set` is served at 0.2.

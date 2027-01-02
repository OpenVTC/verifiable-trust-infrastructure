# Non-Interactive VTA Setup

`vta setup --from <file>` provisions a VTA end-to-end from a single TOML
inputs file — no prompts, no terminal needed. Use it for CI pipelines,
immutable images, sealed-image redeploys, or any unattended bootstrap.

For the prompted walkthrough, see
[`cold-start.md`](cold-start.md). Both paths produce
identical state on disk.

## When to use which

| Scenario | Command |
|---|---|
| First time, you want to be guided through choices | `vta setup` |
| You already know what you want, want it scripted | `vta setup --from setup.toml` |
| CI pipeline, sealed image, headless host | `vta setup --from setup.toml` |
| You want to seed the first admin and seal the VTA in one step | `vta setup --from setup.toml` (with `admin_did` set) |

## Quick start

A minimum viable setup file:

```toml
config_path = "/srv/vta/config.toml"
data_dir    = "/srv/vta/data"

[secrets]
backend = "keyring"
service = "vta-prod"
```

Run it:

```bash
vta setup --from setup.toml
```

This generates a fresh seed, writes `config.toml`, initialises the store,
and prints next-step guidance. The VTA's ACL starts empty — seed an
admin separately:

```bash
vta bootstrap-admin --did did:key:z6Mk... --label ops
```

To add an integration (mediator, webvh hosting server, etc.) **after**
setup — offline, file-based, no running VTA required — see
[`../02-vta/provision-integration.md`](../02-vta/provision-integration.md).
The integration emits a signed VP, the VTA runs
`vta bootstrap provision-integration` locally, the integration opens
the returned sealed bundle. Same three-phase flow for every template-
driven integration.

## Full example with admin seeding and DID minting

```toml
config_path = "/srv/vta/config.toml"
data_dir    = "/srv/vta/data"
vta_name    = "trust-prod-1"
public_url  = "https://trust.example.com"

# Seed the first super-admin and seal the VTA atomically with the rest of
# setup. Skip this if you'd rather seed admin(s) later via `pnm setup`.
admin_did   = "did:key:z6MkABCDEFGHIJKLMNOPQRSTUVWXYZ"
admin_label = "ops-bootstrap"

[secrets]
backend     = "aws"
region      = "us-east-1"
secret_name = "vta/prod/seed"

[messaging]
kind    = "create_mediator"
context = "mediator"
url     = "https://mediator.example.com"

[vta_did]
kind = "create_webvh"
url  = "https://trust.example.com/dids/vta"
# key assurance level 1 by default; see "Key assurance level" below
```

A complete annotated reference is at
[`examples/vta-setup.example.toml`](examples/vta-setup.example.toml).

## Enterprise: owner + bounded staff

For an enterprise-managed VTA (the org owns and manages it; a staff member uses
it within bounds), add one or more `[[staff]]` entries. Each one creates a
context, applies its initial **context policy** (the guardrail), and seeds a
**context-scoped** ACL row — the bounded *user*. The super-admin `admin_did` is
the *owner*. Separation of duty is enforced VTA-side: the staff entry is scoped
to its context and bound by the policy; only the owner can change config or the
policy. (A personal VTA omits `[[staff]]` — owner and user are the same DID.)

```toml
config_path = "/etc/vta/config.toml"
data_dir    = "/var/lib/vta"

# The enterprise owner (super-admin).
admin_did   = "did:key:z6MkOWNER..."

[secrets]
backend = "keyring"

# A staff member, bounded to the `sales` context.
#
# `context` must be a slug: lowercase letters, digits and hyphens, no
# leading or trailing hyphen, 64 chars max. Setup fails on anything
# else rather than creating a context that `pnm contexts create` would
# later refuse.
[[staff]]
did     = "did:key:z6MkSTAFF..."
context = "sales"
label   = "Sales user"
role    = "application"          # use keys/present/vault within the context, never manage it

# The guardrail the staff member works within (all fields optional; absent = no
# constraint, resolved by intersection down the context tree, so a child can
# only narrow). Enforced even against the super-admin on this context's
# resources — relax by editing the policy, not by bypassing it.
[staff.context_policy]
export_allowed    = false                          # no sealed-transfer export / vault release
trusted_verifiers = ["did:web:partner.example"]    # may only present to these verifiers
presentable_types = ["MembershipCredential"]       # may only present these credential types
signable_keys     = ["sales-signing-key"]          # signing oracle limited to these key ids

[staff.context_policy.quotas]
per_day = { sign = 1000, "vault/release" = 10 }     # per-context daily ceilings
```

The same guardrails can be set/changed on a running VTA via
`pnm contexts update` (super-admin). Credentials received into a context — via
the receive request's `contextId`, or auto-bound when the caller has a single
context — are governed by that context's policy at presentation time.

## Schema

The schema is defined in Rust by `vta_service::setup::WizardInputs`
(vta-service/src/setup.rs). Field-level rustdoc on that struct is the
authoritative source — the snippets below are the operator-facing
summary.

### Top-level fields

| Field | Required | Default | Notes |
|---|---|---|---|
| `config_path` | yes | — | Where to write `config.toml`. Refuses to overwrite an existing file unless `overwrite_config` is set. |
| `overwrite_config` | no | `false` | Permit overwriting an existing `config_path`. The file is written only after everything else succeeds, so a failed run never destroys it. |
| `data_dir` | yes | — | On-disk fjall store location. |
| `vta_name` | no | `null` | Human-readable name. |
| `public_url` | no | `null` | Used as the `VTARest` service endpoint when minting a DID. |
| `data_dir_exists` | no | `"error"` | What to do if `data_dir` already holds a **store**. `"delete"` wipes the directory's contents (not the directory — so it works on a mount point) for CI re-runs; `"reuse"` initializes into it as-is. An existing-but-empty `data_dir` is never a conflict: see [Mounted data directories](#mounted-data-directories). |
| `admin_did` | no | `null` | If set, seeds a super-admin and seals the VTA atomically. Must start with `did:`. See [`seal-and-unseal.md`](seal-and-unseal.md) for the consequences of sealing at setup time and the recommended seal-last alternative. |
| `admin_label` | no | `null` | Label on the seeded admin's ACL row. |
| `staff` | no | `[]` | Array of `[[staff]]` entries — each creates a context, applies its `context_policy`, and seeds a context-scoped ACL row (the bounded *user*). See [Enterprise: owner + bounded staff](#enterprise-owner--bounded-staff). |

### Sections

- **`[services]`** — `rest = true` and `didcomm = true` by default. Seeds the
  *initial* enable state on first boot; subsequent runtime changes via
  `pnm services {kind} {enable,disable}` persist to a fjall keyspace
  (`service_state`), not back into `config.toml`. Hand-editing this block after
  first boot has no effect — use the runtime commands.
  `tsp` is **on by default** in a setup file — when `[services]` is omitted and
  when the block does not mention it — and advertises `#tsp` in the VTA DID
  document at mint, pointing at the same mediator as DIDComm. It needs a
  mediator and a binary built with the `tsp` feature (on by default); setup
  refuses `tsp = true` on a build without it. A `kind = "existing"` mediator is
  resolved first, and setup refuses if its DID document advertises no
  `TSPTransport` service — set `tsp = false`, or use a mediator that carries
  TSP. One that does not resolve gets a warning, not a refusal.
- **`[server]`** — `host = "0.0.0.0"`, `port = 8100`. Also `trust_xff_cidrs` and the
  per-IP rate limits (`rate_limit_interval_secs` / `rate_limit_burst` for the
  auth endpoints, `did_log_rate_limit_interval_secs` / `did_log_rate_limit_burst`
  for the public `did.jsonl` routes) — intervals are *seconds per token*, not
  rates. See [Rate limiting](rate-limiting.md) for the semantics, the proxy
  trap, and runtime tuning with `pnm config update`.
- **`[log]`** — `level = "info"`, `format = "text"`.
- **`[secrets]`** — required; tagged enum on `backend`. See below.
- **`[messaging]`** — optional; tagged enum on `kind`. Default `"skip"`.
- **`[vta_did]`** — optional; tagged enum on `kind`. Default `"skip"`.
- **`[hardened]`** — optional; always on. Storage encryption and managed JWT
  key material are no longer optional, and `enabled = false` is refused in a
  setup inputs file. See below.

### Seed-store backends

`backend` selects the variant; per-variant fields are required.

| Backend | Fields |
|---|---|
| `"keyring"` | `service` (default `"vta"`) |
| `"aws"` | `secret_name`, optional `region` |
| `"gcp"` | `project`, `secret_name` |
| `"azure"` | `vault_url`, `secret_name` |
| `"vault"` | `addr`, `secret_path`, optional `kv_mount`/`secret_key`/`namespace`/`auth_method`/auth fields |
| `"kubernetes"` | `secret_name`, optional `namespace`, optional `secret_key` (default `"seed"`) |
| `"config_seed"` | none — hex seed embedded in `config.toml`. **Not recommended.** |
| `"encrypted_file"` | `kek` (`{ source = "passphrase", file = … }` / `{ source = "passphrase", credential = … }` / `{ source = "systemd_creds", credential = … }` / `{ source = "tpm", pcrs = [ … ] }`), optional `path` (default `<data_dir>/seed.enc`). AES-256-GCM file for a host with no OS keyring; the KEK must be readable when setup runs. See [secret backends](secret-backends.md#encrypted-file-encrypted_file). |
| `"plaintext"` | none — plaintext file under `data_dir`. **Dev only.** |

Cloud / external backends require the matching feature at compile time
(`aws-secrets`, `gcp-secrets`, `azure-secrets`, `vault-secrets`,
`k8s-secrets`) — the wizard refuses to proceed with a clear error if the
feature isn't compiled in.

`encrypted_file` needs no feature, except for `source = "tpm"`, which needs a
Linux build with the `tpm` feature. In the setup file its fields sit directly
in `[secrets]`; the generated `config.toml` carries them as a
`[secrets.encrypted_file]` table:

```toml
[secrets]
backend = "encrypted_file"
kek = { source = "systemd_creds", credential = "vta-seed-kek" }
```

A Kubernetes `Secret` backend, for example:

```toml
[secrets]
backend     = "kubernetes"
secret_name = "vta-master-seed"
namespace   = "vta-prod"   # optional; omit to use the pod's ServiceAccount namespace
secret_key  = "seed"       # optional; default "seed"
```

### Messaging

| `kind` | Fields | Use when |
|---|---|---|
| `"skip"` | — | No DIDComm. |
| `"existing"` | `did` | You already have a mediator DID. |
| `"create_mediator"` | `url`, `context` (default `"mediator"`) | Mint a new mediator using the built-in `didcomm-mediator` template. |

### VTA DID

| `kind` | Fields | Use when |
|---|---|---|
| `"skip"` | — | No VTA DID — the VTA has no signing identity. **The daemon refuses to boot in this state** (see note below). |
| `"existing"` | `did` | You already have a VTA DID. |
| `"create_webvh"` | `url`, `key_assurance_level` (default `1`), `portable` (default `true`, level 1 only), `pre_rotation_count` (default `1`) | Mint a new did:webvh in "simple mode". |
| `"create_webs"` | `server_did`, `domain`, `path` (optional), `server_id` (default `vta-host`) | Mint a new **did:webs** (alpha): a key-role identity on a did-hosting server, published at first boot. Needs `[dids] webs_enabled = true`. |

`create_webs` mints the VTA's did:webs offline and registers the hosting
server it names; nothing is sent until the first boot, which registers the
identifier at its host on its own authority (the key event log is the proof).
That needs the host's operator to allow it on `domain`
(`[[hosting.webs_self_register]]`, under `path` when they list prefixes).
Every node resolves `did:webs` (VTI-KEY-003), so a did:webs VTA reaches any
peer; see [did:webs DIDs](did-webs.md).

`create_webvh` writes the DID's `did.jsonl` to
`<data_dir>/did-logs/<label>-did.jsonl` for re-publishing or audit.

### Key assurance level

A new VTA's own did:webvh is minted at key assurance level 1 by default
(VTI-KEY-196): one key (`#key-0`) signs and updates the log and `#key-1`
agrees keys, the layout every SDK verifies. `portable`,
`pre_rotation_count` and the advanced modes (`did_document_file`,
`did_log_file`, `signing_key_id`, `ka_key_id`) apply to it as they always
have. Level 1 is the default again since 2026-12-17, reversing the level-2
default of 2026-12-16, until peers ship vta-sdk 0.112.0 or later and the VTC
can run against a level-2 VTA.

`key_assurance_level = 2` opts in to the `vta-key-roles` layout (attestation
Ed25519 + ML-DSA-44, operational Ed25519, messaging X25519 — plus ML-KEM-1024
when DIDComm is enabled — and a pre-rotated update key), `keyAssurance`
declared in the document, the did:scid:vh alias, and the services this file
enables (TSP > DIDComm > REST). Choose it only when everything around the VTA
can take it; setup warns, and does not refuse:

- **Peers need vta-sdk 0.112.0 or later** (#3328). The VTA's credentials and
  attestations carry an ML-DSA-44 + Ed25519 proof set (`mldsa44-jcs-2024` +
  `eddsa-jcs-2022`); an older SDK refuses them. The VTA's mediator must run
  such an SDK too.
- **Provisioning needs a super-admin.** The authorization credential in a
  provisioning bundle is signed through the VTA's attestation door
  (`vta/dids/attest`) as the VTA's own identity (VTI-VTA-009), which needs
  `sign-attestation` for that identity. A grant scoped to one context can
  never pass; the integration's setup DID needs the super-admin form,
  `pnm acl create --did <did> --role admin --claim-by 1h`, with no
  `--contexts`.
- **The VTC does not support a level-2 VTA yet.**

A level-2 identity is not portable and commits exactly one successor update
key, and it takes its keys and document from the template, so beside an
explicit `key_assurance_level = 2` setup refuses `portable = true`, a
`pre_rotation_count` other than 1 and every advanced mode, naming both fixes
(remove `key_assurance_level = 2` to keep the setting, or remove the setting
to get level 2). Setup says which level it minted and why.

```toml
[vta_did]
kind                = "create_webvh"
url                 = "https://trust.example.com/dids/vta"
key_assurance_level = 2   # opt in: role-separated keys; peers need vta-sdk 0.112.0+
```

The enclave's first boot (`[tee.kms]` DID autogeneration) mints level 1 by
default too; `[tee.kms] key_assurance_level = 2` opts in there. A level-1
VTA can be raised later with `vta/dids/upgrade/1.3`.

A `did:key` VTA (`create_did_key`) is always level 1: setup refuses
`key_assurance_level`, or any other field, beside `kind = "create_did_key"`
rather than ignore it.

If setup fails after it has minted the VTA's identity (registering it with a
hosting service, or writing the configuration), re-run it with
`data_dir_exists = "delete"`. The fresh run mints a new identifier, and the
path the failed run reserved or registered at the hosting service stays there
until you remove it — the same as for a level-1 identity.
Operators who need advanced DID options (template-from-file, pre-signed
log import, user-specified key IDs) should use interactive setup.

> **Booting without an identity.** A VTA whose `vta_did` (or JWT signing
> key) is unset has no usable signing identity: every authenticated
> endpoint answers `401` even though the port is open. To stop that from
> looking healthy to a liveness probe, `vta` **refuses to start** in this
> state and exits non-zero with a message naming the missing piece. If you
> deliberately want to boot a not-yet-provisioned instance — e.g. to
> inspect it or finish provisioning out-of-band — pass `vta --allow-degraded`,
> which restores the old serve-anyway behaviour. TEE/enclave deployments are
> unaffected: their identity is auto-generated during enclave boot.

## Mnemonic policy

Setup **always generates** a fresh 24-word BIP-39 mnemonic. There is no
way to provide your own at setup time — pasting a mnemonic into a
terminal exposes it to shell history, scrollback, and clipboard, and
that risk isn't worth the convenience.

The seed is not replaced after setup either. `keys rotate-seed` is refused:
after a rotation the VTA cannot open its own store when it starts again. To
replace the keys of a DID, rotate that DID's keys. If an earlier version rotated
the seed of a VTA that has not been stopped since, do not stop it, not even to
upgrade it: export a backup, set up a new VTA, and import the backup there with
`pnm backup import --move`.

If you want a backup of the generated seed, run after the first admin
connects:

```bash
pnm backup export --output vta-backup.vtabak
```

The backup is password-encrypted and contains the seed plus the rest of
the VTA's persistent state.

## CI re-run pattern

For pipelines that re-run setup against a clean state each time:

```toml
config_path      = "/srv/vta/config.toml"
overwrite_config = true        # replace the previous run's config
data_dir         = "/srv/vta/data"
data_dir_exists  = "delete"    # wipe on re-run
admin_did        = "did:key:..."

[secrets]
backend = "aws"
secret_name = "vta/ci/seed"
```

Then in your pipeline:

```bash
vta setup --from setup.toml
vta --config /srv/vta/config.toml &    # ready to serve
```

The seed is generated fresh on each run, so the AWS secret value
changes each time — fine for CI, not what you want in production.

## Mounted data directories

`data_dir` is routinely a Docker volume, a bind mount, or a Kubernetes
PVC — and the container runtime creates that path *before* the container
starts. Setup accounts for this:

- **The existence check is store presence, not directory presence.** An
  empty `/app/vta-data` is a normal first-boot state and is initialized
  into silently. `data_dir_exists` is consulted only when the directory
  actually holds a fjall store.
- **`"delete"` clears the directory's contents, not the directory.**
  `rmdir` on a mount point fails with `EBUSY` on Linux (and a sharing
  violation on Windows) however empty it is, so removing the mount point
  itself is never attempted.
- **Setup refuses to run over an initialized VTA.** If the store already
  carries master seed generation 0, setup stops rather than minting a
  second master seed on top of the first, which would orphan every key
  derived from the original. Choose `"delete"` if you genuinely want to
  start over.

## Fjall memory settings

The on-disk store (fjall) grows three memory-backed pools with the data
set: a block cache for reads, buffered writes across every keyspace the
process opens, and the write-ahead journal it replays at startup. Left
at fjall's own defaults, none of these are aware of a Kubernetes pod's
memory `limits` — a VTA under sustained write load can be OOMKilled by
its own storage layer even though the request path looks fine.

Three optional settings cap them, in a `[fjall]` table in `config.toml`
(a sibling of `[store]`) or, equivalently, as environment variables — the
**same three names for the VTA and the VTC**, since this is a pod-level
setting, not a per-service one:

| Config key            | Env var                      | fjall knob                                         | Default (unset) |
|------------------------|-------------------------------|-----------------------------------------------------|------------------|
| `fjall.block_cache`   | `STORAGE_FJALL_BLOCK_CACHE`  | `Database::builder(..).cache_size(..)`             | 32 MiB           |
| `fjall.write_buffer`  | `STORAGE_FJALL_WRITE_BUFFER` | the store's background flusher (see below)          | 8 MiB            |
| `fjall.max_journal`   | `STORAGE_FJALL_MAX_JOURNAL`  | `Database::builder(..).max_journaling_size(..)`    | 512 MiB          |

Each value is a byte size — a plain integer, or a number with a binary
(`KiB`/`MiB`/`GiB`/`TiB`) or decimal (`KB`/`MB`/`GB`/`TB`/`B`) suffix,
e.g. `"64MiB"`, `"512MB"`, `"1GiB"`. All three are optional; leaving them
unset keeps today's behaviour unchanged, byte for byte. An env var
overrides whatever the config file set. An invalid, zero, or absurdly
small value — fjall itself refuses a write buffer under 1 MiB or a
journal under 64 MiB — fails startup with an error naming the setting;
nothing is ever silently clamped or ignored. The effective values are
logged once when the store opens.

```toml
[store]
data_dir = "/srv/vta/data"

[fjall]
block_cache  = "64MiB"
write_buffer = "32MiB"
max_journal  = "128MiB"
```

**Sizing against the pod's memory limit.** fjall 3.1 does not enforce a
write-buffer limit itself, so the store runs a background flusher that seals
every keyspace's memtable once unflushed writes pass `write_buffer` (8 MiB
when unset), checked every 5 seconds. Writes in memory therefore stay near
`write_buffer`; the journal (`max_journal`) is on disk, not in memory. Budget
roughly `block_cache + write_buffer` for the store, plus headroom for a burst
between two flusher checks and for the rest of the process (connections,
in-flight requests, the DID cache) — a common starting point is to keep the
store's share at 40–60% of the container's memory `limit`.

**What the flusher logs.** Two lines help when a volume fills or memory
climbs. At start and every hour, `store disk use by keyspace` names each
keyspace with fjall's numeric id (the number in fjall's own log lines and in
`keyspaces/<id>/` on disk), its disk use and table count, largest first, plus
the journal's size and file count. And if unflushed writes stay at or over
`write_buffer` for a minute, `flusher: flushes are not finishing` is logged at
`error` with the queued flushes and journal files (and a `warn` when they
finish again): the backlog is then held in memory and in the journal, which
grows on disk, usually because the disk has stalled or a failed flush has
poisoned the store (see [Health probes](../04-reference/health-probes.md)).

**What a restart costs.** On startup fjall replays the journal, but since
3.1.13 (fjall-rs/fjall#332) only the writes no keyspace had flushed yet: the
writes it had already flushed are skipped. A clean shutdown, or one after the
flusher has run, replays nothing; a kill (an OOM kill included) replays the
unflushed tail, which the flusher keeps near `write_buffer`, and the flusher
writes it to disk as soon as the store opens. Measured on fjall 3.1.13 with
`block_cache = "8MiB"`, `write_buffer = "16MiB"`, `max_journal = "64MiB"` and
the flusher's rule, killing the process after 20, 60 and 100 MB of writes
put 5.3, 15.8 and 9.4 MB back in memory on reopen (peak RSS of the reopen
8.7–19.7 MB), the same on a second reopen without a flush in between, so
repeated kills do not grow it; flushing before a clean close put 0 bytes back
(#1777). Before 3.1.13 a restart replayed the whole active journal, flushed
writes included, up to ~64 MiB whatever the settings said, which is why this
page used to ask for 256 MiB. That floor is gone: with small settings like
the ones above, **128 MiB** is a reasonable minimum for a VTA or VTC, with
most of it left for the process rather than the store. Check the service's
own resident memory under your load before going lower.

## Validation and errors

The wizard validates the file in two phases:

1. **TOML parse + schema** — happens at deserialization. Unknown fields,
   missing required fields, wrong types, and unknown enum variants all
   fail here with serde-quality messages.
2. **Cross-field rules** — happens before any state is mutated. All
   errors are collected and reported in a single message:

```
Setup failed: setup file has 2 validation error(s):
  - messaging.kind = "create_mediator" requires services.didcomm = true
  - admin_did = "not-a-did" must be a DID (starts with `did:`)
```

If validation passes, the wizard makes incremental changes (open store,
write seed, mint DIDs, seal). A failure mid-flight leaves whatever was
written on disk; the safest recovery is to delete `config_path` and
`data_dir` and re-run.

## What you get afterwards

```bash
# Inspect what was written
vta --config /srv/vta/config.toml config show

# Confirm the admin row landed
vta --config /srv/vta/config.toml acl list

# Start serving
vta --config /srv/vta/config.toml
```

If you set `admin_did`, the VTA is sealed and ready for production
management via the authenticated REST API or DIDComm. If you didn't,
follow the
[interactive admin-grant flow in `cold-start.md`](cold-start.md)
(`pnm setup` → `vta import-did` → start VTA → first authenticated
command auto-rotates).

## Non-interactive `pnm setup` (deferred-VTA-DID)

For automated VTA hosting — e.g. a Terraform module that needs the PNM
admin DID *before* the VTA is running — `pnm setup` has a two-phase
non-interactive mode that pairs naturally with `admin_did` in the
`vta setup --from` file above.

**Phase 1** mints the ephemeral admin `did:key` and parks it in the OS
keyring. Pass the slug-producing `--name`:

```bash
$ pnm setup --name "Trust Prod 1"
{"slug":"trust-prod-1","admin_did":"did:key:z6Mk...","state":"pending"}
```

The JSON line is the only thing on **stdout**; all narration is on
**stderr**, so pipelines can `jq` this directly:

```bash
ADMIN_DID=$(pnm setup --name "Trust Prod 1" | jq -r .admin_did)
```

Feed `$ADMIN_DID` into the VTA's `setup.toml`:

```toml
admin_did   = "${ADMIN_DID}"   # the one we just minted
admin_label = "pnm-bootstrap"
```

Run `vta setup --from setup.toml` on the VTA host, boot the VTA, capture
the VTA's DID (`vta config show`).

**Phase 2** binds the VTA DID and finalizes the PNM session:

```bash
$ pnm setup continue trust-prod-1 --vta-did did:webvh:...
{"slug":"trust-prod-1","admin_did":"did:key:z6Mk...","state":"complete"}
```

The same `did:key` from phase 1 is preserved — don't re-mint. The first
authenticated PNM command rotates to a fresh did:key and drops the
original from the ACL, same as the classic flow.

### Flags

| Flag | Phase | Effect |
|---|---|---|
| `--name <human-name>` | 1 | Slugified and used as the VTA identifier. Required in non-interactive mode. |
| `--overwrite` | 1 | Replace an *existing pending* setup for the same slug. Never overwrites a complete VTA — use `pnm vta delete <slug>` first (`pnm vta delete` confirms interactively; pass `--yes` in a script). It deletes only the local connection and credential — the VTA's ACL entry for that credential stays until `pnm acl delete <did>`. |
| `--vta-did <did:...>` | 2 | Non-interactive VTA DID. Omit for the interactive prompt. |

### Exit codes

- `0` — success. JSON written to stdout.
- `2` — input or state error. Targeted message on stderr (e.g.
  "pending setup already exists for slug 'X', pass `--overwrite`" or
  "'X' is already set up, use `pnm vta delete X` to start over").

### Idempotency notes

- Multiple concurrent pending VTAs are supported (distinct slugs).
- Phase 2 is idempotent only up to the `bind_vta_did` call: once the
  VTA DID is bound, re-running `pnm setup continue` errors with
  "already set up". To change the VTA DID, remove and redo.
- A keyring entry without a matching config entry (or vice versa) is
  treated as orphaned and falls through to the generic
  "not-configured" error path; re-run `pnm setup --name … --overwrite`
  to reset.

### Hardened configuration

Enables **storage encryption** (all fjall keyspaces AES-256-GCM encrypted,
identical VAE1 format to TEE) and **managed JWT key material** (a random key
generated at first boot and stored in the encrypted `KEYS` keyspace at
`hardened:jwt_key` — never written to `config.toml`). **Always on**: a VTA's
store is always encrypted. `enabled` defaults to `true`. `enabled = false` is
refused at setup. In an existing VTA's `config.toml` it is a
[retired setting](retired-settings.md#hardened-enabled--false): ignored,
commented out by the VTA where it can write the file, and never a way to turn
encryption off.

The JWT key gets no special-case crypto: it is a `VAE1` row like every other
secret this VTA stores. That is one encryption layer instead of two, and it is
also slightly stronger — `VAE1` binds each value to its `(keyspace, key)`
location via AEAD associated data, whereas the bespoke seal it replaced carried
no associated data, so a copied ciphertext would still have opened. The separate
SHA-256 fingerprint row that partially covered that gap is gone.

A VTA still on the old layout moves across automatically on its next boot: the
sealed row is opened, rewritten into `KEYS`, and the two legacy rows removed.
**The key itself is carried over unchanged, so live sessions survive.**

This is the non-TEE equivalent of TEE layer 3 (encrypted storage). The trust anchor shifts from the Nitro Enclave / KMS to the configured `[secrets]` backend — pick a production-grade one.

| Field | Default | Description |
|---|---|---|
| `enabled` | `true` | Always `true`; `false` is retired and ignored ([retired settings](retired-settings.md)). All fjall keyspaces are encrypted with AES-256-GCM, and their keys hidden. JWT signing key is randomly generated and stored encrypted in the `KEYS` keyspace — absent from `config.toml`. |
| `storage_key_salt` | random per-VTA (generated by `vta setup`) | HKDF salt for the storage-encryption key. **Treat it as permanent** — changing it after first boot makes all encrypted data unreadable. Omitted from an existing `config.toml`, it falls back to the legacy constant `"vta-storage-v1"` so already-written stores keep working. |

Requires a real `[secrets]` backend (OS keyring, AWS SM, GCP SM, …). Two
backends defeat the feature entirely, and both are refused at setup and at
every boot:

- the **`plaintext` seed file** fallback, and
- **`[secrets] seed`** (the config-seed backend), which inlines the hex master
  seed in `config.toml` itself.

In either case anyone who can read that one file re-derives the
storage-encryption key **and** the JWT signing key — enough to decrypt the whole
store and forge any token. That is the exact capability hardened configuration
exists to remove, so at-rest encryption provides no protection in these two
configurations.

Setup refuses both. A VTA **upgraded** over one of them has its seed moved
automatically on its first boot, to the first protected backend that is
present and unlocks without a person:

1. an `encrypted_file` sealed to the **TPM 2.0** (the `tpm` feature, Linux,
   `/dev/tpmrm0` present);
2. an `encrypted_file` keyed by the **systemd credential** `vta-seed-kek`, when
   the unit delivers one (`LoadCredentialEncrypted=vta-seed-kek:…`);
3. the **platform keyring**, when it accepts a write without a login prompt.

The move is crash-safe: the seed is written to the new backend, read back and
compared; `config.toml` is then rewritten atomically to name it (the old file
kept as `config.toml.bak`, unless it held the seed itself); only then is the
plaintext seed file overwritten and deleted. A process killed at any step boots
from the old backend or the new one, and a plaintext file left by an
interrupted move is removed on the next boot once the new backend is shown to
hold the same seed. A backend that already holds a *different* seed is never
overwritten. The boot logs a `SECURITY: moved the master seed` line.

Where none of these is available — typically a container with no TPM and no
systemd — the VTA refuses to start and names the backends to configure (for a
container, a cloud secret manager or Kubernetes).
`VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1` keeps a development VTA on its
cleartext seed, with a `SECURITY:` warning at every boot.

#### Upgrading a VTA that already has plaintext data

Supported, and handled for you. The first boot of this version on a VTA that
was set up with `enabled = false` (or with no `[hardened]` table) converts the existing plaintext rows to the encrypted format before anything
reads them, logging a `store: converted this VTA's store to hidden keys` warning
with the row count. An `enabled = false` line left in `config.toml` no longer
stops the boot: see [Retired configuration settings](retired-settings.md). The pass is idempotent and crash-safe — later boots do one
prefix scan per keyspace and no writes, and an interrupted run is completed by
the next boot.

This has to be automatic rather than advisory: the store's decrypt path is
deliberately fail-closed with no plaintext fallback, so a VTA started against an
unconverted store would fail to read every pre-existing row — including its own
ACL entries, locking you out.

**Take a backup before upgrading**: a volume snapshot, or `pnm backup export`
against the still-unhardened, running VTA as a super-admin (there is no
offline `vta backup` command). The VTA does not copy the store itself, because
a plaintext copy would defeat the encryption. The
conversion rewrites every row in place, and the salt plus the seed are jointly
required to read the result afterwards.

```toml
[hardened]
enabled          = true
storage_key_salt = "my-unique-per-vta-salt"   # permanent — never change after first boot
```

To rotate the JWT signing key (invalidates all existing sessions):

```bash
# Stop the daemon, then:
vta --config /path/to/config.toml hardened rotate-jwt
# Restart the daemon — a new key is generated on first boot.
```

`rotate-jwt` needs the storage key (the row is encrypted), so it reads the seed
from the `[secrets]` backend. A wrong `storage_key_salt` or an unreachable
backend therefore fails here with a clear cause, rather than at the next daemon
start.

See [Secret-storage backends](secret-backends.md) for backend selection guidance, 
and [Security model](../01-concepts/security-model.md#layer-3-encrypted-storage) for where this fits in the defense-in-depth layers.

> The `vta-enclave` binary derives its storage-encryption key and JWT signing key
> from the TEE KMS bootstrap — the hardened configuration code path is never
> reached. The enclave ignores the table.

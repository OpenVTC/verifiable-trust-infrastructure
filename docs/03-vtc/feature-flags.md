# VTC feature flags

Cargo feature reference for the `vtc-service` crate. Mirror of
[`02-vta/feature-flags.md`](../02-vta/feature-flags.md) for the VTA
side.

## Quick reference

| Feature | Default | Purpose | Pulls in |
|---|---|---|---|
| `setup` | ✓ | Interactive setup wizard + `did:webvh` template plumbing | `dialoguer` |
| `keyring` | ✓ | OS keyring secret backend | `keyring-core`, `vta-sdk/keyring` |
| `website` | ✓ | Public community website handler + default landing page + bundle deploy | `mime_guess`, `unicode-normalization`, `tar`, `flate2`, `include_dir` |
| `admin-ui` | ✓ | Embedded admin SPA (requires `website` for `include_dir`) | `website` |
| `tsp` | ✓ | Trust Spanning Protocol transport | `vta-sdk/tsp`, `affinidi-tdk/tsp`, `vti-common/tsp` |
| `jemalloc` | ✓ | jemalloc as the allocator of the `vtc` binary | `tikv-jemallocator` |
| `config-secret` | – | Store the master secret inline in `config.toml` (dev only) | – |
| `aws-secrets` | – | AWS Secrets Manager secret backend | `aws-sdk-secretsmanager`, `aws-config` |
| `gcp-secrets` | – | GCP Secret Manager secret backend | `google-cloud-secretmanager-v1`, `google-cloud-auth`, `bytes` |
| `azure-secrets` | – | Azure Key Vault secret backend | `azure_security_keyvault_secrets`, `azure_identity` |
| `vault-secrets` | – | HashiCorp Vault (KV v2; kubernetes/token/approle auth). Configure via the `[secrets]` table (`vault_addr`, …) — no setup-wizard picker | *(shared via `vti-secrets`)* |
| `k8s-secrets` | – | Kubernetes `Secret` secret backend (in-cluster SA or kubeconfig) | `kube`, `k8s-openapi` |
| `vetting-pcs` | – | Hidden vetting (the community half of the PCS engine) | `vti-vetting-pcs`, `predicate-credential-system` (arkworks) |
| `voting` | – | Community elections, `vtc/elections/*` ([elections.md](elections.md)) | `vetting-pcs`, `vti-voting` |

## Deployment profiles

### Standard self-hosted

`cargo build --release --locked --package vtc-service`

Default features. Operator manages a local OS-keyring-backed master
secret. Public website + admin UX are baked in.

### API-only (no public website)

`cargo build --release --locked --package vtc-service --no-default-features --features setup,keyring`

Removes the public website surface (404 on `/`) and the admin UX
(404 on `/admin/*`). Useful when the community fronts its public
identity through a separate static host + CDN and only exposes
`/v1/*` from the VTC.

`--no-default-features` also leaves out `tsp` and `jemalloc`. A VTC
whose DID document lists a TSP service refuses to start without `tsp`:
use `--features setup,keyring,tsp` for it.

### Cloud-secret-managed

`cargo build --release --locked --package vtc-service --features aws-secrets`
(or `gcp-secrets` / `azure-secrets`)

Use a cloud secret manager instead of the OS keyring. See the
[VTA secret backends doc](../02-vta/secret-backends.md) for the
backend selection logic — it applies identically to the VTC.

### In-cluster Kubernetes `Secret`

`cargo build --release --locked --package vtc-service --features k8s-secrets`

Store the VTC key bundle in a native Kubernetes `Secret` instead of
a cloud secret manager — no extra infrastructure beyond a `Secret` +
RBAC. Configured via the `[secrets]` `k8s_secret_name` /
`k8s_namespace` / `k8s_secret_key` keys (or the matching
`VTC_SECRETS_K8S_*` env vars). The mechanics mirror the VTA's
Kubernetes backend — see the
[VTA secret backends doc](../02-vta/secret-backends.md#kubernetes-secret)
(substitute `VTC_` for `VTA_` env-var prefixes and `secret` for the
default data key).

## Dependency graph

```mermaid
graph TB
    setup --> dialoguer
    keyring --> keyring-core
    keyring --> sdk-keyring[vta-sdk/keyring]
    website --> mime[mime_guess]
    website --> nfc[unicode-normalization]
    website --> tar
    website --> flate2
    website --> incdir[include_dir]
    adminui[admin-ui] --> website
    aws[aws-secrets] --> awssm[aws-sdk-secretsmanager]
    aws --> awsconfig[aws-config]
    gcp[gcp-secrets] --> gcpsm[google-cloud-secretmanager-v1]
    azure[azure-secrets] --> azurekv[azure_security_keyvault_secrets]
    k8s[k8s-secrets] --> kube
    k8s --> k8sopenapi[k8s-openapi]

    classDef on fill:#e8f5e9,stroke:#3e8e41,color:#1b3a1f
    classDef off fill:#fff3e0,stroke:#c77a00,color:#5a3b00
    class setup,keyring,website,adminui on
    class aws,gcp,azure,k8s,config-secret off
```

Default-on features are green; opt-in features are amber.

## Feature interactions

- `admin-ui` requires `website` — the `include_dir` dep is pulled
  via `website`, and the admin sub-router lives in the same
  middleware stack as the public website.
- `setup` is required for the `vtc setup` wizard; without it, the
  daemon expects a pre-populated config + secret store on first
  boot. `--no-default-features` alone builds such a daemon. It has no
  compiled-in default for its secret, so `[secrets] backend` has to
  name one: `encrypted-file`, or `plaintext` for development. Without
  it, the daemon refuses to start and says so.
- Exactly **one** secret backend should be enabled at a time. The
  runtime picks by which selector field is set, in priority order:
  `aws-secrets` > `gcp-secrets` > `azure-secrets` > `vault-secrets` >
  `k8s-secrets` > `config-secret` > `keyring` (default). A selector
  set for a backend that wasn't compiled in is a hard error, not a
  silent fall-through. When in doubt, build with explicit
  `--no-default-features --features <one-backend>,setup` (and `tsp`,
  as above).

## See also

- [VTA feature flags](../02-vta/feature-flags.md) — full backend
  selection logic.
- [VTA secret backends](../02-vta/secret-backends.md) — runtime
  config for cloud secret managers.

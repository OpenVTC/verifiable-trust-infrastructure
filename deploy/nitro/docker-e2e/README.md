# The Nitro enclave image in plain Docker

A CI check that boots the image `Dockerfile.nitro` builds, unmodified apart from a shim and a
test config, as an ordinary container: no Nitro hardware, no QEMU, no `--privileged`. The
enclave's own entrypoint, socat bridges and `vta-enclave` run as built, and `enclave-proxy` from
the same commit runs as the parent. KMS answers only an attested `Recipient`.

```
┌ enclave (Dockerfile.nitro image) ────┐       ┌ parent ──────────────┐
│ entrypoint → socat → vta-enclave     │─vsock▶│ enclave-proxy        │──▶ 127.0.0.1:18443
│ LD_PRELOAD=libnitroshim.so (musl)    │ (TCP) │ shim (glibc)         │◀── tls (did:webvh host) ◀── pnm
│ /dev/nsm = /dev/null                 │       └──────────────────────┘
└─────┬──────────────┬─────────────────┘
   NSM ioctl     AWS SDK (endpoint env)         network `enclave` is internal:
      ▼              ▼                          no route out but the parent
   nsm (emulator)  kms (fake) · ddb (DynamoDB Local)
```

| Piece | Job |
|---|---|
| `shim/nitroshim.c` | `AF_VSOCK` ↔ `AF_INET` (CID → host via `NITROSHIM_CID_MAP`) and the NSM ioctl → `NITROSHIM_NSM_ADDR`. Built for musl (`enclave.Dockerfile`) and glibc (`parent.Dockerfile`) |
| `fakes/nsm.py` | Attestation documents: `$PCR0`, the caller's `user_data`/`nonce`/`public_key`, the time, ES384 under a P-384 root minted at start |
| `fakes/kms.py` | `GenerateDataKey`/`Decrypt`: requires `Recipient`, verifies the document under the emulator's root and its PCR0 (`$PCR0` unless `EXPECTED_PCR0`), answers only with `CiphertextForRecipient` (CMS, RSA-OAEP-SHA256 + AES-256-CBC) |
| `fakes/tls.py` | TLS in front of the parent for the VTA's `did:webvh` host, as a load balancer would be |
| `pnm/` | TEST ONLY: `pnm` from this commit with `nitro-test-root.patch`, so `NITRO_TEST_ROOT_SHA256` replaces the AWS Nitro root; the wrapper sets it from the emulator's `root.pem` |
| `run.sh` | The check: claim DID, baked config, first boot, attested admin claim (`pnm bootstrap connect --expect-pcr0`), restart with admin still valid, and a wrong PCR0 policy |

## Run

```bash
docker build -f Dockerfile.nitro -t vta-nitro:ci .   # from the repository root
deploy/nitro/docker-e2e/run.sh
```

`ENCLAVE_IMAGE` names another image. The rendered config and the logs go to `OUT_DIR` (default
a new temporary directory), outside the repository.

CI runs it after the nitro image build in the `image` job of `.github/workflows/docker.yml`, on
release PRs and on a manual dispatch only: main's Release PR (`release-plz-*`), a named
release's PR (`release-prep/*`), or `gh workflow run docker.yml --ref <branch>`. The boot adds
about 40 minutes to the leg, and the image ships only from a release. On every other pull
request the nitro image is built but not booted; on a failure, the logs are the job's
`nitro-docker-e2e-logs` artifact.

First boot logs `KMS GenerateDataKey succeeded with Nitro attestation` and `external anchor
counter initialized`; a later boot on the same volumes logs `KMS Decrypt succeeded with Nitro
attestation`. With a wrong `EXPECTED_PCR0`, KMS answers `AccessDeniedException` and the VTA
refuses to start, keeping its identity.

## How it works

- Default seccomp refuses `AF_VSOCK`; converting the socket to `AF_INET` and translating
  `sockaddr_vm` in `connect`/`bind`/`accept4`/`getpeername`/`getsockname` is enough for socat,
  tokio-vsock and the proxy.
- `/dev/null` mounted at `/dev/nsm` passes every existence check, so the VTA takes its Nitro
  paths: clock sync from the attestation timestamp, attested KMS with no fallback, TEE
  `required`. The emulator shares the host's clock, so the boot measurement is already in sync;
  the container may not adjust the clock, and the VTA logs that once and carries on.
- The AWS SDK honours `AWS_ENDPOINT_URL_KMS`, `AWS_ENDPOINT_URL_DYNAMODB` and static credentials.
  DynamoDB Local rejects non-alphanumeric access key IDs.
- Nothing on the enclave's boot path checks its own attestation against the AWS root; only KMS
  (here, the fake) verifies the document.

## Limits

- PCR0 is the SHA-384 of the image ID, not a measurement: there is no EIF here. PCR1, PCR2 and
  PCR8 are zero.
- The NSM emulator and KMS fake share one reading of the document and CMS formats. The VTA
  accepting the envelope is evidence for the CMS side, and pnm's verifier (patched root, real
  chain walk and COSE check) for the document side.
- No mediator and no DID resolver sidecar: the VTA logs websocket errors on the resolver bridge.
  The IMDS bridge's bind on `169.254.169.254` fails (no `NET_ADMIN`); credentials come from the
  environment.
- The enclave shares the host kernel and has the parent, fakes and DynamoDB on its network;
  isolation is Docker's, not a Nitro hypervisor's.
- The admin claim needs the patched `pnm`, because released `pnm` trusts only the AWS Nitro root.
  When the patch stops applying, the pnm build fails, so fix the patch.

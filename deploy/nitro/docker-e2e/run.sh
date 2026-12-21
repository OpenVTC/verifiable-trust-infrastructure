#!/usr/bin/env bash
# Boot the Nitro enclave image in plain Docker against an NSM emulator and an attested KMS fake:
# /health on first boot (attested GenerateDataKey), an attested admin claim with a test-patched
# pnm, admin access after a restart (attested Decrypt), and a KMS that refuses a wrong PCR0 keeps
# the VTA down.
#   run.sh
# Env: ENCLAVE_IMAGE (default vta-nitro:ci, Dockerfile.nitro with BAKE_CONFIG=true),
#      OUT_DIR (rendered config and logs; default a new temporary directory). It stays outside
#      the repository: a file in it would change pnm's build context and recreate its container,
#      losing the claim key.
set -euo pipefail
cd "$(dirname "$0")"

export ENCLAVE_IMAGE="${ENCLAVE_IMAGE:-vta-nitro:ci}"
export OUT_DIR="${OUT_DIR:-$(mktemp -d)}"
HEALTH=http://127.0.0.1:18443/health
HOST=vta.nitro-docker-e2e.test
KEY_ARN=arn:aws:kms:us-east-1:111122223333:key/00000000-0000-4000-8000-000000000000
mkdir -p "$OUT_DIR"

step() { echo "== $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
pnm() { docker compose exec -T pnm pnm "$@"; }

wait_health() {
  for ((i = 0; i < 90; i++)); do curl -fsS -m2 "$HEALTH" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

# Occurrences of `$1` in the enclave log the parent forwards (counts, not --since: no clock to trust).
seen() { docker compose logs --no-color parent | grep -c "$1" || true; }
GDK="KMS GenerateDataKey succeeded with Nitro attestation"
DEC="KMS Decrypt succeeded with Nitro attestation"
# Wait (log forwarding is asynchronous) until `$1` has been seen at least `$2` times.
seen_ge() { for ((i = 0; i < 20; i++)); do (($(seen "$1") >= $2)) && return 0; sleep 1; done; return 1; }

collect() {
  docker compose logs --no-color >"$OUT_DIR/compose.log" 2>&1 || true
  docker compose down -v >/dev/null 2>&1 || true
  echo "logs: $OUT_DIR/compose.log"
}

# No EIF here, so nothing measures the image: PCR0 stands in as the SHA-384 of its image ID.
PCR0=$(docker image inspect -f '{{.Id}}' "$ENCLAVE_IMAGE" | openssl dgst -sha384 -r | cut -d' ' -f1)
[[ "$PCR0" =~ ^[0-9a-f]{96}$ ]] || fail "no PCR0 for $ENCLAVE_IMAGE"
export PCR0

trap collect EXIT
docker compose down -v >/dev/null 2>&1 || true

step "claim DID (pnm from this commit, test root patched in)"
docker compose build -q pnm
docker compose up -d pnm
CLAIM_DID=$(pnm bootstrap claim-did create)
[[ "$CLAIM_DID" =~ ^did:key:z[1-9A-HJ-NP-Za-km-z]+$ ]] || fail "not a did:key: $CLAIM_DID"

# The baked config, as a self-host operator writes it: REST only, no mediator.
cat >"$OUT_DIR/config.toml" <<EOF
vta_name = "nitro-docker-e2e"
public_url = "https://$HOST"
resolver_url = "ws://127.0.0.1:4445/did/v1/ws"

[tee]
mode = "required"
bootstrap_claim_did = "$CLAIM_DID"

[tee.kms]
region = "us-east-1"
key_arn = "$KEY_ARN"
vta_did_template = "did:webvh:{SCID}:$HOST"
allow_anchor_init = true

[tee.kms.anchor]
table_name = "vta-anchor"

[server]
host = "127.0.0.1"
port = 8100
trust_xff_cidrs = ["127.0.0.1/32", "0.0.0.3/32"]

[log]
level = "info"
format = "json"

[store]
data_dir = "/var/lib/vta/data"
EOF

step "first boot (PCR0 ${PCR0:0:16}…)"
docker compose build -q
docker compose up -d
wait_health || fail "no /health on first boot"
seen_ge "$GDK" 1 || fail "first boot did not use attested GenerateDataKey"

step "attested admin claim"
pnm bootstrap connect --vta-url "https://$HOST" --slug e2e --claim-did "$CLAIM_DID" \
  --expect-pcr0 "$PCR0" || fail "pnm bootstrap connect"
pnm --vta e2e acl list || fail "admin cannot list ACLs"

step "restart"
docker compose restart
wait_health || fail "no /health after restart"
seen_ge "$DEC" 1 || fail "restart did not use attested Decrypt"
[[ $(seen "$GDK") == 1 ]] || fail "restart generated a new data key"
pnm --vta e2e acl list || fail "admin lost after restart"

step "wrong PCR0 policy"
EXPECTED_PCR0=$(printf '0%.0s' {1..96}) docker compose up -d kms --wait
docker compose restart enclave
for ((i = 0; i < 30; i++)); do
  docker compose logs --no-color kms | grep -q "AccessDeniedException: PCR0" && break
  sleep 1
done
docker compose logs --no-color kms | grep -q "AccessDeniedException: PCR0" || fail "KMS did not refuse the wrong PCR0"
sleep 5
! curl -fsS -m2 "$HEALTH" >/dev/null 2>&1 || fail "VTA served /health although KMS refused it"

step "PASS"

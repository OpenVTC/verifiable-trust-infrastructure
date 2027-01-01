#!/bin/bash
# =============================================================================
# VTA Nitro Enclave — Deploy Script (runs on parent EC2 instance)
# =============================================================================
#
# Takes a bundle produced by build-vta.sh (EIF + finalized config.toml +
# PCR values + manifest) and brings it up on the parent EC2 instance:
#
#   1. Prerequisite checks (nitro-cli, ne group, allocator, cargo, IMDS)
#   2. DID resolver sidecar install + start
#   3. Enclave-proxy build + start
#   4. nitro-cli run-enclave
#
# This script does NOT need docker, openssl, or admin AWS credentials.
# The signing key must NOT be present on this host — it lives in CI/KMS.
#
# Usage:
#   ./deploy-enclave.sh --bundle <dir>
#   ./deploy-enclave.sh --eif <path> --config <path> [--pcr0 <hash> --pcr8 <hash>]
#
# If --bundle is provided, the script reads manifest.json for cpu/mem/etc.
# Otherwise pass --cpu and --mem explicitly (or set VTA_ENCLAVE_CPU / VTA_ENCLAVE_MEM).
#
# Environment variables:
#   VTA_BUNDLE_DIR       Bundle location (default: .deploy-nitro)
#   VTA_ENCLAVE_CPU      Enclave CPU count (default: from manifest, else 1)
#   VTA_ENCLAVE_MEM      Enclave memory MiB (default: from manifest, else 512)
#   VTA_RESOLVER_LISTEN  DID resolver sidecar bind address (default: 127.0.0.1:8080)
#   VTA_RUNTIME_DIR      Pidfiles/logs directory (default: bundle dir)
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# shellcheck source=deploy-common.sh
source "$SCRIPT_DIR/deploy-common.sh"

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
INTERACTIVE=true
BUNDLE_DIR="${VTA_BUNDLE_DIR:-}"
EIF_PATH=""
CONFIG_PATH=""
CONFIG_ENVELOPE_PATH="${CONFIG_ENVELOPE_PATH:-}"
PCR0_OVERRIDE=""
PCR8_OVERRIDE=""
CPU_OVERRIDE=""
MEM_OVERRIDE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --non-interactive) INTERACTIVE=false; shift ;;
        --bundle)          BUNDLE_DIR="$2"; shift 2 ;;
        --eif)             EIF_PATH="$2"; shift 2 ;;
        --config)          CONFIG_PATH="$2"; shift 2 ;;
        --config-envelope) CONFIG_ENVELOPE_PATH="$2"; shift 2 ;;
        --pcr0)            PCR0_OVERRIDE="$2"; shift 2 ;;
        --pcr8)            PCR8_OVERRIDE="$2"; shift 2 ;;
        --cpu)             CPU_OVERRIDE="$2"; shift 2 ;;
        --mem)             MEM_OVERRIDE="$2"; shift 2 ;;
        --help|-h)
            sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) err "Unknown argument: $1"; exit 1 ;;
    esac
done

# Default bundle dir if nothing supplied
if [ -z "$BUNDLE_DIR" ] && [ -z "$EIF_PATH" ]; then
    BUNDLE_DIR="$REPO_ROOT/.deploy-nitro"
fi

# Resolve EIF/config from bundle if not overridden
if [ -n "$BUNDLE_DIR" ]; then
    [ -z "$EIF_PATH" ]    && EIF_PATH="$BUNDLE_DIR/vta.eif"
    [ -z "$CONFIG_PATH" ] && CONFIG_PATH="$BUNDLE_DIR/config.toml"
    # Fleet (un-baked) EIF: the enclave fetches a typed, allowlisted tenant
    # overlay from the parent over vsock:5800 and applies it onto its baked
    # fleet-policy base. Serve the rendered per-tenant overlay when present;
    # fall back to the legacy filename for older bundles.
    if [ -z "${CONFIG_ENVELOPE_PATH:-}" ]; then
        if [ -f "$BUNDLE_DIR/tenant-overlay.json" ]; then
            CONFIG_ENVELOPE_PATH="$BUNDLE_DIR/tenant-overlay.json"
        else
            CONFIG_ENVELOPE_PATH="$BUNDLE_DIR/config-envelope.json"
        fi
    fi
fi

RUNTIME_DIR="${VTA_RUNTIME_DIR:-${BUNDLE_DIR:-$REPO_ROOT/.deploy-nitro}}"
mkdir -p "$RUNTIME_DIR"

# =============================================================================
# Step 1: Prerequisites
# =============================================================================
step 1 "Checking deploy-host prerequisites"

MISSING=()
check_cmd nitro-cli || MISSING+=("nitro-cli")
check_cmd cargo     || MISSING+=("cargo")
check_cmd jq        || MISSING+=("jq")

if [ -d /sys/module/nitro_enclaves ]; then
    ok "nitro_enclaves kernel module loaded"
else
    err "nitro_enclaves kernel module NOT loaded — enclave support not enabled"
    err "Stop the instance, modify-instance-attribute --enclave-options Enabled=true, then start."
    MISSING+=("nitro_enclaves kernel module")
fi

check_group "ne" "Run: sudo usermod -aG ne $(id -un)" || MISSING+=("ne group membership")

# Allocator resource check
ALLOCATOR_YAML="/etc/nitro_enclaves/allocator.yaml"
REQ_CPU="${CPU_OVERRIDE:-${VTA_ENCLAVE_CPU:-1}}"
REQ_MEM="${MEM_OVERRIDE:-${VTA_ENCLAVE_MEM:-512}}"

if [ -f "$ALLOCATOR_YAML" ]; then
    ALLOC_CPU=$(grep -E '^\s*cpu_count\s*:' "$ALLOCATOR_YAML" | awk '{print $2}')
    ALLOC_MEM=$(grep -E '^\s*memory_mib\s*:' "$ALLOCATOR_YAML" | awk '{print $2}')
    ALLOC_CPU="${ALLOC_CPU:-0}"
    ALLOC_MEM="${ALLOC_MEM:-0}"

    if [ "$ALLOC_CPU" -ge "$REQ_CPU" ] 2>/dev/null; then
        ok "Allocator: ${ALLOC_CPU} CPUs reserved (need ${REQ_CPU})"
    else
        err "Allocator has ${ALLOC_CPU} CPUs but ${REQ_CPU} required"
        err "Edit $ALLOCATOR_YAML (cpu_count: $REQ_CPU) and restart nitro-enclaves-allocator."
        MISSING+=("allocator CPU")
    fi
    if [ "$ALLOC_MEM" -ge "$REQ_MEM" ] 2>/dev/null; then
        ok "Allocator: ${ALLOC_MEM} MiB reserved (need ${REQ_MEM})"
    else
        err "Allocator has ${ALLOC_MEM} MiB but ${REQ_MEM} required"
        err "Edit $ALLOCATOR_YAML (memory_mib: $REQ_MEM) and restart nitro-enclaves-allocator."
        MISSING+=("allocator memory")
    fi
else
    warn "$ALLOCATOR_YAML not found — cannot verify enclave resource allocation"
fi

# IMDS hop limit needs to be 2 so the enclave can reach IMDS through the
# vsock proxy. We can't verify the setting without admin creds, so just
# remind the operator.
warn "IMDS hop limit must be 2. Verify with:"
warn "  aws ec2 describe-instances --instance-ids <id> --query \\"
warn "    'Reservations[].Instances[].MetadataOptions.HttpPutResponseHopLimit'"

if [ ${#MISSING[@]} -gt 0 ]; then
    err "Missing requirements: ${MISSING[*]}"
    exit 1
fi

# Validate bundle inputs
if [ ! -f "$EIF_PATH" ]; then
    err "EIF not found: $EIF_PATH"
    err "Supply --eif <path> or --bundle <dir> (containing vta.eif)."
    exit 1
fi
if [ ! -f "$CONFIG_PATH" ]; then
    err "config.toml not found: $CONFIG_PATH"
    err "Supply --config <path> or --bundle <dir> (containing config.toml)."
    exit 1
fi
ok "EIF:    $EIF_PATH"
ok "Config: $CONFIG_PATH"

# --pcr0 / --pcr8: the measurements the caller expects this EIF to have. They
# were parsed and then never read, so a caller who passed them got no check at
# all (found by shellcheck, #2659). Now the EIF's own measurements must match
# before anything is started; a mismatch is the wrong image, or one whose PCR0
# the KMS key policy will not accept.
for expected in "PCR0=$PCR0_OVERRIDE" "PCR8=$PCR8_OVERRIDE"; do
    pcr=${expected%%=*}
    want=${expected#*=}
    [ -n "$want" ] || continue
    got=$(nitro-cli describe-eif --eif-path "$EIF_PATH" | jq -r ".Measurements.$pcr // empty")
    if [ "$got" != "$want" ]; then
        err "$pcr of $EIF_PATH is ${got:-<none>}, expected $want"
        exit 1
    fi
    ok "$pcr matches the expected value"
done

# Read manifest if present
MANIFEST="${BUNDLE_DIR:+$BUNDLE_DIR/manifest.json}"
# Bake mode as recorded by build-vta.sh: "true" (baked/self-host), "false"
# (fleet/un-baked — REQUIRES a runtime overlay), or "" when we cannot determine
# it (no manifest, e.g. a raw --eif/--config deploy or an older bundle).
BAKE_CONFIG_MODE=""
if [ -n "$MANIFEST" ] && [ -f "$MANIFEST" ]; then
    ok "Manifest: $MANIFEST"
    [ -z "$CPU_OVERRIDE" ] && CPU_OVERRIDE=$(jq -r '.enclave_cpu // empty' "$MANIFEST")
    [ -z "$MEM_OVERRIDE" ] && MEM_OVERRIDE=$(jq -r '.enclave_mem_mib // empty' "$MANIFEST")
    BAKE_CONFIG_MODE=$(jq -r '.bake_config | if type=="boolean" then tostring else "" end' "$MANIFEST" 2>/dev/null || echo "")
fi

ENCLAVE_CPU="${CPU_OVERRIDE:-${VTA_ENCLAVE_CPU:-1}}"
ENCLAVE_MEM="${MEM_OVERRIDE:-${VTA_ENCLAVE_MEM:-512}}"

# =============================================================================
# Step 2: DID resolver sidecar
# =============================================================================
step 2 "DID resolver sidecar"

RESOLVER_RUNTIME_DIR="$RUNTIME_DIR/resolver"
RESOLVER_CONF="$RESOLVER_RUNTIME_DIR/conf/cache-conf.toml"
RESOLVER_PID_FILE="$RUNTIME_DIR/resolver.pid"
RESOLVER_LOG="$RUNTIME_DIR/resolver.log"
RESOLVER_LISTEN="${VTA_RESOLVER_LISTEN:-127.0.0.1:8080}"

if ! command -v affinidi-did-resolver-cache-server &>/dev/null; then
    info "Installing affinidi-did-resolver-cache-server from crates.io..."
    info "(first install takes several minutes — compiles from source)"
    # `--locked` takes the crate's own published lockfile. Without it this
    # resolves the newest of every transitive dep at install time, which is
    # how an upstream semver break lands on a box mid-deploy.
    cargo install --locked affinidi-did-resolver-cache-server
    ok "Resolver sidecar installed: $(command -v affinidi-did-resolver-cache-server)"
else
    ok "Resolver sidecar already installed: $(command -v affinidi-did-resolver-cache-server)"
fi

mkdir -p "$RESOLVER_RUNTIME_DIR/conf"
if [ ! -f "$RESOLVER_CONF" ]; then
    info "Writing minimal resolver config to $RESOLVER_CONF"
    cat > "$RESOLVER_CONF" <<TOML
# =============================================================================
# Generated by deploy-enclave.sh on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# =============================================================================

log_level = "info"
listen_address = "\${LISTEN_ADDRESS:${RESOLVER_LISTEN}}"
statistics_interval = "\${STATISTICS_INTERVAL:60}"
enable_http_endpoint = "\${ENABLE_HTTP_ENDPOINT:true}"
enable_websocket_endpoint = "\${ENABLE_WEBSOCKET_ENDPOINT:true}"

[cache]
capacity_count = "\${CACHE_CAPACITY_COUNT:1000}"
expire = "\${EXPIRE:60}"
TOML
    ok "Resolver config written (listen: $RESOLVER_LISTEN)"
else
    ok "Resolver config already present: $RESOLVER_CONF"
fi

if pid_alive "$RESOLVER_PID_FILE"; then
    ok "Resolver sidecar already running (PID $(cat "$RESOLVER_PID_FILE"))"
elif pgrep -f "affinidi-did-resolver-cache-server" >/dev/null 2>&1; then
    EXISTING_PID=$(pgrep -f "affinidi-did-resolver-cache-server" | head -1)
    ok "Resolver sidecar already running outside this script (PID $EXISTING_PID)"
    echo "$EXISTING_PID" > "$RESOLVER_PID_FILE"
else
    info "Starting resolver sidecar from $RESOLVER_RUNTIME_DIR..."
    (
        cd "$RESOLVER_RUNTIME_DIR"
        nohup affinidi-did-resolver-cache-server > "$RESOLVER_LOG" 2>&1 &
        echo $! > "$RESOLVER_PID_FILE"
    )
    sleep 2
    RESOLVER_PID=$(cat "$RESOLVER_PID_FILE")
    if kill -0 "$RESOLVER_PID" 2>/dev/null; then
        ok "Resolver sidecar started (PID $RESOLVER_PID, listen $RESOLVER_LISTEN)"
    else
        err "Resolver sidecar failed to start — check $RESOLVER_LOG"
        exit 1
    fi
fi

# =============================================================================
# Step 3: Parent enclave-proxy
# =============================================================================
step 3 "Parent enclave-proxy"

PROXY_BIN="$SCRIPT_DIR/enclave-proxy/target/release/enclave-proxy"
PROXY_PID_FILE="$RUNTIME_DIR/proxy.pid"
PROXY_LOG="$RUNTIME_DIR/proxy.log"

if [ -f "$PROXY_BIN" ]; then
    ok "Enclave proxy binary found: $PROXY_BIN"
else
    info "Building enclave proxy..."
    (cd "$SCRIPT_DIR/enclave-proxy" && cargo build --release --locked)
    ok "Enclave proxy built"
fi

# Derive the parent proxy's overlay-driven routing (envelope + KMS region +
# mediator) UP FRONT — before the "already running?" check — so a redeploy with a
# different overlay restarts the proxy instead of leaving it on stale routing.
# A fleet (un-baked) EIF bakes only a fleet-policy base and REQUIRES this overlay
# to fill the tenant-scoped fields; warn loudly if it is missing.
PROXY_ENVELOPE_ARGS=()
if [ -f "${CONFIG_ENVELOPE_PATH:-}" ]; then
    ok "Tenant overlay: $CONFIG_ENVELOPE_PATH (served over vsock:5800)"
    PROXY_ENVELOPE_ARGS=(--config-envelope "$CONFIG_ENVELOPE_PATH")

    # Keep the PARENT proxy consistent with the tenant overlay. The enclave
    # derives its KMS egress region from the overlay's key_arn and connects to
    # the overlay's mediator, but the parent's config.toml is only the fleet-base
    # placeholder. The proxy honours AWS_REGION / MEDIATOR_DID env vars with
    # priority over config.toml, so derive them here. This drives ONLY the
    # parent's egress routing/allowlist — it never influences the enclave's baked
    # security policy (that comes from the attested overlay).
    if command -v jq >/dev/null 2>&1; then
        OVERLAY_KEY_ARN="$(jq -r '.overlay.tee_kms.key_arn // empty' "$CONFIG_ENVELOPE_PATH" 2>/dev/null || true)"
        OVERLAY_MEDIATOR_DID="$(jq -r '.overlay.messaging.mediator_did // empty' "$CONFIG_ENVELOPE_PATH" 2>/dev/null || true)"
        if [ -n "$OVERLAY_KEY_ARN" ]; then
            OVERLAY_REGION="$(printf '%s\n' "$OVERLAY_KEY_ARN" | cut -d: -f4)"
            if [ -n "$OVERLAY_REGION" ]; then
                export AWS_REGION="$OVERLAY_REGION"
                ok "Parent proxy KMS region from overlay: $AWS_REGION"
            fi
        fi
        if [ -n "$OVERLAY_MEDIATOR_DID" ]; then
            export MEDIATOR_DID="$OVERLAY_MEDIATOR_DID"
            ok "Parent proxy mediator DID from overlay: $MEDIATOR_DID"
        fi
    else
        warn "jq not found — cannot derive the parent proxy's region/mediator from the overlay."
        warn "Set AWS_REGION and MEDIATOR_DID manually to match the overlay, or the parent may"
        warn "use the fleet-base placeholder region/mediator and block the enclave's egress."
    fi
else
    # No rendered overlay present. What that means depends on the build's bake
    # mode (recorded in the manifest):
    #   - fleet (bake_config=false): the EIF bakes ONLY a placeholder base and
    #     fails closed without the tenant overlay — deploying would start the
    #     proxy/enclave only to have the enclave exhaust its overlay retries and
    #     exit. Terminate now, before touching the proxy or the enclave.
    #   - baked (bake_config=true): the tenant config is in the EIF; no overlay
    #     is expected. Proceed (no vsock:5800 config server needed).
    #   - unknown (no manifest / older bundle): we cannot tell — warn only.
    if [ "$BAKE_CONFIG_MODE" = "false" ]; then
        err "No tenant overlay found, but the manifest says this is a FLEET"
        err "(BAKE_CONFIG=false) build. The enclave bakes only a placeholder base"
        err "and will fail to boot without a rendered overlay — refusing to start"
        err "the proxy/enclave. Render one from the build's tenant-overlay-template.json:"
        err "  deploy/nitro/render-tenant-overlay.sh --key-arn <arn> --mediator-did <did> \\"
        err "    --anchor-table-name <table> --vta-did-template <tmpl> > tenant-overlay.json"
        err "then re-run with --bundle <dir> (containing tenant-overlay.json) or"
        err "--config-envelope <path-to>/tenant-overlay.json."
        exit 1
    elif [ "$BAKE_CONFIG_MODE" = "true" ]; then
        ok "Baked (self-host) build — tenant config is in the EIF; no runtime overlay needed."
    else
        warn "No tenant overlay found, and the bundle's bake mode is unknown"
        warn "(no manifest / older bundle). A fleet (un-baked) EIF will fail to boot"
        warn "without one; a baked EIF is fine. Render one if this is a fleet build:"
        warn "  deploy/nitro/render-tenant-overlay.sh --key-arn <arn> --mediator-did <did> \\"
        warn "    --anchor-table-name <table> --vta-did-template <tmpl> > tenant-overlay.json"
    fi
fi

# Signature of the effective routing. If it changed since the running proxy was
# started, the proxy must be restarted (its process env + egress allowlist are
# fixed at launch; only the served envelope file is reread live).
ROUTING_SIG="$(proxy_routing_signature "${CONFIG_ENVELOPE_PATH:-}" "${AWS_REGION:-}" "${MEDIATOR_DID:-}")"
ROUTING_SIG_FILE="$RUNTIME_DIR/proxy.routing"

PROXY_NEEDS_START=1
# Match on the proxy binary path so a recycled PID (stale pidfile) is treated as
# dead rather than signalled.
if pid_alive "$PROXY_PID_FILE" "$PROXY_BIN"; then
    PREV_SIG="$(cat "$ROUTING_SIG_FILE" 2>/dev/null || true)"
    if [ "$PREV_SIG" = "$ROUTING_SIG" ]; then
        ok "Enclave proxy already running (PID $(cat "$PROXY_PID_FILE")) with matching routing"
        PROXY_NEEDS_START=0
    else
        warn "Tenant overlay routing changed — restarting the enclave proxy"
        warn "  was: ${PREV_SIG:-<none>}"
        warn "  now: $ROUTING_SIG"
        # Wait for the old proxy to actually exit before starting the new one.
        # A fixed sleep is not enough: if the old process still holds
        # vsock:5800, the new proxy's config listener fails to bind, the
        # process stays alive (its other channels bound fine), `kill -0`
        # below reports success — and the only symptom is the enclave
        # exhausting its 30 overlay-fetch attempts and aborting the boot,
        # with nothing on the parent side to say why.
        OLD_PROXY_PID="$(cat "$PROXY_PID_FILE")"
        # The PID file names the restart loop. The proxy under it is noted now:
        # a loop that has to be killed cannot stop it.
        OLD_PROXY_PIDS=("$OLD_PROXY_PID")
        while read -r pid; do
            OLD_PROXY_PIDS+=("$pid")
        done < <(pgrep -P "$OLD_PROXY_PID" || true)
        kill "$OLD_PROXY_PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            any_alive "${OLD_PROXY_PIDS[@]}" || break
            sleep 0.1
        done
        if any_alive "${OLD_PROXY_PIDS[@]}"; then
            warn "Proxy (PID ${OLD_PROXY_PIDS[*]}) did not exit after SIGTERM — sending SIGKILL"
            kill -9 "${OLD_PROXY_PIDS[@]}" 2>/dev/null || true
            for _ in $(seq 1 50); do
                any_alive "${OLD_PROXY_PIDS[@]}" || break
                sleep 0.1
            done
            if any_alive "${OLD_PROXY_PIDS[@]}"; then
                err "Proxy (PID ${OLD_PROXY_PIDS[*]}) is still alive — refusing to start a"
                err "second proxy that would fail to bind the config port."
                exit 1
            fi
        fi
    fi
fi

if [ "$PROXY_NEEDS_START" -eq 1 ]; then
    rm -f "$PROXY_PID_FILE"
    info "Starting enclave proxy in background..."
    # Through the restart loop: the proxy ends itself when its database is
    # poisoned, and nothing else here would start it again. The PID file names
    # the loop, which passes SIGTERM on to the proxy.
    # A first run that fails before the check below is not repeated, so that the
    # check reports it; one that fails later is.
    RESTART_MIN_UPTIME_SECS=2 nohup bash "$SCRIPT_DIR/run-restarting.sh" "$PROXY_BIN" --config "$CONFIG_PATH" --enclave-cid 16 \
        ${PROXY_ENVELOPE_ARGS[@]+"${PROXY_ENVELOPE_ARGS[@]}"} \
        > "$PROXY_LOG" 2>&1 &
    PROXY_PID=$!
    echo "$PROXY_PID" > "$PROXY_PID_FILE"
    printf '%s' "$ROUTING_SIG" > "$ROUTING_SIG_FILE"
    sleep 3
    if kill -0 "$PROXY_PID" 2>/dev/null; then
        ok "Enclave proxy started (PID $PROXY_PID, log: $PROXY_LOG)"
    else
        err "Enclave proxy failed to start — check $PROXY_LOG"
        exit 1
    fi
fi

# =============================================================================
# Step 4: Launch enclave
# =============================================================================
step 4 "Launch enclave"

EXISTING=$(nitro-cli describe-enclaves | jq -r '.[0].EnclaveID // empty')
if [ -n "$EXISTING" ]; then
    if ask_yn "An enclave is already running ($EXISTING). Terminate it?" "Y"; then
        nitro-cli terminate-enclave --enclave-id "$EXISTING" >/dev/null
        ok "Terminated existing enclave"
        sleep 2
    else
        warn "Skipping enclave launch — existing enclave still running"
        SKIP_LAUNCH=true
    fi
fi

if [ "${SKIP_LAUNCH:-false}" != true ]; then
    info "Launching enclave (CPU=$ENCLAVE_CPU, MEM=${ENCLAVE_MEM}MiB)..."
    nitro-cli run-enclave \
        --eif-path "$EIF_PATH" \
        --cpu-count "$ENCLAVE_CPU" \
        --memory "$ENCLAVE_MEM" \
        --enclave-cid 16

    ok "Enclave launched"
    echo ""
    nitro-cli describe-enclaves | jq '.[0] | {EnclaveID, State, EnclaveCID}'
fi

# =============================================================================
# Summary
# =============================================================================
echo ""
echo -e "${BOLD}==============================================================================${NC}"
echo -e "${BOLD}  Deploy Summary${NC}"
echo -e "${BOLD}==============================================================================${NC}"
echo ""
echo "  EIF:      $EIF_PATH"
echo "  Config:   $CONFIG_PATH"
echo "  Enclave:  CPU=$ENCLAVE_CPU, MEM=${ENCLAVE_MEM}MiB, CID=16"
echo ""
echo "  Runtime state:"
echo "    $RESOLVER_PID_FILE / $RESOLVER_LOG"
echo "    $PROXY_PID_FILE / $PROXY_LOG"
echo ""
echo -e "  ${GREEN}Deployment complete.${NC}"
echo ""
echo "  Verify:"
echo "    curl http://localhost:8443/health"
echo ""

#!/usr/bin/env bash
# =============================================================================
# run-restarting.sh — run a program and start it again when it fails.
#
# Usage: run-restarting.sh <program> [args...]
#
# For the enclave-proxy on a parent instance without systemd: it exits with an
# error when its database has to be reopened. Ends when the program exits 0, or
# on SIGTERM / SIGINT, which it passes on to the program.
#
# A first run that fails within RESTART_MIN_UPTIME_SECS (default 5) is not
# repeated: that is a wrong option or configuration, and whoever started this
# has to see it.
#
# RESTART_PAUSE_SECS: pause before a restart (default 10).
# =============================================================================
set -u

PAUSE="${RESTART_PAUSE_SECS:-10}"
MIN_UPTIME="${RESTART_MIN_UPTIME_SECS:-5}"
FIRST=1

stop() {
    # The jobs, not a noted PID: a signal can come before that is noted. Until
    # none is left, because one that has only just been forked can miss it.
    # shellcheck disable=SC2046 # one word per job
    while kill $(jobs -p) 2>/dev/null; do sleep 0.1; done
    exit 143
}
trap stop TERM INT

while true; do
    "$@" &
    wait $!
    STATUS=$?
    [ "$STATUS" -eq 0 ] && exit 0
    if [ "$FIRST" -eq 1 ] && [ "$SECONDS" -lt "$MIN_UPTIME" ]; then
        exit "$STATUS"
    fi
    FIRST=0
    echo "run-restarting.sh: $1 exited with code $STATUS; starting it again in ${PAUSE}s" >&2
    # In the background, so that a signal is acted on at once.
    sleep "$PAUSE" &
    wait $!
done

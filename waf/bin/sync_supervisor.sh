#!/bin/sh
# sync_supervisor.sh - keep the WAF ruleset in sync.
#
# Usage:
#   sync_supervisor.sh --once   one sync cycle, exit with its code
#   sync_supervisor.sh --loop   first sync, then every WAF_INTERVAL_SECONDS
#
# --loop is fail-closed aware: on the first successful load the marker
# $WAF_STATE_DIR/ready is written so nginx can start. Until then the loop
# keeps retrying (FR-9).
#
# Env:
#   WAF_INTERVAL_SECONDS   default 3600
#   WAF_STATE_DIR          default /var/lib/waf
#   WAF_SYNC_BIN           default dirname($0)/sync_ruleset.sh

set -u

HERE=$(cd "$(dirname "$0")" && pwd)
WAF_SYNC_BIN="${WAF_SYNC_BIN:-$HERE/sync_ruleset.sh}"
WAF_INTERVAL_SECONDS="${WAF_INTERVAL_SECONDS:-3600}"
WAF_STATE_DIR="${WAF_STATE_DIR:-/var/lib/waf}"
READY_MARKER="$WAF_STATE_DIR/ready"

log() { echo "waf-supervisor: $*" >&2; }

run_once() {
    "$WAF_SYNC_BIN"
    _rc=$?
    _result=$(sed -n 's/^  "last_result": "\(.*\)",$/\1/p' "$WAF_STATE_DIR/status.json" 2>/dev/null | head -1)
    [ "$_result" = "loaded" ] || [ "$_result" = "unchanged" ] && touch "$READY_MARKER"
    return "$_rc"
}

case "${1:---loop}" in
    --once)
        run_once
        exit $?
        ;;
    --loop)
        # First cycle: retry until the ruleset is loaded (fail-closed, FR-9).
        until [ -f "$READY_MARKER" ]; do
            run_once
            if [ ! -f "$READY_MARKER" ]; then
                log "first sync failed, retrying in ${WAF_INTERVAL_SECONDS}s"
                sleep "$WAF_INTERVAL_SECONDS"
            fi
        done
        log "first sync ok, entering ${WAF_INTERVAL_SECONDS}s loop"
        while true; do
            sleep "$WAF_INTERVAL_SECONDS"
            run_once || log "sync cycle failed, keeping current ruleset"
        done
        ;;
    *)
        log "usage: $0 [--once|--loop]"
        exit 64
        ;;
esac

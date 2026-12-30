#!/bin/sh
# entrypoint.sh - WAF container entrypoint (replaces the image's own).
#
# The upstream image runs as USER nginx; its hooks write /etc/nginx and
# /etc/modsecurity.d. Those files are owned by nginx, so a non-root start is
# fine as long as our writable state is owned by nginx too (compose does that
# with a tmpfs uid option; the Dockerfile chowns /var/lib/waf).
#
# 1. Runs the image's config-generator hooks (envsubst on templates,
#    modsecurity config copy, resolver/paranoia setup) without starting nginx.
# 2. Writes a bootstrap status file when none exists (FR-10 edge case).
# 3. Runs the first sync; the background supervisor retries every interval.
# 4. Starts nginx only after the first successful sync (FR-9, fail-closed).

set -u

log() { echo "waf-entrypoint: $*" >&2; }

WAF_STATE_DIR="${WAF_STATE_DIR:-/var/lib/waf}"
WAF_STATUS_FILE="${WAF_STATUS_FILE:-$WAF_STATE_DIR/status.json}"
WAF_BIN_DIR="${WAF_BIN_DIR:-/usr/local/bin}"
WAF_INTERVAL_SECONDS="${WAF_INTERVAL_SECONDS:-3600}"

mkdir -p "$WAF_STATE_DIR" /var/log/modsecurity /var/log/nginx 2>/dev/null || true

if [ ! -f "$WAF_STATUS_FILE" ]; then
    cat > "$WAF_STATUS_FILE" <<EOF || { log "cannot write $WAF_STATUS_FILE (state dir not writable by $(id -u))"; exit 1; }
{
  "ruleset_hash": "",
  "loaded_commit": "",
  "last_sync": null,
  "last_result": "bootstrap",
  "last_error": "no sync yet"
}
EOF
fi

# Image hooks: run the ones that produce the config, in the image's order.
# 10-listen / 30-tune-worker / 92-real_ip need root or nginx-parent context, so
# they are skipped; 20 renders templates (the load_module + proxy site),
# 90 copies modsecurity config, 91 fills the resolver, 93 sets proxy-ssl,
# 94 activates CRS plugins, 95 writes paranoia level 1 into crs-setup.conf.
export NGINX_ENTRYPOINT_QUIET_LOGS=1
for _s in /docker-entrypoint.d/*.sh; do
    [ -x "$_s" ] || continue
    case "$(basename "$_s")" in
        10-generate-certificate.sh|20-envsubst-on-templates.sh|90-copy-modsecurity-config.sh|91-update-resolver.sh|93-update-proxy-ssl-config.sh|94-activate-plugins.sh|95-configure-rules.sh) ;;
        *) continue ;;
    esac
    "$_s" >/dev/null 2>&1 || log "image hook failed: $_s (continuing)"
done

# First sync attempt.
"$WAF_BIN_DIR/sync_supervisor.sh" --once
_rc=$?
if [ $_rc -ne 0 ]; then
    log "first sync failed (rc=$_rc); fail-closed: nginx waits for a successful sync"
fi

# Supervisor loop in the background: one cycle now, then every interval.
"$WAF_BIN_DIR/sync_supervisor.sh" --loop >/dev/null 2>&1 &

# Fail-closed gate: nginx starts only when a ruleset is loaded.
while [ ! -f "$WAF_STATE_DIR/ready" ]; do
    log "waiting for first successful ruleset sync..."
    sleep 5
done

exec nginx -g 'daemon off;'

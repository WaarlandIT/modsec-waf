#!/bin/sh
# sync_ruleset.sh - fetch the ruleset tarball, validate it, install and reload.
#
# Env (all have defaults; tests override them):
#   WAF_RULES_URL     tarball URL of the ruleset repo
#   WAF_RULES_SUBDIR  subdir inside the tarball holding the ruleset files
#   WAF_RULES_DIR     installed (live) ruleset directory
#   WAF_STAGE_ROOT    staging parent, each run uses a fresh subdir
#   WAF_STATUS_FILE   status JSON
#   WAF_RELOAD_CMD    command run after a successful install (nginx -s reload;
#                     skipped when nginx is not running yet - first sync)
#   WAF_NGINX_TEST    validation command, defaults to "nginx -t"
#   WAF_CRS_DIR       CRS version marker directory (optional)
#
# Exit codes: 0 loaded|unchanged, 1 fetch failed, 2 rejected by validation.
# Every outcome is written to the status JSON and to stderr (never silent, P13).

set -u

WAF_RULES_URL="${WAF_RULES_URL:-https://codeload.github.com/WaarlandIT/waf-rules/tar.gz/refs/heads/main}"
WAF_RULES_SUBDIR="${WAF_RULES_SUBDIR:-}"
WAF_RULES_DIR="${WAF_RULES_DIR:-/var/lib/waf/rules}"
WAF_STAGE_ROOT="${WAF_STAGE_ROOT:-/var/lib/waf/stage}"
WAF_STATUS_FILE="${WAF_STATUS_FILE:-/var/lib/waf/status.json}"
WAF_RELOAD_CMD="${WAF_RELOAD_CMD:-nginx -s reload}"
WAF_PID_FILE="${WAF_PID_FILE:-/tmp/nginx.pid}"
WAF_NGINX_TEST="${WAF_NGINX_TEST:-nginx -t}"
WAF_CRS_DIR="${WAF_CRS_DIR:-/etc/modsecurity.d/owasp-crs}"
WAF_FETCH_TIMEOUT="${WAF_FETCH_TIMEOUT:-30}"
WAF_INTERVAL_SECONDS="${WAF_INTERVAL_SECONDS:-3600}"

log() { echo "waf-sync: $*" >&2; }

now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\n\r\t' '   '
}

# write_status <result> <ruleset_hash> <loaded_commit> <last_error>
write_status() {
    _r="$1"; _h="$2"; _c="$3"; _e="$4"
    mkdir -p "$(dirname "$WAF_STATUS_FILE")"
    _e_json="null"
    [ -n "$_e" ] && _e_json="\"$(json_escape "$_e")\""
    _tmp="$WAF_STATUS_FILE.tmp.$$"
    cat > "$_tmp" <<EOF
{
  "ruleset_hash": "$(json_escape "$_h")",
  "loaded_commit": "$(json_escape "$_c")",
  "last_sync": "$(now_iso)",
  "last_result": "$_r",
  "last_error": $_e_json
}
EOF
    mv -f "$_tmp" "$WAF_STATUS_FILE"
}

# read a top-level string field from the status file (empty if absent)
status_field() {
    [ -f "$WAF_STATUS_FILE" ] || return 0
    sed -n "s/^  \"$1\": \"\(.*\)\",\$/\1/p" "$WAF_STATUS_FILE" | head -1
}

# crs_version: read the CRS version from its own files (empty if absent)
crs_version() {
    [ -d "$WAF_CRS_DIR" ] || return 0
    if [ -f "$WAF_CRS_DIR/rules/REQUEST-901-INITIALIZATION.conf" ]; then
        sed -n 's/^# OWASP CRS ver\.\([0-9a-zA-Z._-]*\) .*/\1/p' \
            "$WAF_CRS_DIR/rules/REQUEST-901-INITIALIZATION.conf" | head -1
    fi
}

# validate_tree <dir>: structural + syntax check. Prints the reason on failure.
validate_tree() {
    _vdir="$1"
    [ -d "$_vdir" ] || { echo "ruleset directory missing: $_vdir"; return 1; }

    # Contract (FR-12): every rule file is rules/CVE-*.conf and has a testcase.
    _n=0
    for _f in "$_vdir"/rules/*.conf; do
        [ -e "$_f" ] || continue
        _base=$(basename "$_f")
        case "$_base" in
            CVE-*.conf) ;;
            *) echo "rule file not matching CVE-*.conf: $_base"; return 1 ;;
        esac
        _id="${_base%.conf}"
        if [ -f "$_vdir/tests/$_id.yaml" ] || [ -f "$_vdir/tests/$_id.json" ] || [ -f "$_vdir/tests/$_id.test" ]; then
            _n=$((_n + 1))
        else
            echo "rule file without testcase: $_base (expected tests/$_id.{yaml,json})"
            return 1
        fi
    done

    if [ "$_n" -eq 0 ]; then
        echo "ruleset has no CVE rules (rules/CVE-*.conf is empty)"
        return 1
    fi

    # ModSecurity parse check on the candidate tree (via nginx -t).
    _out=$(sh -c "$WAF_NGINX_TEST" 2>&1) || { echo "$_out" | tail -3 | tr '\n' ' '; return 1; }

    return 0
}

main() {
    _prev_hash=$(status_field ruleset_hash)
    _prev_commit=$(status_field loaded_commit)
    _prev_result=$(status_field last_result)

    _tmproot=$(mktemp -d "${TMPDIR:-/tmp}/waf-sync.XXXXXX") || {
        write_status fetch_failed "$_prev_hash" "$_prev_commit" "cannot create temp dir"
        log "cannot create temp dir"; exit 1; }

    _tbody="$_tmproot/ruleset.tar.gz"
    _http=$(curl -fsSL --retry 0 --connect-timeout "$WAF_FETCH_TIMEOUT" \
        --max-time "$WAF_FETCH_TIMEOUT" -o "$_tbody" -w '%{http_code}' \
        "$WAF_RULES_URL" 2>"$_tmproot/curl.err")
    if [ $? -ne 0 ] || [ "${_http:-000}" != "200" ]; then
        _err="fetch failed (HTTP ${_http:-000}): $(tr '\n' ' ' < "$_tmproot/curl.err" | cut -c1-200)"
        rm -rf "$_tmproot"
        write_status fetch_failed "$_prev_hash" "$_prev_commit" "$_err"
        log "$_err"
        exit 1
    fi

    _extract="$_tmproot/x"
    mkdir -p "$_extract"
    tar -xzf "$_tbody" -C "$_extract" 2>"$_tmproot/tar.err" || {
        _err="tarball extract failed: $(tr '\n' ' ' < "$_tmproot/tar.err" | cut -c1-200)"
        rm -rf "$_tmproot"
        write_status rejected "$_prev_hash" "$_prev_commit" "$_err"
        log "$_err"
        exit 2
    }

    # The tarball has a single top-level prefix (repo-main/). Find the tree.
    _tree="$_extract"
    if [ -n "$WAF_RULES_SUBDIR" ]; then
        _tree="$_extract/$(ls "$_extract" | head -1)/$WAF_RULES_SUBDIR"
    else
        _tree="$_extract/$(ls "$_extract" | head -1)"
    fi
    if [ ! -d "$_tree" ]; then
        _err="ruleset path missing in tarball: $WAF_RULES_SUBDIR"
        rm -rf "$_tmproot"
        write_status rejected "$_prev_hash" "$_prev_commit" "$_err"
        log "$_err"
        exit 2
    fi

    # Hash: rules content + CRS version (FR-13). Stable order, relative names.
    _rules_hash=$(
        cd "$_tree" || exit 1
        { find rules tests -type f 2>/dev/null; } | LC_ALL=C sort | while IFS= read -r _rel; do
            printf '%s  ' "$_rel"; sha256sum "$_rel" | cut -d' ' -f1
        done | sha256sum | cut -d' ' -f1
    )
    _crs=$(crs_version)
    _hash="sha256:$(printf '%s|crs=%s' "$_rules_hash" "${_crs:-none}" | sha256sum | cut -d' ' -f1)"

    if [ "$_hash" = "$_prev_hash" ] && [ "$_prev_result" != "rejected" ] && [ "$_prev_result" != "fetch_failed" ]; then
        rm -rf "$_tmproot"
        write_status unchanged "$_hash" "$_prev_commit" ""
        log "ruleset unchanged ($_hash)"
        exit 0
    fi

    # Install candidate into the live dir so nginx -t validates the real path.
    rm -rf "$WAF_RULES_DIR.new"
    mkdir -p "$WAF_RULES_DIR.new"
    cp -a "$_tree/rules" "$WAF_RULES_DIR.new/rules"
    cp -a "$_tree/tests" "$WAF_RULES_DIR.new/tests" 2>/dev/null || mkdir -p "$WAF_RULES_DIR.new/tests"
    mkdir -p "$(dirname "$WAF_RULES_DIR")"
    mv "$WAF_RULES_DIR" "$WAF_RULES_DIR.old" 2>/dev/null || true
    mv "$WAF_RULES_DIR.new" "$WAF_RULES_DIR"

    if ! _reason=$(validate_tree "$WAF_RULES_DIR"); then
        # roll back to the previously loaded tree
        rm -rf "$WAF_RULES_DIR"
        [ -d "$WAF_RULES_DIR.old" ] && mv "$WAF_RULES_DIR.old" "$WAF_RULES_DIR"
        rm -rf "$_tmproot"
        write_status rejected "$_prev_hash" "$_prev_commit" "$_reason"
        log "ruleset rejected: $_reason"
        exit 2
    fi
    rm -rf "$WAF_RULES_DIR.old" "$_tmproot"

    _commit=$(printf '%s' "$_hash" | cut -c1-19)

    if [ ! -s "$WAF_PID_FILE" ] || ! kill -0 "$(cat "$WAF_PID_FILE" 2>/dev/null)" 2>/dev/null; then
        # First sync (before nginx starts): nginx reads the config at start,
        # so there is no running master to reload.
        write_status loaded "$_hash" "$_commit" ""
        log "ruleset loaded ($_hash)"
        exit 0
    fi

    write_status loaded "$_hash" "$_commit" ""

    if ! _out=$(sh -c "$WAF_RELOAD_CMD" 2>&1); then
        _err="reload failed: $(printf '%s' "$_out" | tail -2 | tr '\n' ' ' | cut -c1-200)"
        write_status rejected "$_prev_hash" "$_prev_commit" "$_err"
        log "$_err"
        exit 2
    fi

    log "ruleset loaded ($_hash)"
    exit 0
}

main "$@"

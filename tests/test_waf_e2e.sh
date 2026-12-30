#!/usr/bin/env bash
# Integration tests for the WAF block (FR-1, FR-6, FR-7, FR-9, FR-14, FR-15,
# NFR-2, NFR-6). Runs on a Docker host; builds the image from this repo, starts
# the compose block, and drives it with curl.
#
# Usage: tests/test_waf_e2e.sh [--keep]
# Env:   WAF_HTTP_PORT (default 18080), FIXTURE_PORT (default 18090)
#
# The ruleset source is a local fixture HTTP server (P7): no live GitHub.
set -u

REPO=$(cd "$(dirname "$0")/.." && pwd)
HTTP_PORT=${WAF_HTTP_PORT:-18080}
FIXTURE_PORT=${FIXTURE_PORT:-18090}
PROJECT=modsec-waf-e2e
WORK=$(mktemp -d "${TMPDIR:-/tmp}/waf-e2e.XXXXXX")
FIXTURE_TREE="$REPO/tests/fixtures/ruleset"
PY=python3

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ok   - $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL - $1"; }
check() { # check <description> <expected> <actual>
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected $2, got $3)"; fi
}

cleanup() {
    docker compose -p "$PROJECT" down -v --remove-orphans >/dev/null 2>&1
    [ -n "${FIXTURE_PID:-}" ] && kill "$FIXTURE_PID" >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

start_fixture() {
    # Pick a free port, then serve the fixture tarball on it.
    FIXTURE_PORT=$($PY -c 'import socket; s=socket.socket(); s.bind(("0.0.0.0",0)); print(s.getsockname()[1]); s.close()')
    $PY "$REPO/tests/fixtures/hostserver.py" --tree "$FIXTURE_TREE" --port "$FIXTURE_PORT" >"$WORK/fixture.log" 2>&1 &
    FIXTURE_PID=$!
    for i in $(seq 1 50); do
        curl -fsS -o /dev/null "http://127.0.0.1:$FIXTURE_PORT/rules.tar.gz" && return 0
        sleep 0.1
    done
    echo "fixture server did not start"; return 1
}

wait_http() { # wait_http <url> <expected-code> <seconds>
    for i in $(seq 1 $(( $3 * 5 ))); do
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$1" 2>/dev/null)
        [ "$code" = "$2" ] && return 0
        sleep 0.2
    done
    return 1
}

compose_up() {
    WAF_HTTP_PORT="$HTTP_PORT" WAF_RULES_URL="http://host.docker.internal:$FIXTURE_PORT/rules.tar.gz" \
    docker compose -p "$PROJECT" up -d --build "$@" >/dev/null
}

# host.docker.internal is not resolvable on Linux unless mapped; map it to the
# host gateway on the compose network via extra_hosts in the compose file env.
export WAF_EXTRA_HOSTS=1

echo "== build + start (FR-1, FR-14)"
start_fixture || exit 1

# Give the compose file the host gateway mapping through an env-driven override.
cat > "$WORK/override.yaml" <<EOF
services:
  waf-nginx:
    extra_hosts:
      - "host.docker.internal:host-gateway"
EOF
WAF_HTTP_PORT="$HTTP_PORT" WAF_RULES_URL="http://host.docker.internal:$FIXTURE_PORT/rules.tar.gz" \
    docker compose -p "$PROJECT" -f "$REPO/docker-compose.yaml" -f "$WORK/override.yaml" \
    up -d --build >/dev/null 2>&1
UP_RC=$?
check "compose up exits 0" 0 "$UP_RC"

cid=$(docker compose -p "$PROJECT" ps -q waf-nginx 2>/dev/null | head -1)
if [ -z "$cid" ]; then
    bad "waf-nginx container exists"
    echo "--- compose output ---"; docker compose -p "$PROJECT" logs --tail 40 2>&1
    exit 1
fi

echo "== FR-1/FR-14: first sync ran inside the container"
for i in $(seq 1 150); do
    st=$(docker exec "$cid" cat /var/lib/waf/status.json 2>/dev/null)
    case "$st" in *'"last_result": "loaded"'*) break ;; esac
    sleep 0.2
done
case "$st" in *'"last_result": "loaded"'*) ok "status.json reports loaded" ;; *) bad "status.json reports loaded: $st" ;; esac
docker exec "$cid" test -f /var/lib/waf/rules/rules/CVE-2026-0001.conf \
    && ok "synced rule file installed" || bad "synced rule file installed"

echo "== entrypoint: nginx starts only after the first sync (FR-9)"
# status.json flips to loaded before nginx is exec'd; wait for the port so
# the checks below do not race the startup.
if wait_http "http://127.0.0.1:$HTTP_PORT/healthz" 200 60; then
    ok "nginx answers /healthz after the first sync"
else
    bad "nginx did not come up within 60s"
    docker compose -p "$PROJECT" logs waf-nginx 2>&1 | tail -20
fi

echo "== FR-6/FR-15: proxy to upstream, healthz, site config mounted"
check "GET / -> 200 from echo backend" 200 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/")"
check "GET /healthz -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/healthz")"
body=$(curl -s "http://127.0.0.1:$HTTP_PORT/")
check "echo backend body" "waf-echo" "$body"
docker exec "$cid" test -d /etc/nginx/sites && ok "sites config dir mounted (FR-15)" || bad "sites config dir mounted (FR-15)"

echo "== FR-7/NFR-6: CRS + agent rule block with 403"
check "CVE marker -> 403" 403 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/?q=cve-marker")"
check "CRS sqli payload -> 403" 403 "$(curl -s -o /dev/null -w '%{http_code}' --get --data-urlencode "id=1' OR '1'='1" "http://127.0.0.1:$HTTP_PORT/item")"
check "normal request -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/page?q=hello")"
# ModSecurity writes its Serial audit log to /var/log/modsecurity/audit.log
# (MODSEC_AUDIT_LOG); the image hangs on it through setup.conf. Count the
# blocked-request markers there, wherever the image routed the file.
audit=$(docker exec "$cid" sh -c 'find /var/log/modsecurity -type f 2>/dev/null | xargs cat 2>/dev/null' | grep -c 'CVE\|Fixture\|1000001\|942100')
if [ "${audit:-0}" -eq 0 ]; then
    audit=$(docker exec "$cid" sh -c 'cat /var/log/modsecurity/audit.log 2>/dev/null' | grep -c 'CVE\|Fixture\|1000001\|942100' 2>/dev/null) || audit=0
fi
case "$audit" in ''|0) bad "audit log has the blocked requests" ;; *) ok "audit log has the blocked requests ($audit)" ;; esac

echo "== NFR-2: request during reload stays 200"
# Trigger a reload by changing the ruleset the fixture serves, then hammer.
make_tree() {
    mkdir -p "$WORK/ruleset/rules" "$WORK/ruleset/tests"
    cp "$FIXTURE_TREE/rules/CVE-2026-0001.conf" "$WORK/ruleset/rules/"
    cp "$FIXTURE_TREE/tests/CVE-2026-0001.yaml" "$WORK/ruleset/tests/"
}
make_tree
# swap the fixture server to the temp tree
kill "$FIXTURE_PID" 2>/dev/null; wait "$FIXTURE_PID" 2>/dev/null
PAYLOAD_HASH=$(printf '%s' "$WORK/ruleset" | sha256sum | cut -c1-8)
# add a second rule so the hash changes
sed 's/1000001/1000002/; s/cve-marker/cve-marker-two/' "$FIXTURE_TREE/rules/CVE-2026-0001.conf" \
    > "$WORK/ruleset/rules/CVE-2026-0002.conf"
cp "$FIXTURE_TREE/tests/CVE-2026-0001.yaml" "$WORK/ruleset/tests/CVE-2026-0002.yaml"
$PY "$REPO/tests/fixtures/hostserver.py" --tree "$WORK/ruleset" --port "$FIXTURE_PORT" >"$WORK/fixture2.log" 2>&1 &
FIXTURE_PID=$!
for i in $(seq 1 50); do curl -fsS -o /dev/null "http://127.0.0.1:$FIXTURE_PORT/rules.tar.gz" && break; sleep 0.1; done

( for i in $(seq 1 150); do
      curl -s -o /dev/null -w '%{http_code}\n' --max-time 3 "http://127.0.0.1:$HTTP_PORT/keepalive"
      sleep 0.02
  done > "$WORK/reload_codes" ) &
HAMMER=$!
sleep 0.3
# one manual sync cycle inside the container -> loads the new ruleset + reload
docker exec "$cid" env WAF_INTERVAL_SECONDS=3600 /usr/local/bin/sync_ruleset.sh >"$WORK/sync2.log" 2>&1
SYNC_RC=$?
wait "$HAMMER"
check "manual sync with changed ruleset exits 0" 0 "$SYNC_RC"
bad_codes=$(grep -vc '^200$' "$WORK/reload_codes" 2>/dev/null || true)
check "all requests during reload got 200" 0 "${bad_codes:-0}"
check "new rule is live after reload" 403 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/?q=cve-marker-two")"
case "$(docker exec "$cid" cat /var/lib/waf/status.json)" in
    *'"last_result": "loaded"'*) ok "status.json reports the reload" ;;
    *) bad "status.json reports the reload" ;;
esac

echo "== FR-4: unchanged ruleset does not reload"
before=$(docker exec "$cid" cat /var/lib/waf/status.json | sed -n 's/^  "last_sync": "\(.*\)",$/\1/p')
sleep 1
docker exec "$cid" env WAF_INTERVAL_SECONDS=3600 /usr/local/bin/sync_ruleset.sh >"$WORK/sync3.log" 2>&1
rc3=$?
check "unchanged sync exits 0" 0 "$rc3"
after=$(docker exec "$cid" cat /var/lib/waf/status.json | sed -n 's/^  "last_result": "\(.*\)",$/\1/p')
check "status reports unchanged" "unchanged" "$after"

echo "== FR-5: broken source keeps the loaded ruleset"
kill "$FIXTURE_PID" 2>/dev/null
docker exec "$cid" env WAF_INTERVAL_SECONDS=3600 /usr/local/bin/sync_ruleset.sh >"$WORK/sync4.log" 2>&1
rc4=$?
[ "$rc4" -ne 0 ] && ok "failed sync exits non-zero ($rc4)" || bad "failed sync exits non-zero"
st=$(docker exec "$cid" cat /var/lib/waf/status.json)
case "$st" in *'"last_result": "fetch_failed"'*) ok "status reports fetch_failed" ;; *) bad "status reports fetch_failed: $st" ;; esac
check "old ruleset still blocks" 403 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/?q=cve-marker")"
docker exec "$cid" test -f /var/lib/waf/rules/rules/CVE-2026-0002.conf \
    && ok "old ruleset still installed" || bad "old ruleset still installed"

echo "== FR-9: empty volume is fail-closed until first sync"
# A fresh container with an unreachable source: nginx must not serve traffic.
docker compose -p "${PROJECT}-fc" -f "$REPO/docker-compose.yaml" -f "$WORK/override.yaml" \
    config >/dev/null 2>&1
WAF_HTTP_PORT=$((HTTP_PORT+1)) \
WAF_RULES_URL="http://host.docker.internal:1/unreachable.tar.gz" \
    docker compose -p "${PROJECT}-fc" -f "$REPO/docker-compose.yaml" -f "$WORK/override.yaml" \
    up -d --build >/dev/null 2>&1
fc_cid=$(docker compose -p "${PROJECT}-fc" ps -q waf-nginx 2>/dev/null | head -1)
sleep 6
fc_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$((HTTP_PORT+1))/healthz" 2>/dev/null)
check "fail-closed: no HTTP answer before first sync" 000 "$fc_code"
fc_st=$(docker exec "$fc_cid" cat /var/lib/waf/status.json 2>/dev/null)
case "$fc_st" in *'"last_result": "fetch_failed"'*) ok "status.json reports bootstrap failure" ;; *) bad "status.json reports bootstrap failure: $fc_st" ;; esac
docker logs "$fc_cid" 2>&1 | grep -q "waiting for first successful ruleset sync" \
    && ok "entrypoint logs it is waiting (fail-closed)" || bad "entrypoint logs it is waiting (fail-closed)"
docker compose -p "${PROJECT}-fc" down -v --remove-orphans >/dev/null 2>&1

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]

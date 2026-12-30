# ModSecurity WAF — installation and use

This guide is the short version of running the block. For the design see
`README.md`; for the development gate see `scripts/check.sh`.

The container needs Docker Engine with Compose v2. Linux with curl/wget is the
normal host. Nothing else is required: the ruleset is public, no account or
token is needed.

## 1. Install

```bash
git clone https://github.com/WaarlandIT/modsec-waf.git
cd modsec-waf
cp .env.example .env
docker compose up -d --build
```

That starts two containers:

- `waf-nginx` — nginx + ModSecurity, listening on `${WAF_HTTP_PORT:-8080}`,
  polling the ruleset every hour;
- `waf-backend` — a small echo server (`hashicorp/http-echo`) so the block is
  usable on its own.

The first start downloads the ruleset before nginx comes up. Give it a few
seconds, then check:

```bash
curl -sf http://127.0.0.1:8080/healthz && echo "WAF is up"
curl -s -H 'Host: example.com' http://127.0.0.1:8080/ && echo   # -> waf-echo (demo upstream)
docker compose exec waf-nginx cat /var/lib/waf/status.json
```

Send a real hostname in the `Host` header (as above), not `127.0.0.1`. The
CVE ruleset blocks localhost/IP Host headers (DNS-rebinding mitigation), so a
bare `curl http://127.0.0.1:8080/` is answered with 403 — that is the WAF
working, not an error. Put the public name in `SERVER_NAME` and browse to that
name in production.

`status.json` must show `"last_result": "loaded"` and a non-empty
`ruleset_hash`. If it shows `rejected` or `fetch_failed`, look at
`last_error` — the previous good ruleset (if any) stays live.

## 2. Put it in front of your own site

Point `BACKEND` at your application and, if you terminate TLS in front of the
proxy, set `SERVER_NAME`:

```bash
# .env
BACKEND=http://10.0.0.10:3000
SERVER_NAME=example.com
WAF_HTTP_PORT=8080
```

then `docker compose up -d`. The app is reachable on port 8080, through the
WAF, and the echo backend can be removed from `docker-compose.yaml` once it
is not needed.

If a front proxy (Caddy, Traefik, nginx) connects to this WAF, it should
forward the real client IP in `X-Forwarded-For`; the WAF logs and blocks per
client.

## 3. Verify it is actually blocking

A query that the ruleset flags must return 403:

```bash
curl -s -o /dev/null -w "%{http_code}\n" -H 'Host: example.com' \
  "http://127.0.0.1:8080/?id=1%20UNION%20SELECT%20password%20FROM%20users"
# 403

curl -s -o /dev/null -w "%{http_code}\n" -H 'Host: example.com' \
  "http://127.0.0.1:8080/hello"
# 200
```

The ruleset is generated from CVE data and is not a replacement for the OWASP
CRS patterns: both are loaded (CRS at paranoia level `${BLOCKING_PARANOIA:-1}`,
then the synced CVE rules). A 403 page is nginx/ModSecurity's default block
page.

## 4. Configuration

All settings are environment variables in `.env` (see `.env.example`):

| variable | default | meaning |
|---|---|---|
| `BACKEND` | `http://waf-backend:8080` | upstream the WAF proxies to |
| `SERVER_NAME` | `_` | nginx `server_name` |
| `WAF_HTTP_PORT` | `8080` | host port the WAF is published on |
| `WAF_RULES_URL` | WaarlandIT/waf-rules main tarball | where the ruleset is fetched |
| `WAF_INTERVAL_SECONDS` | `3600` | how often the ruleset is re-fetched |
| `MODSEC_RULE_ENGINE` | `On` | `On` blocks, `DetectionOnly` logs only, `Off` disables |
| `BLOCKING_PARANOIA` | `1` | CRS blocking paranoia level |
| `DETECTION_PARANOIA` | `1` | CRS detection paranoia level |

Ways to use the WAF without changing code:

- **Log only first:** set `MODSEC_RULE_ENGINE=DetectionOnly`, watch the
  nginx log for what would have been blocked, then switch to `On`.
- **Own ruleset:** set `WAF_RULES_URL` to any tarball with the same
  `rules/CVE-*.conf` + `tests/CVE-*.json` layout (for example your own fork).
- **Extra per-site config:** mount your own nginx snippets into the container
  (the compose file mounts `./sites` read-only at `/etc/nginx/sites`), and
  include them from a server template if you need them.

## 5. Operations

```bash
docker compose logs -f waf-nginx                 # sync + nginx output
docker compose exec waf-nginx cat /var/lib/waf/status.json
docker compose restart waf-nginx                 # re-run the first sync
```

The sync runs in the container every `WAF_INTERVAL_SECONDS`. Each run fetches
the tarball, checks every rule has a testcase, runs `nginx -t`, installs the
new set and reloads nginx. On any failure it keeps the previous ruleset
running and records the error in `status.json` (`last_result` +
`last_error`). A fresh volume starts **closed** (nginx does not serve
traffic) until the first sync succeeds.

To upgrade the WAF itself:

```bash
git pull
docker compose up -d --build
```

The `waf-state` volume survives that, so the loaded ruleset and `status.json`
are kept.

## 6. Tests

```bash
./scripts/check.sh        # unit + config tests, no Docker required
tests/test_waf_e2e.sh     # Docker host: block, reload, rollback, fail-closed
```

The e2e script builds the image, serves a fixture ruleset from a local HTTP
server (no GitHub access is needed) and asserts that a malicious request gets
403, a benign one 200, an unchanged ruleset does not reload, a broken ruleset
is rejected with the previous one kept live, and a fresh volume stays closed
until the first sync succeeds.

## 7. Troubleshooting

| symptom | cause | fix |
|---|---|---|
| container exits at start with `state dir not writable` | `/var/lib/waf` not writable by uid 101 | `docker compose down -v && docker compose up -d --build` |
| `/healthz` refuses for >1 minute | first sync still running or failed | `docker compose logs waf-nginx`, check `status.json` |
| `last_result: rejected` | ruleset failed validation (`nginx -t`) | previous ruleset is still live; read `last_error`, or set `WAF_RULES_URL` to a known-good set |
| `last_result: fetch_failed` | GitHub unreachable from the host | test `curl -I https://codeload.github.com/WaarlandIT/waf-rules/tar.gz/refs/heads/main`; proxy/DNS on the Docker host |
| everything gets 403 from `127.0.0.1` | CVE ruleset blocks localhost/IP Host headers | send `-H 'Host: example.com'` or the site's real name |
| everything gets 403 for a real name | a rule is too broad | set `MODSEC_RULE_ENGINE=DetectionOnly` to confirm, then narrow via `./sites` or your own ruleset |

## 8. Uninstall

```bash
docker compose down            # keeps the waf-state volume
docker compose down -v         # also removes the state volume (ruleset + status)
```

## Licence

AGPL-3.0. If you run a modified copy as a network service you must offer its
source to the users — see `LICENSE`.

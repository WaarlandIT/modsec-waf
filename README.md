# modsec-waf

Nginx + ModSecurity WAF as a standalone docker-compose block. It pulls a
CVE ruleset from a public GitHub repo every hour, validates it, and only then
reloads nginx. If validation fails, the last good ruleset stays live.

Part of the WaarlandIT stack: `modsec-waf` (this repo, the enforcement point)
consumes the ruleset published by
[waf-rules](https://github.com/WaarlandIT/waf-rules), where an agent generates
one `SecRule` per CVE and a JSON testcase per rule.

Installation and usage: see [INSTALL.md](INSTALL.md) (install, point the WAF at your site, verify blocking, configuration, operations, tests, troubleshooting).

## Quick start

```bash
cp .env.example .env          # optional: BACKEND, WAF_HTTP_PORT, ...
docker compose up -d --build
curl -sf http://127.0.0.1:8080/healthz && echo OK
```

Out of the box the block proxies to a bundled http-echo backend so it runs
standalone. To put it in front of your own site, set `BACKEND` to your
upstream URL (or mount extra server blocks via `./sites`, read-only at
`/etc/nginx/sites`).

```bash
BACKEND=http://10.0.0.10:3000 docker compose up -d
```

## How it works

| piece | path | what it does |
|---|---|---|
| ruleset sync | `waf/bin/sync_ruleset.sh` | fetch tarball from `WAF_RULES_URL`, verify the per-CVE tree (rule + testcase), `nginx -t`, install, reload; rollback on failure |
| supervisor | `waf/bin/sync_supervisor.sh` | `--once` or `--loop`, default `WAF_INTERVAL_SECONDS=3600` |
| entrypoint | `waf/bin/entrypoint.sh` | renders templates, fetches a first ruleset, starts nginx fail-closed until a ruleset is loaded |
| nginx | `waf/templates/conf.d/default.conf.template` | reverse proxy + `/healthz`, ModSecurity on |
| ModSecurity | `waf/templates/modsecurity.d/setup.conf.template` | `SecRuleEngine On`, OWASP CRS PL1, includes `/var/lib/waf/rules/*.conf` |
| state | `/var/lib/waf` (volume) | synced ruleset, `status.json` |

`status.json` holds `ruleset_hash`, `loaded_commit`, `last_sync`,
`last_result` (`loaded` / `unchanged` / `rejected` / `fetch_failed`) and
`last_error`. Read it with
`docker compose exec waf-nginx cat /var/lib/waf/status.json`.

Defaults you may want to change (all via environment):

```
WAF_RULES_URL=https://codeload.github.com/WaarlandIT/waf-rules/tar.gz/refs/heads/main
WAF_INTERVAL_SECONDS=3600
WAF_HTTP_PORT=8080
MODSEC_RULE_ENGINE=On
BLOCKING_PARANOIA=1
```

## Testing

```bash
./scripts/check.sh            # unit + config tests (no Docker needed)
tests/test_waf_e2e.sh         # needs a Docker host: real block, reload, rollback, fail-closed
```

`tests/test_waf_e2e.sh` builds the image, serves a fixture ruleset from a
local HTTP server, and asserts: a malicious query gets 403, a benign one 200,
an unchanged ruleset does not reload, a broken ruleset is rejected with the
previous one kept live, and a fresh volume stays closed until the first sync
succeeds.

## Layout

```
Dockerfile                    image (OWASP CRS nginx base, pinned)
docker-compose.yaml           the block: waf-nginx + demo backend
waf/bin/                      entrypoint, sync, supervisor
waf/templates/                nginx + modsecurity templates
waf/state/                    seed for the /var/lib/waf volume
tests/                        unit tests, fixtures, e2e script
scripts/check.sh              local gate
docs/stack.md                 how the test gate is wired
```

## Licence

AGPL-3.0 — see `LICENSE`. The network clause is the point: if you run a
modified copy as a service, you must offer its source to the users.

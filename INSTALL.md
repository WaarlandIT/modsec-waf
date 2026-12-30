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
- **Extra per-site config:** put your own `sites/<name>.conf` next to the
  compose file (mounted read-only at `/etc/nginx/sites`, included by
  `conf.d/default.conf`) to add TLS listeners, multiple hosts or a redirect.
  For a full multi-site TLS proxy see §5 and `examples/revproxy/`, and for
  the step-by-step to add one more website see "Adding another website" in §5.

## 5. Use as a TLS reverse proxy for several sites

A complete worked example lives in `examples/revproxy/`:

```
examples/revproxy/
  docker-compose.yaml   publishes 80:8080 and 443:4443, mounts sites/ and tls/
  sites/default.conf    one server block per host: TLS, WAF, proxy to upstream
```

Copy it next to your own site configs, replace the hostnames and upstreams,
and put the certificate files in `tls/`:

```bash
mkdir -p /opt/waf-prod/{sites,tls}
cd /opt/waf-prod
git clone https://github.com/WaarlandIT/modsec-waf.git src
cp src/examples/revproxy/docker-compose.yaml .
cp src/examples/revproxy/sites/default.conf  sites/
install -m 644 fullchain.pem tls/fullchain.pem
install -m 640 -g 101 privkey.pem   tls/privkey.pem
mkdir -p /var/www/acme/.well-known/acme-challenge
docker compose up -d --build
```

The example compose builds from `./src` (the repo checkout) and mounts
`sites/`, `tls/` and `/var/www/acme` read-only. Running it under another
project name (`docker compose -p waf-test ...`) keeps it apart from an
existing stack on the same host.

The private key must be readable by nginx inside the container (uid 101), so
`chmod 640` with group `101` — a `600` key owned by root makes the first sync
fail with `cannot load certificate key ... Permission denied`. The upstream in
`proxy_pass` is resolved **inside** the container: `127.0.0.1` there is the WAF
container itself, not the host. Use an address reachable from the container
(the docker bridge gateway, the site's real IP, or a hostname that resolves in
the container), otherwise every proxied request answers 502.

There are four things to get right:

1. **Container ports are unprivileged.** nginx runs as uid 101 and cannot bind
   80/443, so the site configs `listen 8080` (http) and `listen 4443 ssl`
   (https) while compose publishes `80:8080` and `443:4443`. Do not put
   `listen 80`/`listen 443` in `sites/*.conf` — the container will fail to
   start or the port will simply not be reachable.
2. **Give every host an exact `server_name` on 8080.** The repo's
   `conf.d/default.conf` is a `default_server` on 8080 with `proxy_pass
   $BACKEND`; a request to a host only handled on 443 falls back to it and
   answers 502. List all hostnames on the 8080 block (ACME webroot + 301) so
   nginx picks that block.
3. **Catch-all for unknown hosts.** Keep the `listen 4443 ssl default_server`
   block with `server_name _` returning 404 (and `/healthz` 200); otherwise an
   unknown Host gets the first site in the config. Note nginx allows only one
   `default_server` per address:port — two `listen 8080 default_server`
   blocks make `nginx -t` fail with `duplicate default server`.
4. **ACME challenge must stay on http.** `/.well-known/acme-challenge/` is
   served from `/var/www/acme` on 8080 and must not be redirected. On the host
   that directory is the certbot webroot.

Verify from outside:

```bash
for h in example.com www.example.com; do
  printf '%-24s %s\n' "$h" "$(curl -s -o /dev/null -w '%{http_code}' https://$h/)"
done
curl -s -o /dev/null -w 'http %{http_code} -> %{redirect_url}\n' http://example.com/
curl -s -o /dev/null -w 'block %{http_code}\n' 'https://example.com/?q=1%27%20or%20%271%27=%271'
```

### Adding another website

One `sites/<name>.conf` per site — do not append hosts to an existing file.
Each file is included independently, so a second site is a second file (and a
second `map` variable name; two files declaring `$conn_upgrade` make `nginx -t`
fail with `duplicate variable`).

On the WAF host (`/opt/waf-prod`), for a new host `new.example.com` proxied to
an upstream at `10.0.0.20:8000`:

1. **DNS first.** Point `new.example.com` at the WAF host before requesting a
   certificate; certbot's HTTP-01 challenge needs the name to resolve there.

2. **Ask for the certificate** with the webroot authenticator, so the
   challenge is served through the WAF (the running stack already serves
   `/.well-known/acme-challenge/` from `/var/www/acme`):

   ```bash
   certbot certonly --webroot -w /var/www/acme -d new.example.com
   ```

3. **Add `sites/new.example.com.conf`** with two blocks — a `listen 8080`
   block (ACME webroot + 301) and a `listen 4443 ssl` block (TLS, WAF, proxy).
   Copy the shape from `examples/revproxy/sites/default.conf` and change the
   hostnames, the `map` variable name and the `proxy_pass` upstream:

   ```nginx
   map $http_upgrade $new_example_conn_upgrade {
       default upgrade;
       ''      close;
   }

   server {
       listen 8080;
       server_name new.example.com;

       location /.well-known/acme-challenge/ { root /var/www/acme; }
       location / { return 301 https://$host$request_uri; }
   }

   server {
       listen 4443 ssl;
       server_name new.example.com;
       server_tokens off;

       ssl_certificate     /etc/nginx/tls/new.example.com.fullchain.pem;
       ssl_certificate_key /etc/nginx/tls/new.example.com.privkey.pem;
       ssl_session_timeout 1d;
       ssl_session_cache shared:MozSSL:10m;
       ssl_session_tickets off;
       ssl_protocols TLSv1.2 TLSv1.3;
       ssl_prefer_server_ciphers off;

       more_set_headers "Strict-Transport-Security: max-age=31536000; includeSubDomains";

       location / {
           proxy_http_version 1.1;
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto $scheme;
           proxy_set_header Upgrade $http_upgrade;
           proxy_set_header Connection $new_example_conn_upgrade;
           proxy_pass http://10.0.0.20:8000;
       }
   }
   ```

   Keep the file's server names exact and only on 8080 for the http block —
   the repo's own `conf.d/default.conf` is the `default_server` on 8080 and
   will otherwise answer for the host (502). Never add `listen 80`/`443`
   here: the container runs unprivileged on 8080/4443.

4. **Install the certificates** into `tls/` with the permissions nginx in
   the container needs:

   ```bash
   SRC=/etc/letsencrypt/live/new.example.com
   install -m 644 "$SRC/fullchain.pem" tls/new.example.com.fullchain.pem
   install -m 640 -g 101 "$SRC/privkey.pem" tls/new.example.com.privkey.pem
   ```

   (Per-site file names keep each site's certificate separate; the example
   `default.conf` uses the shared `tls/fullchain.pem` — either works as long
   as the file named in the server block exists.)

5. **Test and reload** in the running container:

   ```bash
   docker exec waf-prod-waf-nginx-1 nginx -t
   docker exec waf-prod-waf-nginx-1 nginx -s reload
   ```

   A `duplicate default server` or `duplicate variable` error means a second
   file re-declared the catch-all or the same `map` name — rename the
   variable / keep the catch-all in exactly one file. Because the stack is
   fail-closed at start, a container that has not yet completed its first sync
   keeps retrying; after fixing a certificate or config problem restart it
   (`docker compose restart`) so the first sync can succeed.

6. **Extend renewal** — add the new name to the certbot renewal config for
   that certificate (or request a certificate per host) and make the deploy
   hook copy this site's files too, then `certbot renew --dry-run`.

7. **Verify from outside:**

   ```bash
   curl -s -o /dev/null -w 'https %{http_code}\n' https://new.example.com/
   curl -s -o /dev/null -w 'http  %{http_code} -> %{redirect_url}\n' http://new.example.com/
   curl -s -o /dev/null -w 'block %{http_code}\n' 'https://new.example.com/?q=1%27%20or%20%271%27=%271'
   ```

   Expect 200, 301 and 403. If the new host answers 404, its `server_name`
   did not match (falling through to the `_` catch-all); if it answers 502,
   the `proxy_pass` upstream is not reachable from inside the container.

Removing a site is the reverse: delete its `sites/<name>.conf`, run
`nginx -t` and reload, and drop the certificate when it is no longer needed.

### Certificate renewal

The proxy does not renew certificates itself; on the host, certbot renews into
`/opt/waf-prod/tls` and reloads nginx. Use the webroot authenticator so the
challenge goes through the WAF instead of competing with it for port 80:

```ini
# /etc/letsencrypt/renewal/example.com.conf
[renewalparams]
authenticator = webroot
webroot_path = /var/www/acme,
```

and a deploy hook, e.g.
`/etc/letsencrypt/renewal-hooks/deploy/10-waf-prod-nginx.sh`:

```sh
#!/bin/sh
set -e
SRC=/etc/letsencrypt/live/example.com
DST=/opt/waf-prod/tls
install -m 644 "$SRC/fullchain.pem" "$DST/fullchain.pem"
install -m 640 -g 101 "$SRC/privkey.pem" "$DST/privkey.pem"
docker exec waf-prod-waf-nginx-1 nginx -t
docker exec waf-prod-waf-nginx-1 nginx -s reload
```

Do not leave a `pre`-hook that stops the old proxy and a `post` hook that
starts it again: with the WAF on 80 the challenge is served by the WAF, and a
standalone authenticator will fail to bind port 80. Test with
`certbot renew --dry-run` — it must show every hostname succeeding and
`skipping deploy hook command` (dry run does not run the hook).

## 6. Operations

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

## 7. Tests

```bash
./scripts/check.sh        # unit + config tests, no Docker required
tests/test_waf_e2e.sh     # Docker host: block, reload, rollback, fail-closed
```

The e2e script builds the image, serves a fixture ruleset from a local HTTP
server (no GitHub access is needed) and asserts that a malicious request gets
403, a benign one 200, an unchanged ruleset does not reload, a broken ruleset
is rejected with the previous one kept live, and a fresh volume stays closed
until the first sync succeeds.

## 8. Troubleshooting

| symptom | cause | fix |
|---|---|---|
| container exits at start with `state dir not writable` | `/var/lib/waf` not writable by uid 101 | `docker compose down -v && docker compose up -d --build` |
| `/healthz` refuses for >1 minute | first sync still running or failed | `docker compose logs waf-nginx`, check `status.json` |
| `last_result: rejected` | ruleset failed validation (`nginx -t`) | previous ruleset is still live; read `last_error`, or set `WAF_RULES_URL` to a known-good set |
| `last_result: fetch_failed` | GitHub unreachable from the host | test `curl -I https://codeload.github.com/WaarlandIT/waf-rules/tar.gz/refs/heads/main`; proxy/DNS on the Docker host |
| everything gets 403 from `127.0.0.1` | CVE ruleset blocks localhost/IP Host headers | send `-H 'Host: example.com'` or the site's real name |
| everything gets 403 for a real name | a rule is too broad | set `MODSEC_RULE_ENGINE=DetectionOnly` to confirm, then narrow via `./sites` or your own ruleset |
| every visitor 403 after a ruleset sync, a benign query 403s | an upstream CVE rule in `waf-rules` matches ordinary traffic (raw header/URI quote ladders, content-type extension deny-lists, quote in a query value) | read `docker logs` for the rule id/file that matched; fix or drop the rule in `waf-rules` — its validator now rejects such rules (FR-12..FR-14), or pin `WAF_RULES_REF` to a known-good commit |

## 9. Uninstall

```bash
docker compose down            # keeps the waf-state volume
docker compose down -v         # also removes the state volume (ruleset + status)
```

## Licence

AGPL-3.0. If you run a modified copy as a network service you must offer its
source to the users — see `LICENSE`.

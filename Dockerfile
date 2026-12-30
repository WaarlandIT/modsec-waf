# WAF image: nginx + ModSecurity (OWASP CRS) + hourly ruleset sync.
# Base is the pinned upstream image (nginx 1.30 + libmodsecurity3 + CRS v4).
FROM owasp/modsecurity-crs:4.25.2-nginx-alpine-202612181212-lts

# Sync tooling runs inside the container (FR-14); no python needed. The scripts
# are executable in git (mode 755), so no chmod layer is needed.
COPY waf/bin/ /usr/local/bin/

# Our site template (reverse proxy + healthz), rendered by envsubst onto
# /etc/nginx/conf.d/default.conf, and the modsecurity setup that also includes
# the synced agent rules.
COPY waf/templates/conf.d/default.conf.template /etc/nginx/templates/conf.d/default.conf.template
COPY waf/templates/modsecurity.d/setup.conf.template /etc/nginx/templates/modsecurity.d/setup.conf.template

# The image runs as USER nginx (uid 101). State (/var/lib/waf) is a volume:
# compose initialises it from this directory, so pre-create it owned by nginx
# by copying a directory we own (no root chown needed at build time).
COPY --chown=nginx:nginx waf/state/ /var/lib/waf/

# ModSecurity writes its audit log to /var/log/modsecurity (MODSEC_AUDIT_LOG).
# The upstream image ships that directory root-owned 0755 while the container
# runs as nginx (uid 101), so modsec_open_log() fails with EACCES and no audit
# entry is ever written. Fix the ownership at build time; also create the
# storage dir nginx needs for SecAuditLogStorageDir.
USER root
RUN mkdir -p /var/log/modsecurity/audit \
    && chown -R nginx:nginx /var/log/modsecurity
USER nginx

# ModSecurity: blocking engine, CRS PL1, agent rules as a separate include.
# The include glob is inside the http block where `modsecurity on;` lives;
# the tree path is fixed at /var/lib/waf/rules (synced by the supervisor).
ENV MODSEC_RULE_ENGINE=On \
    BLOCKING_PARANOIA=1 \
    DETECTION_PARANOIA=1 \
    MODSEC_AUDIT_ENGINE=RelevantOnly \
    MODSEC_AUDIT_LOG=/var/log/modsecurity/audit.log \
    SERVER_TOKENS=off \
    WAF_STATE_DIR=/var/lib/waf \
    WAF_RULES_DIR=/var/lib/waf/rules \
    WAF_STATUS_FILE=/var/lib/waf/status.json \
    WAF_RULES_URL=https://codeload.github.com/WaarlandIT/waf-rules/tar.gz/refs/heads/main \
    WAF_INTERVAL_SECONDS=3600

# Mutable state (status JSON + synced ruleset) lives in a volume (FR-10).
VOLUME ["/var/lib/waf"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["nginx", "-g", "daemon off;"]

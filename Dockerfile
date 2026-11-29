# 8.0.2: Python 3.14, the interpreter that the test suite, the gate and prod CI run, and the one the 8.0.0 image used. The move to 3.15 (a Dependabot change of 8.0.1) put an interpreter in the
# image that no gate had run, and on it `import saml2.config` fails ("can't get version 17.0.0 from module"), which switches single sign-on off in the container. The image and CI move
# together (tests/test_v802_image_python_matches_ci.py), after a run of `make ci-parity CI_PY=<new>` that is green.
FROM python:3.14-slim

# Real version is injected at build time (the ghcr.io release workflow passes
# --build-arg VERSION=<tag>); defaults to "dev" for a local `docker build`.
ARG VERSION=dev

LABEL maintainer="tyxak"
LABEL description="RemotePower - Self-hosted remote device management"
LABEL version="${VERSION}"
LABEL org.opencontainers.image.source="https://github.com/tyxak/remotepower"

# Install nginx and runtime deps (gunicorn+flask is the app server — the only
# server; CGI/fcgiwrap is retired, see CHANGELOG v6.1.0).
# xmlsec1 = the system binary pysaml2 shells out to for SAML signature
# verification (v4.2.0 B1); without it SAML SSO reports unavailable.
RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
        nginx procps xmlsec1 openssl iputils-ping && \
    # websockets (v7.0.2): the push daemon docker/entrypoint.sh starts by
    # default exits 2 without it — the image shipped without it entirely.
    # asyncssh (v7.1.0): only the opt-in SSH gateway (RP_WITH_SSHGW=1) and the web terminal import it. The floors are the first releases without a known advisory
    # (asyncssh 2.24.0: CVE-2026-62949, an event loop freeze; cryptography 50.0.0: the PKCS#7 decryption oracle CVE-2026-69247 and the certificate path-building and
    # bundled-OpenSSL advisories of 46.0.5 to 49.0.0). A build resolves the newest release anyway; a floor keeps a pinned index or a build cache from handing back an older one.
    pip install --no-cache-dir bcrypt reportlab 'cryptography>=50.0.0' dnspython webauthn pysaml2 gunicorn flask pydantic 'psycopg[binary]' websockets 'asyncssh>=2.24.0' ldap3 && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# Directories
RUN mkdir -p /var/www/remotepower/cgi-bin \
             /var/www/remotepower/agent \
             /var/lib/remotepower && \
    chown -R www-data:www-data /var/lib/remotepower && \
    chmod 700 /var/lib/remotepower

# Copy server files
# v1.9.0+: copy ALL cgi-bin files (api.py + sibling modules cmdb_vault,
# cve_scanner, prometheus_export, openapi_spec, containers, tls_monitor).
# Pre-v1.9 only copied api.py which silently broke the CMDB feature in Docker.
COPY server/html/                   /var/www/remotepower/
COPY server/cgi-bin/                /var/www/remotepower/cgi-bin/
COPY server/remotepower-passwd      /var/www/remotepower/cgi-bin/remotepower-passwd
COPY client/remotepower-agent       /var/www/remotepower/agent/remotepower-agent
# v6.2.0: the Windows + macOS agents are served at /api/agent/{win,mac}/download
# and drive the Windows /install.ps1 one-liner + cross-platform self-update.
COPY client/remotepower-agent-win.py /var/www/remotepower/agent/remotepower-agent-win.py
COPY client/remotepower-agent-mac.py /var/www/remotepower/agent/remotepower-agent-mac.py
# Agent push (wake-nudge) daemon — started idle by the entrypoint so the push
# channel is a single Settings toggle (push_enabled). See docs/push.md.
COPY server/push/remotepower-push.py /usr/local/bin/remotepower-push
# The SSH gateway daemon (v7.1.0). Not started unless RP_WITH_SSHGW=1; see docs/sshgw.md.
COPY server/sshgw/remotepower-sshgw.py /usr/local/bin/remotepower-sshgw
# The web terminal + file manager daemon (browser <-> SSH, v7.4.1 in the image).
# Not started unless RP_WITH_WEBTERM=1; it listens on 127.0.0.1:8765 only.
COPY server/webterm/remotepower-webterm.py /usr/local/bin/remotepower-webterm
# `rp` — omd/checkmk-style node control. In the container (no systemd) `rp status`
# and `rp doctor` work via port/process probes; lifecycle is `docker restart`.
COPY server/rp                       /usr/local/bin/rp
# Publish product docs under the web root so the in-app "Documentation" links
# (href="docs/<name>.md") resolve. (Also indexed for RAG from the data dir.)
COPY docs/                          /var/www/remotepower/docs/
RUN chmod 755 /var/www/remotepower/cgi-bin/api.py \
              /var/www/remotepower/cgi-bin/wsgi.py \
              /var/www/remotepower/cgi-bin/remotepower-passwd \
              /var/www/remotepower/agent/remotepower-agent \
              /usr/local/bin/remotepower-push \
              /usr/local/bin/remotepower-sshgw \
              /usr/local/bin/remotepower-webterm \
              /usr/local/bin/rp && \
    # v1.11.0: helper scripts need +x too
    if [ -f /var/www/remotepower/cgi-bin/remotepower-tls-check ]; then \
        chmod 755 /var/www/remotepower/cgi-bin/remotepower-tls-check; \
    fi && \
    # Precompile so gunicorn loads cached bytecode on first request instead of
    # recompiling the ~50k-line module.
    python3 -m compileall -q /var/www/remotepower/cgi-bin/

# Nginx config (Docker variant - listens on 8080, no IPv6 listen). The shared
# location snippet + the opt-in TLS variant ride along for RP_TLS_SELFSIGNED.
COPY docker/nginx-docker.conf            /etc/nginx/sites-available/remotepower
COPY docker/nginx-docker-tls.conf        /etc/nginx/sites-available/remotepower-tls
RUN mkdir -p /etc/nginx/snippets
COPY docker/nginx-docker-locations.conf  /etc/nginx/snippets/remotepower-docker-locations.conf
# WebSocket $connection_upgrade map (http{} context) for the /api/push/connect
# proxy in the locations snippet. conf.d/*.conf is included inside http{}.
COPY server/conf/remotepower-ws-map.conf /etc/nginx/conf.d/remotepower-ws-map.conf
# The port on the HTTP -> HTTPS redirect (default none); the entrypoint rewrites it
# from RP_PUBLIC_HTTPS_PORT. See the file's own header.
COPY docker/nginx-docker-https-port.conf /etc/nginx/conf.d/remotepower-https-port.conf
RUN ln -sf /etc/nginx/sites-available/remotepower /etc/nginx/sites-enabled/remotepower && \
    rm -f /etc/nginx/sites-enabled/default

# v4.5.0: the self-signed CA generator, used by the entrypoint when
# RP_TLS_SELFSIGNED=1 (openssl is installed above).
COPY tools/gen-ca.sh /usr/local/bin/rp-gen-ca
RUN chmod 755 /usr/local/bin/rp-gen-ca

# Entrypoint script
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh

EXPOSE 8080 8443
# 2222 is the SSH gateway (RP_WITH_SSHGW=1). It is only published if you map it.
EXPOSE 2222

VOLUME ["/var/lib/remotepower"]

# v2.2.6: healthcheck uses Python (always present in this image) instead
# of curl, which was never installed — the old healthcheck could never
# succeed and the container always went "unhealthy" even when nginx was
# serving fine.
# v3.0.6: probe /api/health instead of `/`. The new endpoint is a few
# bytes of JSON and doesn't load the whole SPA on every poll.
HEALTHCHECK --interval=60s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8080/api/health',timeout=4).status==200 else 1)" || exit 1

# v7.4.9: no USER line on purpose. The entrypoint has to start as root to chown the data volume
# (an older image left root-owned files in it), write the nginx settings and generate the CA. It then
# starts the app server and every daemon as www-data through setpriv, and the nginx workers run as
# www-data too; only the nginx master stays root. See docker/entrypoint.sh, "Who runs what".
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint
ENTRYPOINT ["/entrypoint.sh"]

# Deployment

Three supported shapes, each with what was actually executed during development stated next to it.

| Shape | Files | Executed here? |
|---|---|---|
| Native install (systemd) | `scripts/install.sh`, `deploy/systemd/netshield.service` | Script syntax checked and run with `--dry-run`. The unit was not started (no init system in the build sandbox). |
| Docker Compose | `docker-compose.yml`, `backend/Dockerfile`, `frontend/Dockerfile` | **Built and started by the owner on 2026-12-29**; the health route answered on `127.0.0.1:8080`. No Docker daemon existed in the build environment, so the automated check there is `backend/tests/test_container_assets.py` (see below). |
| Kubernetes | `deploy/kubernetes/netshield.yaml` | YAML parsed and asserted by the test suite, and **applied to a cluster by the owner on 2026-12-29**. No cluster was available in the build environment. |

## Native install (recommended for a single host)

```bash
sudo ./scripts/install.sh --dry-run    # prints every step, changes nothing
sudo ./scripts/install.sh              # creates the user, venv, data dir, env file and systemd unit
```

The environment file at `/etc/netshield/netshield.env` holds two generated secrets (the bootstrap admin password and
`NETSHIELD_SECRET_KEY`, which seals the stored integration secrets). It is mode 0640, owned root: netshield, and the
values are never printed by the script or written to the logs.

## Upgrade

```bash
sudo ./scripts/upgrade.sh --dry-run
sudo ./scripts/upgrade.sh
```

The upgrade backs up first (see below), keeps the previous code in `/opt/netshield.prev-<timestamp>`, restarts, and
polls `/api/v1/ready`. If the new version does not become ready it puts the previous code back and says plainly that
the database was not reverted, so the operator decides whether to restore it.

## Backups

```bash
python3 scripts/backup.py --data-dir /var/lib/netshield --out /var/backups/netshield/$(date -u +%F).tar.gz --verify
```

The database is copied with SQLite's online backup API, so it is consistent while the server is running. Every file
gets a SHA-256 in `manifest.json`, and `--verify` restores the archive into a temporary directory and checks all of
them. `secret.key` is **excluded** by default: a stolen backup then cannot open the sealed secrets. Include it with
`--include-secrets-key` only if you keep the archive somewhere at least as protected as the host.

## Kubernetes

```bash
kubectl apply -f deploy/kubernetes/netshield.yaml
```

Read the file before applying: it ships a placeholder Secret, a `Recreate` strategy (the data volume is
`ReadWriteOnce` and the analysis queue is in-process, so one replica per volume), readiness on `/api/v1/ready`,
liveness on `/api/v1/health`, and a non-root, read-only-root-filesystem container. Scaling to more than one replica
needs the shared queue that the roadmap lists; it is not in this build.

## Grafana dashboard

`deploy/grafana/netshield-dashboard.json` covers every metric this build exports. Import it (Dashboards, New, Import,
upload the file) and pick your Prometheus datasource when it asks: the datasource is a dashboard variable, so the file
carries no UID from anybody else's install.

What was actually executed: the JSON is parsed and checked by `backend/tests/test_dashboard.py`, which reads the live
`GET /api/v1/metrics` output from a running instance with a capture analysed and holds the dashboard against it in both
directions - every panel query must name a metric the endpoint emits, and every emitted metric must have a panel. The
same test rejects a pinned datasource UID, a panel with no title or description, and two panels drawn on top of each
other. **Nothing here has been loaded into Grafana**: there is no Grafana in the build sandbox, so panel rendering,
alert rules and the scrape configuration are yours to verify. Give Prometheus a scrape interval of 30s or faster; the
rate panels use a 5m window and a slower scrape makes them step.

Two things that look like broken panels and are not: the findings and job panels stay empty until the instance has
analysed a capture, because those gauges are built from a `GROUP BY` and export no series until there is a row to
group; and the latency panel is one p90 line across all routes rather than one line per route, which is a deliberate
choice for a wall display.

Who may change what this dashboard reads: `/api/v1/metrics` needs a viewer session unless `NETSHIELD_METRICS_PUBLIC=on`.
That value is read from the environment at startup, so changing it means editing `/etc/netshield/netshield.env` (root on
the host) and restarting - it is not a stored setting, so it does not appear in the audit log, and the startup check
refuses the combination of a public metrics endpoint and a non-loopback bind unless `NETSHIELD_ALLOW_INSECURE_BIND=on`
is set as well. The dashboards themselves are files: anyone with write access to this directory can change what the
wall display shows, and that change leaves no trace in the application.

## Docker: what is checked here, and the commands that finish it

No image is built in this environment and no container runs: there is no Docker daemon. What `backend/tests/test_container_assets.py`
does check, against the code the containers deploy:

* both images run as a numeric, non-root uid, and the backend creates that uid explicitly rather than relying on a name;
* no `ENV`/`ARG` that names a secret carries a value - anything baked into a layer stays in the image;
* base images are pinned to a version tag, never `latest`;
* each image has a `HEALTHCHECK`, and the route it probes is one the API actually serves (checked against the route
  registry, so a renamed endpoint fails the test rather than a container);
* the backend's `EXPOSE` port is the application's default port;
* compose does not publish the backend at all, and the frontend publishes only on loopback;
* every service drops all capabilities, sets `no-new-privileges`, has a read-only root filesystem with tmpfs for the
  paths it must write, and a restart policy;
* the data volume target is the same path as `NETSHIELD_DATA_DIR`, and compose does not override it;
* compose only sets `NETSHIELD_*` variables the application reads, and every secret it passes comes from the environment
  with `${VAR:?}` - a literal password fails the test;
* `NETSHIELD_TRUST_PROXY=on` is only allowed while the backend is unpublished, because a published backend would let a
  client set its own `X-Forwarded-For`.

Two changes came out of writing those checks, both hardening: the backend now runs as `10001:10001` instead of the user
name, and the frontend moved to `nginxinc/nginx-unprivileged` listening on 8080, because the official nginx image runs
its master process as root and cannot be run read-only.

What is still unverified, and can only be verified on a machine with Docker:

```bash
docker compose config                      # parses and interpolates; no daemon needed, but run it where Docker is installed
docker compose build                       # builds both images
docker compose up -d                       # starts the stack
docker compose ps                          # both services should report (healthy)
curl -fsS http://127.0.0.1:8080/api/v1/health
docker compose logs --tail=50 backend      # the startup banner should say auth is on and the data dir is /data
docker compose down
```

If any of those fail, the failure is in the image layer or the runtime wiring, which this environment cannot reach.

## Reverse proxy with TLS

Three examples live in `deploy/reverse-proxy/`: `nginx.conf` (a complete nginx configuration), `Caddyfile`, and
`traefik.yml` plus `traefik-dynamic.yml`. Each terminates TLS in front of the bundled frontend, sends HSTS and the same
security headers the container's nginx sends, allows at least the application's upload limit, redirects plain HTTP, and
forwards the client address the way the application can trust: appended to `X-Forwarded-For`, never taken from the
client. The application reads only the last entry of that header, which is the one the proxy wrote.

Set `NETSHIELD_COOKIE_SECURE=on` and `NETSHIELD_TRUST_PROXY=on` on the backend when one of these is in front of it. The
second is only safe while the backend is not published directly - the Compose file does not publish it.

**Caddy was run for real on 2026-12-29** (Caddy v2.11.9, unprivileged uid 1000; the app on 127.0.0.1:8000 behind it on
:8443, with a certificate from `scripts/make_self_signed_cert.sh`). Proven by `curl` through it: `caddy validate` accepts
the file; TLS completes with HTTP/2 negotiated and the certificate verified against that file; `/api/v1/health` and `/`
return 200 with `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, the application's CSP, no `Server` header and `Via: 1.1 Caddy`;
a 120 MB POST is refused with 413 by `request_body max_size 110MB`; and a forged `X-Forwarded-For` is replaced by
Caddy's own entry, so the application's per-address login throttle keys on the address Caddy appended (25 bad logins
through the proxy throttle it and a different forged value is still throttled, while the same forged value sent straight
to the app with `NETSHIELD_TRUST_PROXY=on` is honoured). Two claims remain **unproven here**: the plain-HTTP redirect,
because the automatic redirect listener has to bind :80 and uid 1000 cannot (`ip_unprivileged_port_start=1024`), which is
why the test config added `auto_https disable_redirects`; and TLS with a publicly trusted certificate, since only a
self-signed one can be generated here. **nginx and Traefik were not loaded**: neither binary exists in this environment.
What
`backend/tests/test_reverse_proxy_assets.py` does check is the safety properties above, plus that every example says it
was not run and names its own validation command. Finish them on a machine that has the binary:

```bash
nginx -t -c deploy/reverse-proxy/nginx.conf                 # syntax and includes
caddy validate --config deploy/reverse-proxy/Caddyfile      # parse and adapt
docker run --rm -v "$PWD/deploy/reverse-proxy:/etc/traefik:ro" \
  traefik:v3.1 --configFile=/etc/traefik/traefik.yml        # a bad static or dynamic key fails at startup
```

Then send one request through it and check the backend logs the client address from the proxy rather than the proxy's
own address.

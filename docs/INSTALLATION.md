# Installation

Requirements: Python 3.11+ (developed on 3.13), no other runtime dependencies beyond `backend/requirements.txt`. The frontend has no build step.

## Native (recommended; the only way to use live capture)

```bash
make install                      # venv + pinned dependencies (needs network)
make run                          # http://127.0.0.1:8000  (API and UI)
```

Without make:

```bash
cd backend
pip install -r requirements.txt
python -m app.main                # NETSHIELD_* variables: see ../.env.example
```

Open <http://127.0.0.1:8000>. **Sign-in is on by default.** On first start NetShield creates the user `admin`:

- if `NETSHIELD_ADMIN_PASSWORD` is set (10+ characters) that is the password; otherwise a random one is generated, printed once in the server log and written to `<data dir>/initial_admin_password.txt` (mode 0600);
- either way, the admin must choose a new password at first sign-in. Delete the file afterwards.

Create named accounts in **Settings -> Users and roles** (viewer / analyst / admin). For anything beyond one machine, serve NetShield over HTTPS: built in with `NETSHIELD_TLS_CERT` and `NETSHIELD_TLS_KEY` (a lab certificate: `scripts/make_self_signed_cert.sh host-or-ip ...`), or behind a proxy with `NETSHIELD_COOKIE_SECURE=on` (see [SECURITY](SECURITY.md)). Each user can turn on two-step verification in Settings. `NETSHIELD_AUTH=off` exists for a single-user laptop and is refused on non-loopback addresses.

Data is stored under `NETSHIELD_DATA_DIR` (default `./data` relative to where you start it; `make run` uses `data/runtime`).

### Live capture permissions

Run the web app as a normal user and give the capture helper just the capability it needs, for example:

```bash
sudo setcap cap_net_raw+ep "$(readlink -f "$(which python3)")"   # affects every script run by that interpreter
# or, narrower: allow passwordless sudo for the helper only and set
export NETSHIELD_CAPTURE_HELPER_PREFIX="sudo -n"
```

If neither is in place the Capture Manager shows "Live capture is unavailable" with the reason, and offline analysis keeps working.

## Docker

```bash
cp .env.example .env
docker compose config -q          # validate
docker compose up -d --build      # UI on http://127.0.0.1:8080
docker compose logs -f
docker compose down
```

**Status: written but NOT built or run.** The environment this project was developed in had a Docker CLI but no daemon, so `docker compose config` is the only Docker check that was performed. Treat the first `docker compose up --build` as a test of the Docker files. Docker support is offline PCAP analysis only; live capture in a container is deliberately not provided (see LIMITATIONS.md).

## Tests

```bash
pip install -r backend/requirements-dev.txt
make test
```

Browser tests need Playwright's Chromium; they skip with a reason if it cannot launch.

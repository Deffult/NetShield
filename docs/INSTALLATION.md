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

## Air-gapped / offline install

A host with no internet needs every wheel on the machine before the install starts. Two scripts do that, and both are
built so a missing piece fails loudly instead of half-installing.

**On a machine that has the internet**, build the bundle:

```bash
python3 scripts/offline_bundle.py build --download --wheelhouse /tmp/wheels --out netshield-offline-1.0.0.tar.gz
```

That runs `pip download --only-binary=:all:` for `backend/requirements.txt` into the wheelhouse and then assembles a
tarball containing the application tree, the wheelhouse, `MANIFEST.sha256` (a checksum of every file) and `BUNDLE.json`.
It refuses to build when a pinned requirement has no wheel, naming the requirement: a bundle missing one wheel is a bundle
that fails on the air-gapped host at the worst moment.

**On the air-gapped host**, install from the bundle:

```bash
sudo ./scripts/install-offline.sh --bundle netshield-offline-0.1.0.tar.gz
```

In order, it verifies every file against `MANIFEST.sha256` (refusing and naming the file if one differs), checks that
every pinned requirement has a wheel **before creating anything**, then creates the virtualenv and installs with
`pip --no-index --find-links wheelhouse`. `--no-index` is the guarantee: pip cannot reach an index even if the host has a
network. `--venv-only` stops after the runtime, which is how the offline path is tested here; `--dry-run` prints every
step and changes nothing.

**What is proven and what is not.** The install path is tested with the network namespace removed (`unshare -rn`): the
tests build a real wheel, build a bundle, install it into a fresh virtualenv with no route to anywhere, and import the
installed package; they also assert that a missing wheel is refused by name before a virtualenv exists, and that a tampered
bundle is refused by file name. **Not executed here:** the privileged remainder of `install-offline.sh` (service user,
systemd unit, starting the service) and `build --download` against PyPI, because this environment has no PyPI access and
no init system. The bundle covers the native install; it does not produce a container image.

**Status: written but NOT built or run.** The environment this project was developed in had a Docker CLI but no daemon, so `docker compose config` is the only Docker check that was performed. Treat the first `docker compose up --build` as a test of the Docker files. Docker support is offline PCAP analysis only; live capture in a container is deliberately not provided (see LIMITATIONS.md).

## Tests

```bash
pip install -r backend/requirements-dev.txt
make test
```

Browser tests need Playwright's Chromium; they skip with a reason if it cannot launch.

## First run

After the service starts, sign in as the bootstrap administrator (the password is in the environment file; `install.sh`
generates it and prints where it is, not what it is). The app then shows a **Setup** page that reports three steps,
each checked against the server rather than remembered by the page:

| Step | Done when | What it calls |
|---|---|---|
| Change the generated administrator password | no administrator account still has `must_change` set | `POST /api/v1/auth/change-password` |
| Choose how long data is kept | settings have been saved at least once | `PATCH /api/v1/settings` |
| Analyse a sample capture | a capture has reached `analyzed` | `POST /api/v1/setup/sample` |

The last step analyses a capture that ships with the product (`data/samples/01_normal_browsing.pcap`), so a fresh
install can prove end to end that parsing, detection and persistence work without the operator first finding a PCAP.
The endpoint answers `202` with the job id and the capture id and says the work is **queued**; the page links to the
capture and does not guess when it finishes. A finished analysis is what flips the step, not the request.

What the wizard cannot do, and says so: the **data directory**. `NETSHIELD_DATA_DIR` is read at startup, so moving it
means stopping the service, editing `/etc/netshield/netshield.env` and starting it again. The page shows the path in use
and the instruction instead of offering a field that would change nothing.

`GET /api/v1/setup` is admin-only: it reports the data directory path and can queue work.


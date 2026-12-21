# flamejob (Python)

A distributed [hashcat](https://hashcat.net) job queue: a control plane with a web
dashboard, REST API and PostgreSQL store, and GPU agents that run the work. Python 3.10+
port of [nc-intezra/flamejob](https://github.com/nc-intezra/flamejob), level with its
**v2.7.3** release.

Both versions speak the same API, agent protocol, database schema and file formats. You can
point this server at an existing flamejob database, keep the enrolled agents, and go back.

| Command | What it is |
|---|---|
| `flamejobd` | control plane: API on 8443, dashboard on 9443 |
| `fj-agent` | GPU worker (Linux, Windows) |
| `fj` | command-line client |
| `flamejob-tui` | terminal dashboard |

## Install

Needs Python 3.10+, PostgreSQL 16+, and hashcat wherever jobs run.

```bash
sudo deploy/install.sh server      # control plane: /opt/flamejob, systemd unit, keys, config
sudo deploy/install.sh agent       # GPU worker
```

Set `[database].dsn` in `/etc/flamejob/flamejob.toml` and start `flamejob-server`. It
creates its tables and a `superadmin` account whose password it logs once (or takes from
`FJ_BOOTSTRAP_PASSWORD`). Then, for each worker:

```bash
fj login --user superadmin
curl -X POST https://HOST:8443/admin/agent-claims -H "authorization: Bearer $(cat ~/.config/flamejob/token)" \
     -H 'content-type: application/json' -d '{"name": "rig-1"}'      # a one-time claim token
```

Put the token and server URL in `/etc/flamejob-agent/agent.env` and start `flamejob-agent`.
`sudo fj-agent setup-xorg` sets up fan control on a headless box. For a single machine
without agents, leave `[scheduler].runner = "local"`; for a fleet set it to `"remote"`.

If the server's certificate comes from a private CA, give agents `--ca-bundle` (or
`FJ_AGENT_CA_BUNDLE`). `fj` and `flamejob-tui` use the system's certificates; set
`SSL_CERT_FILE` to point them at another file.

There is also a `Dockerfile` and `deploy/docker-compose.yml` for the control plane.

## Moving from the Rust server

1. Back up the database.
2. Stop the Rust `flamejobd`. **Never run both schedulers on one database:** the Rust server
   doesn't take the lock that keeps a second one out, and jobs would be dispatched twice.
3. Start this one with the same `flamejob.toml` (or `FJ_*` environment) and data directory.

Passwords, sessions, API keys, encrypted plaintexts and agent certificates carry over. Rust
agents keep working; upgrade them when convenient. To go back, swap the services again.

It refuses to start with a published default `jwt_secret`, or with a
`plaintext_key_file` it can't read. The Rust server accepts both silently; the message says
what to do.

[docs/parity-v2.7.3.md](docs/parity-v2.7.3.md) lists everything that deliberately behaves
differently, including defects of the Rust release that are fixed here.

## Layout

| Package | Contents |
|---|---|
| `flamejob_core` | roles, states, hashcat error diagnosis, runner types |
| `flamejob_api` | request/response models and the agent protocol |
| `flamejob_db` | connection pool and migrations (`migrations/`, identical to Rust's) |
| `flamejob_runner` | runs hashcat; host and GPU telemetry |
| `flamejob_server` | API, scheduler, agent hub, directory login, cloud autoscaler, dashboard |
| `flamejob_agent`, `flamejob_client`, `flamejob_cli`, `flamejob_tui` | the worker and the clients |

Where to start in the server: `submit.py` (every job enters here), `hcargs.py` (which
hashcat arguments are allowed), `scheduler.py` (hands out work; its decisions are pure
functions in `fill_plan.py`, `reservoir.py` and `fairness.py`), `hub.py` (connected
agents) and `runtime.py` (one leader per database).

## Develop

```bash
uv venv && source .venv/bin/activate && uv pip install -e '.[dev]'
ruff check src tests tools && mypy
FLAMEJOB_TEST_DSN=postgres://flamejob@localhost/postgres pytest
```

Without `FLAMEJOB_TEST_DSN` the database tests are skipped; without a working hashcat (a CPU
with `pocl-opencl-icd` will do) so are the ones that really crack hashes.

`tools/conformance/` checks the port against the Rust source and binary: `compare.py` fuzzes
the pure logic, `api_diff.py` replays API calls against both servers, and `soak.py`
checks that the scheduler skips nothing while agents fail and the server restarts.

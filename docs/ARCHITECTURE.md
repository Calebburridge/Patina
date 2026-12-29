# Architecture

Patina is one Python process with an embedded database. The browser talks to it over HTTP and WebSockets.

```text
browser ── HTTP/WebSocket ── app.py ── api.py ──┬── core.py ── db.py (SQLite)
                             (guard)            │      │
                                                │      ├── vault.py (encryption)
                                                │      └── driver.py ── drivers/*.yaml
                                                ├── jobs.py ── ops.py ── session.py ── transport.py ── device
                                                └── terminal.py ──────────────────────┘
scheduler.py ── jobs.py          alerts.py ── email, webhook
```

| Module | Job |
|---|---|
| `app.py` | Assembles the server. Blocks requests from other sites and unknown host names, and sets a strict content policy |
| `api.py` | Every endpoint, with its role check. Masks config text before it leaves |
| `core.py` | Joins the database, vault and drivers. Decides whether a capture is a new version |
| `jobs.py` | Runs work on many devices: batches, canary, failure limit, cancel, recovery after a crash |
| `ops.py` | Takes one backup, and makes one change with the platform's safety net |
| `session.py` | Logs in, learns the prompt, runs commands, handles pagers and confirmation prompts |
| `transport.py` | SSH and Telnet connections, algorithms and host keys |
| `restore.py` | Works out the lines that turn one config into another |
| `diffing.py`, `textproc.py` | Diffs, noise filters, masking, finding errors in output |
| `compliance.py`, `discovery.py`, `scheduler.py`, `cron.py`, `alerts.py` | What their names say |
| `web/` | The interface: Preact and htm, plain files, no build step |

`patina_sim` simulates the devices. It never imports anything from `patina`. If both shared their patterns, the tests would
prove nothing.

## A backup

1. Connect, check the host key, log in, get past banners, and learn the exact prompt.
2. Turn paging off. If the device ignores that, answer the pager and remove its traces.
3. Run the platform's commands. Each must end at the learned prompt.
4. Prove the output complete with the driver's method: an end marker, balanced braces, or two reads that match. Check that
   required lines exist, that no error text is in it, and that it did not shrink sharply.
5. Filter noise and compare with the last version. Store a new version if it differs.

A failure at any step stores nothing and records the reason on the device.

## A push

1. `POST /api/plans/push` fills in the variables and stores an encrypted plan. The answer lists every line for every device,
   with the commands Patina adds. A test on every platform compares that list with what is really sent.
2. `POST /api/plans/{id}/run` needs the exact device count and works once.
3. For each device: back up, check that the safety net is still the one shown, arm it, send the lines one at a time, and read
   each answer for errors.
4. Log in again on a new connection. Only then is the change confirmed, on platforms that wait for it.
5. Save if chosen, back up again, and show the difference.

| Result | Meaning |
|---|---|
| OK | Every line was accepted, a new login worked, and the second backup was taken |
| Failed | Something was rejected. The message says what, and whether earlier lines are still active |
| Reverted | It failed, and the device is back as it was |
| Unknown | Patina cannot prove the state, for example because it was cut off. Check the device |
| Skipped | Nothing was sent, usually because the first backup failed |

If Patina itself is killed during a push, the next start marks that device Unknown and names the last line sent.

## Data and secrets

SQLite in WAL mode, with one writer at a time. Configs, credentials, job payloads, session recordings and channel secrets are
encrypted with AES-256-GCM. The master key is in `patina.key`, never in the database. User passwords are hashed with scrypt, and
sessions are stored as hashes. Host names, addresses, templates and the audit log are not encrypted, so do not put secrets in
templates. Use a variable that you fill in for the push.

Configs are masked on the server. An operator can ask for the real text, which is audited.

Threats this does not cover: someone with access to your account on the computer, who can read the key file, and a
malicious admin.

## Tests

| Command | Covers |
|---|---|
| `python -m pytest -n 8 -m "not ui and not scale"` | Sessions, faults, changes, restores and the API, on 11 simulated device types |
| `python -m pytest -m ui` | The interface in a real browser. Set `PATINA_BROWSER=msedge` to use Edge, or run `playwright install chromium` |
| `python -m pytest -s -m scale` | The real program: 500 devices, and killing it during a backup and a push |

Set up a development environment with `python -m venv .venv`, then `pip install --require-hashes -r requirements-dev.txt`.

## Dependencies

`pyproject.toml` lists what Patina needs. `requirements.txt` and `requirements-dev.txt` pin exact versions with hashes for every
platform. To update them, use [uv](https://docs.astral.sh/uv/) with a date about a week ago:

```sh
uv pip compile pyproject.toml --universal --python-version 3.12 --generate-hashes --exclude-newer 2026-12-20 \
  --custom-compile-command "see docs/ARCHITECTURE.md, Dependencies" -o requirements.txt
```

Add `--extra dev` and `-o requirements-dev.txt` for the second file. Then run the tests, and
`pip-audit --require-hashes --disable-pip -r requirements.txt`.

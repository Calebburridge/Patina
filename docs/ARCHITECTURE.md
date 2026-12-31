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
| `demo.py` | Deletes the demo's data and key, before and after every demo |
| `frameworks.py` | Frameworks, their controls, and the rules that go with them |
| `brand.py` | Company name and logo |
| `updates.py` | Looks for a new release, downloads it, and hands over to `scripts/launch.py` |
| `compliance.py`, `discovery.py`, `scheduler.py`, `cron.py`, `alerts.py` | What their names say |
| `web/` | The interface: Preact and htm, plain files, no build step |

`patina_sim` simulates the devices. It never imports anything from `patina`. If both shared their patterns, the tests would
prove nothing.

## An update

`updates.py` downloads the release and its packages while Patina runs. It then writes `runtime/update.json` and stops with exit code 75.
`scripts/launch.py` copies the database, moves the clone forward, and starts the new version. **The new version deletes
`update.json` once its server answers.** That is how the launcher knows that it works. If the file is still there when the program
ends, the launcher puts the database and the old version back. Every later release has to keep this agreement.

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
encrypted with AES-256-GCM. User passwords are hashed with scrypt, and sessions are stored as hashes. Host names, addresses, templates and the audit log are not encrypted, so do not put secrets in
templates. Use a variable that you fill in for the push.

Configs are masked on the server. An operator can ask for the real text, which is audited.

**The master key** (`keystore.py`) is never in the database or its folder. Patina looks for it in this order:

1. A systemd credential named `patina-master-key`, or the `PATINA_MASTER_KEY` environment variable
2. Windows Credential Manager, or the Linux desktop keyring through `secret-tool`
3. A private file in `~/.config/patina/keys`, if the system has no keystore. Patina says so at start and under Settings

A `patina.key` file from Patina 1.0 is moved to the keystore at the first start, then overwritten and deleted.

**Device logins** (`secret.py`, `transport.py`) stay encrypted until a device asks for them. For SSH that is after its host key
has been checked. The password is decrypted into a buffer, sent, and overwritten with zeros when the login finishes. The enable
password is handled the same way. Patina never logs them, and removes them from device messages it quotes. On Windows, crash
reports leave out Patina's memory. On Linux, core dumps are off, and other programs of the same user cannot read its memory.

What cannot be guaranteed:

- **Copies inside libraries.** Python, AsyncSSH and OpenSSL make short-lived copies that Patina cannot overwrite. They are
  released at once, and a memory scan found none after login (see VERIFICATION.md). An SSH key avoids sending a password at all.
- **Typing a password in.** The browser and the web server hold it until the request ends.
- **The master key in memory.** Patina needs it for as long as it runs.
- **Your own account.** Software running as you can ask the keystore for the key. To prevent that, run Patina under its own
  account. A malicious admin is not covered either.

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

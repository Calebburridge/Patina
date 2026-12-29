# Patina: notes for whoever works on this repo

Patina is a multi-vendor network configuration manager. Python 3.12+, FastAPI, SQLite, AsyncSSH.
The UI is Preact + htm, shipped as plain files with no build step.

## Commands

- Run the demo: `patina.cmd demo` (Windows) or `./patina.sh demo` (Linux/WSL)
- Tests: `python -m pytest -n 8`. Use `-m scale` for the 500-device and kill tests, and `-m ui` for browser tests
  (`PATINA_BROWSER=msedge` uses Edge). See docs/ARCHITECTURE.md for setting up a development environment
- Lint: `ruff check .`

## Rules

- **Never connect to anything but the simulator** (127.x addresses) while developing or testing.
- `patina_sim` must never import from `patina`. Shared patterns would make the tests prove nothing.
- Platform differences belong in `patina/drivers/*.yaml`, not in Python.
- A capture that is not proven complete is a failure. Never store it, never soften that check.
- Never report a push as successful without parsing the output for errors and logging in again.
- Whatever will be sent to a device must be shown in the preview first, exactly. If `ops.py` sends a new command, `ops.framing` has to list it.
- Device logins stay a `Secret` until the login needs them. Use `with secret.use()`, never turn one into a `str`, and never log one.
- Tests never touch the computer's keystore. `conftest.py` sets `PATINA_KEYSTORE`; only `test_the_real_keystore` uses it.
- Secrets go through `vault.py`. Mask configs with `Masker` before they leave the API, unless an operator
  asks to reveal them, which is audited.
- A demo is deleted before it starts and after it ends (`demo.py`). Never add a way to keep one, and never read the user's.
- User-supplied regexes always run with a timeout (`regex` module, `RE_TIMEOUT`).
- `patina/web/vendor` holds third-party files. Update `THIRD_PARTY_NOTICES.md` with them.
- The repo uses Git's SHA-256 object format. `actions/checkout` must be v6.1 or later.
- Record ambiguous calls in `DECISIONS.md`. Keep `PROGRESS.md` current.

# Patina

Patina runs beside a stock Oxidized install and adds login with roles, compliance
checks, approved config pushes and rollback. **The full spec is [docs/SPEC.md](docs/SPEC.md).
Read it before changing anything; it is the source of truth.**

## Current phase

**Phase 0: Scaffolding.** Do not start Phase 1 until Phase 0's acceptance criteria
pass (CI green, `docker compose up` serves the health page) and Caleb has reviewed it.

## Hard rules (from the spec)

- The **Safety requirements** section of docs/SPEC.md is non-negotiable. Every rule is
  enforced on the server and has a test that shows it blocking the unsafe case. If a rule
  blocks a design choice, stop and ask; never work around it.
- **Never connect to a real network device** from development, tests or CI. Use mocks or a
  fake SSH server. Test configs are generated with fake secrets and hostnames; never commit
  a real config from any deployment.
- **Nothing site-specific in code.** Hostnames, IPs, protected devices, email settings, the
  identity provider and maintenance windows belong in deployment config or the Admin UI.
  JCHC is the reference deployment, not a hardcoded target.
- Build in phase order. Don't add vendors, features or dependencies beyond the current phase
  without asking. Push code isn't written until Phase 3.
- Keep dependencies few and mainstream, and **fully pinned** in `requirements.txt` (runtime)
  and `requirements-dev.txt` (tooling). Both install with `pip install --no-deps`, so every
  transitive dependency must be listed.
- Where the spec is ambiguous, ask. Open items are under "Open decisions" in the spec.
- Secrets never appear in the database (except the encrypted TOTP secret), logs, the audit
  trail, the UI, error messages or git. Settings hold only the *paths* of Docker secrets.

## Layout

- `app/settings.py` loads `settings.yaml`, `push_allowlist.yaml` and `protected_devices.yaml`
  from `PATINA_CONFIG_DIR` once at startup and refuses to start on anything invalid.
  `PUSH_ENABLED` comes only from the environment and defaults to false.
- `app/audit/` holds the append-only `audit_event` table (ORM guard plus SQLite triggers) and
  the RFC 5424 syslog sender. Use `AuditLog.record(...)` for every audited event.
- `app/cli.py` is the `patina` command (`check-config`, `migrate`, `serve`, `worker`).
  `serve` always binds 127.0.0.1; nginx shares the container's network namespace.
- `migrations/` holds Alembic migrations, run programmatically by `app/migrate.py`.
- `worker/` is the background worker (idle until Phase 3).
- `deploy/` holds the nginx config and an example Oxidized config. Deployment copies of
  config, TLS material and secrets live outside git (by default under `./local/`).

## Commands

```sh
pip install --no-deps -r requirements-dev.txt
ruff check . && ruff format --check .
mypy --strict app worker
pytest                     # coverage gate: 75% overall (90% on push/, changes/, auth/ later)
scripts/smoke-test.sh      # needs Docker: compose up, health page over TLS
```

Some settings tests use POSIX paths and are skipped on Windows; CI runs them on Linux.

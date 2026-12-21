# Patina

Patina is a small web app that runs beside an unmodified [Oxidized](https://github.com/ytti/oxidized)
install. It adds login with roles, compliance checks, approved config pushes and rollback to an
earlier saved version. Oxidized stays stock and remains the only component that pulls configs.

See [docs/SPEC.md](docs/SPEC.md) for the full design. **Status: Phase 0 (scaffolding).** Patina
currently serves a health page only; it cannot change any device.

## Running locally with Docker Compose

Deployment files live outside git. By default Compose looks under `./local/` (ignored by git);
override with `PATINA_CONFIG_DIR`, `PATINA_TLS_DIR` and `OXIDIZED_CONFIG_DIR`.

```sh
mkdir -p local/config local/tls local/oxidized
cp config/settings.example.yaml        local/config/settings.yaml          # then fill in every <placeholder>
cp config/push_allowlist.example.yaml  local/config/push_allowlist.yaml
cp config/protected_devices.example.yaml local/config/protected_devices.yaml
cp deploy/oxidized/config.example      local/oxidized/config              # Oxidized's own config
touch local/oxidized/router.db
# TLS: your certificate as local/tls/fullchain.pem and local/tls/privkey.pem
docker compose up -d --build
curl -k https://localhost/health
```

Patina refuses to start if a setting is missing, invalid or still a placeholder, or if a secret
file an enabled feature needs is missing. Check config without starting:
`docker compose run --rm patina patina check-config`.

`PUSH_ENABLED` defaults to `false`. Leave it that way: push code does not exist until Phase 3.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install --no-deps -r requirements-dev.txt
ruff check . && ruff format --check . && mypy --strict app worker && pytest
```

Tests never touch real network devices.

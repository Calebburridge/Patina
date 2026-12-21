#!/usr/bin/env bash
# Phase 0 acceptance: `docker compose up` serves the health page over TLS.
# Uses throwaway config, a self-signed cert and no real devices. Needs Docker,
# curl and openssl. Run from anywhere: scripts/smoke-test.sh
set -euo pipefail
cd "$(dirname "$0")/.."

project=patina-smoke
work=$(mktemp -d)
cleanup() {
  docker compose -p "$project" logs --no-color patina nginx > "$work/compose.log" 2>&1 || true
  docker compose -p "$project" down -v --remove-orphans > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

export PATINA_CONFIG_DIR="$work/config" PATINA_TLS_DIR="$work/tls" OXIDIZED_CONFIG_DIR="$work/oxidized"
mkdir -p "$PATINA_CONFIG_DIR" "$PATINA_TLS_DIR" "$OXIDIZED_CONFIG_DIR"

cat > "$PATINA_CONFIG_DIR/settings.yaml" <<'YAML'
oxidized: {api_url: "http://oxidized:8888", repo_path: /data/oxidized/configs.git}
auth:
  local: {enabled: true}
  oidc: {enabled: false}
syslog: {host: 127.0.0.1, port: 514, protocol: udp}
email:
  method: smtp
  from: patina@example.org
  to: [netops@example.org]
  smtp: {host: smtp.example.org, port: 25, auth: none}
compliance: {nightly_cron: "0 2 * * *", poll_minutes: 5}
push:
  revert_timer_default_minutes: 5
  revert_timer_min_minutes: 3
  revert_timer_max_minutes: 15
  max_devices_per_request: 10
  max_backup_age_hours: 24
YAML
cp config/push_allowlist.example.yaml "$PATINA_CONFIG_DIR/push_allowlist.yaml"
cp config/protected_devices.example.yaml "$PATINA_CONFIG_DIR/protected_devices.yaml"
sed -e 's/<[^>]*>/example/g' deploy/oxidized/config.example > "$OXIDIZED_CONFIG_DIR/config"
: > "$OXIDIZED_CONFIG_DIR/router.db"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -keyout "$PATINA_TLS_DIR/privkey.pem" -out "$PATINA_TLS_DIR/fullchain.pem" 2> /dev/null
chmod -R a+rX "$work"

docker compose -p "$project" up -d --build

echo "waiting for https://localhost/health ..."
for _ in $(seq 60); do
  if body=$(curl -skf https://localhost/health); then break; fi
  sleep 2
done
echo "health: ${body:-<none>}"
[[ "${body:-}" == *'"status":"ok"'* ]] || { echo "FAIL: health page not served"; cat "$work/compose.log" 2>/dev/null; exit 1; }

headers=$(curl -skI https://localhost/)
grep -qi '^strict-transport-security:' <<< "$headers" || { echo "FAIL: no HSTS header"; exit 1; }
curl -sI http://localhost/ | grep -q '^HTTP/1.1 301' || { echo "FAIL: http does not redirect"; exit 1; }
curl -sk https://localhost/ | grep -q 'push-disabled-banner' || { echo "FAIL: push banner missing"; exit 1; }
if curl -s --max-time 3 http://localhost:8000/health > /dev/null; then
  echo "FAIL: the app is reachable on port 8000 from the host"; exit 1
fi
if curl -s --max-time 3 http://localhost:8888/nodes.json > /dev/null; then
  echo "FAIL: oxidized-web is reachable from the host"; exit 1
fi
echo "smoke test passed"

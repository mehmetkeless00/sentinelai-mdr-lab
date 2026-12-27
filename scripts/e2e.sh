#!/usr/bin/env bash
# Browser tests against a real API, worker, database and production build of the UI.
# Uses its own database (sentinel_e2e) and ports, so development data is not changed.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
api=8100; web=3100
for port in $api $web; do
  if curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$port"; then echo "Port $port is in use" >&2; exit 1; fi
done
log="$root/.local/e2e"; mkdir -p "$log"
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true' EXIT

if [ -z "${SENTINEL_E2E_DATABASE_URL:-}" ]; then "$root/scripts/dev_db.sh" start; fi
secret() { python3 -c "import secrets; print(secrets.token_urlsafe(18))"; }
export SENTINEL_ENV=demo SENTINEL_LLM_PROVIDER=none
export SENTINEL_DATABASE_URL="${SENTINEL_E2E_DATABASE_URL:-postgresql+psycopg://sentinel@127.0.0.1:5544/sentinel_e2e}"
export SENTINEL_ALLOWED_ORIGINS="http://localhost:$web"
SENTINEL_DEMO_ADMIN_PASSWORD="$(secret)"; SENTINEL_DEMO_ANALYST_PASSWORD="$(secret)"; SENTINEL_DEMO_VIEWER_PASSWORD="$(secret)"
export SENTINEL_DEMO_ADMIN_PASSWORD SENTINEL_DEMO_ANALYST_PASSWORD SENTINEL_DEMO_VIEWER_PASSWORD

( cd "$root/backend"
  .venv/bin/python -m alembic downgrade base
  .venv/bin/python -m alembic upgrade head
  .venv/bin/python -m app.cli bootstrap
  .venv/bin/python -m app.cli seed ) > "$log/setup.log" 2>&1 &
setup=$!
if [ "${SKIP_BUILD:-}" != 1 ]; then ( cd "$root/frontend" && pnpm build ) > "$log/build.log" 2>&1 || { cat "$log/build.log"; exit 1; }; fi
wait $setup || { cat "$log/setup.log"; exit 1; }
cp -R "$root/frontend/.next/static" "$root/frontend/.next/standalone/.next/"

( cd "$root/backend" && exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port $api --no-access-log ) > "$log/api.log" 2>&1 & pids+=($!)
( cd "$root/frontend" && HOSTNAME=127.0.0.1 PORT=$web API_URL="http://127.0.0.1:$api" exec node .next/standalone/server.js ) > "$log/web.log" 2>&1 & pids+=($!)
ready=0
for _ in $(seq 1 60); do
  # Another program may have taken a port during the build. Never test a foreign server.
  for pid in "${pids[@]}"; do
    kill -0 "$pid" 2>/dev/null || { echo "A test server stopped. Is port $api or $web in use?" >&2; tail -n 5 "$log/api.log" "$log/web.log" >&2; exit 1; }
  done
  if curl -sf -o /dev/null --max-time 2 "http://localhost:$web/api/v1/health"; then ready=1; break; fi
  sleep 0.5
done
[ "$ready" = 1 ] || { echo "The test servers did not answer." >&2; exit 1; }
cd "$root/frontend"
BASE_URL="http://localhost:$web" pnpm exec playwright test "$@"

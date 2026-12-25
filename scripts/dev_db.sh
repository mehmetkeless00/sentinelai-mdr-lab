#!/usr/bin/env bash
# Project-local PostgreSQL 16 cluster in .local/pg (port 5544). Other clusters on this
# machine are never touched. Usage: dev_db.sh start|stop|status
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
data="$root/.local/pg"
port="${SENTINEL_DB_PORT:-5544}"
bin="${PG_BIN:-}"
if [ -z "$bin" ]; then
  for candidate in /opt/homebrew/opt/postgresql@16/bin /Library/PostgreSQL/16/bin \
                   /usr/lib/postgresql/16/bin; do
    [ -x "$candidate/initdb" ] && bin="$candidate" && break
  done
fi
[ -n "$bin" ] || { echo "PostgreSQL 16 binaries not found; set PG_BIN" >&2; exit 1; }
export LC_ALL=C

case "${1:-start}" in
  start)
    if [ ! -f "$data/PG_VERSION" ]; then
      mkdir -p "$data"
      "$bin/initdb" -D "$data" -U sentinel -A trust -E UTF8 --no-locale >/dev/null
    fi
    if ! "$bin/pg_ctl" -D "$data" status >/dev/null 2>&1; then
      # Loopback only. shared_buffers stays small for 8 GB machines.
      "$bin/pg_ctl" -D "$data" -l "$root/.local/pg.log" -w start -o \
        "-p $port -c listen_addresses=127.0.0.1 -c unix_socket_directories='' -c shared_buffers=96MB -c max_connections=60" >/dev/null
    fi
    for db in sentinel sentinel_test sentinel_eval sentinel_e2e; do
      "$bin/psql" -h 127.0.0.1 -p "$port" -U sentinel -d postgres -tAc \
        "SELECT 1 FROM pg_database WHERE datname='$db'" | grep -q 1 ||
        "$bin/createdb" -h 127.0.0.1 -p "$port" -U sentinel "$db"
    done
    echo "PostgreSQL ready on 127.0.0.1:$port" ;;
  stop) "$bin/pg_ctl" -D "$data" -m fast stop ;;
  status) "$bin/pg_ctl" -D "$data" status ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac

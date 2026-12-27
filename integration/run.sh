#!/usr/bin/env bash
# Runs the framework tests: Express with 2 cluster worker processes and Fastify with 3, each
# answering 400 requests, 16 at a time, on the event loop (/sign) and from worker threads with
# their own Core (/sign-thread). With PostgreSQL (PQCA_TEST_PG_HOST, PQCA_TEST_PG_PORT,
# PQCA_TEST_PG_CA_FILE), every request also protects and opens a field with Engine, as its own
# database user.
#
# Needs PQCA_LIBRARY, and `npm ci --ignore-scripts` in this folder (package-lock.json: versions
# pinned, at least two weeks old, resolved with npm install --before).
#   PQCA_LIBRARY=rust/target/debug/libpqc_agility.so integration/run.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${PQCA_LIBRARY:?set PQCA_LIBRARY to the built native library}"

if [ -n "${PQCA_TEST_PG_HOST:-}" ]; then
  for role in POL:pqca_pol:pol PROV:pqca_prov:prov DB:pqca_rt:rt; do
    IFS=: read -r prefix user word <<<"$role"
    for setting in HOST=$PQCA_TEST_PG_HOST PORT=$PQCA_TEST_PG_PORT USER=$user PASSWORD=$word-test-only \
      CA_FILE=$PQCA_TEST_PG_CA_FILE APP_SCHEMA=app_service_example ACTOR_ID=0190f1a2-0000-7000-8000-000000000001; do
      export "PQCA_${prefix}_${setting}"
    done
  done
  PQCA_IT_ORG=$(node setup.mjs)
  export PQCA_IT_ORG
  echo "field policy ready for tenant $PQCA_IT_ORG"
fi

server=""
stop() { [ -n "$server" ] && kill "$server" 2>/dev/null && wait "$server" 2>/dev/null; server=""; }
trap stop EXIT
start() {
  WORKERS=$1 node server.mjs "$2" >/tmp/pqca-server.log 2>&1 &
  server=$!
  for _ in $(seq 1 60); do
    grep -q "all workers listening" /tmp/pqca-server.log && return
    sleep 1
  done
  cat /tmp/pqca-server.log; exit 1
}
check() { MIN_PROCESSES=$1 node check.mjs http://127.0.0.1:18120 "${@:2}" || { cat /tmp/pqca-server.log; exit 1; }; }

echo "== Express, 2 cluster workers"
start 2 express
check 2 /sign /sign-thread
stop

echo "== Fastify, 3 cluster workers"
start 3 fastify
check 3 /sign /sign-thread
stop
echo "ok"

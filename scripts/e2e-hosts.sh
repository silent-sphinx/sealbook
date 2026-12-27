#!/usr/bin/env bash
# Runs the live-server scenario (fixtures/live/scenario.json) through Android's
# native library under a JVM, against a real sealbook-server over its
# post-quantum TLS.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
app="${SEALBOOK_APP_DIR:-$root/../sealbook-app}"
port="${SEALBOOK_E2E_PORT:-18943}"

cargo build -q -p sealbook-server --manifest-path "$root/Cargo.toml"

# A server for each class, so that one's sign-ins do not count towards the
# per-address limit the other meets.
run() {
  data="$(mktemp -d)"
  SEALBOOK_BIND="127.0.0.1:$port" SEALBOOK_DATA_DIR="$data" \
    "$root/target/debug/sealbook-server" >"$data/server.log" 2>&1 &
  server=$!

  for _ in $(seq 1 60); do
    [ -f "$data/tls/cert.pem" ] && grep -q "listening on" "$data/server.log" && break
    sleep 0.5
  done
  grep -q "listening on" "$data/server.log" || { cat "$data/server.log"; exit 1; }

  export SEALBOOK_E2E_SERVER="https://127.0.0.1:$port"
  export SEALBOOK_E2E_CERT="$data/tls/cert.pem"
  export SEALBOOK_E2E_DB="$data/sealbook.db"

  (cd "$app" && ./gradlew testDebugUnitTest --offline -q --rerun \
    --tests "com.sealbook.app.$1")
  stop
}

stop() {
  [ -n "${server:-}" ] || return 0
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  rm -rf "$data"
  server=
}
trap stop EXIT

run LiveServerTest
run LiveRotationTest

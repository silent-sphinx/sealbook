#!/usr/bin/env bash
#
# Verifies a backup by actually using it: copies a restored data directory to a
# scratch location, opens every attachment file in it with the storage key, then
# starts a real server against the copy on a spare port and probes it.
#
# The restored directory is what a file-level backup of the data volume holds:
#
#   <restored-dir>/snapshot/sealbook.db   the server's own consistent copy
#   <restored-dir>/blobs/                 attachment files
#   <restored-dir>/tls/                   certificate and key
#
# Usage:
#   sealbook-verify-backup.sh <restored-dir> <storage-key-file> \
#       [sealbook-server-binary] [port]
#
# What it does not check: that a specific account can log in and read its data.
# That needs a password, so do it by hand once after this passes by pointing a
# client at https://127.0.0.1:<port> while the temporary server is up.

set -euo pipefail

BACKUP=${1:-}
KEY=${2:-}
BINARY=${3:-$(command -v sealbook-server || echo ./target/release/sealbook-server)}
PORT=${4:-18443}

if [[ -z $BACKUP || -z $KEY ]]; then
    sed -n '2,22p' "$0" >&2
    exit 2
fi
[[ -f $BACKUP/snapshot/sealbook.db ]] || { echo "no database snapshot in $BACKUP" >&2; exit 1; }
[[ -f $KEY ]] || { echo "no storage key at $KEY" >&2; exit 2; }
[[ -x $BINARY ]] || { echo "no sealbook-server binary at $BINARY" >&2; exit 2; }
KEY=$(cd "$(dirname "$KEY")" && pwd)/$(basename "$KEY")
BINARY=$(cd "$(dirname "$BINARY")" && pwd)/$(basename "$BINARY")

SCRATCH=$(mktemp -d)
SERVER_PID=""
cleanup() {
    [[ -n $SERVER_PID ]] && kill "$SERVER_PID" 2>/dev/null || true
    [[ -n $SERVER_PID ]] && wait "$SERVER_PID" 2>/dev/null || true
    rm -rf "$SCRATCH"
}
trap cleanup EXIT

cp "$BACKUP/snapshot/sealbook.db" "$SCRATCH/sealbook.db"
[[ -d $BACKUP/blobs ]] && cp -R "$BACKUP/blobs" "$SCRATCH/blobs"
[[ -d $BACKUP/tls ]] && cp -R "$BACKUP/tls" "$SCRATCH/tls"
# A restore does not always keep modes, and the server insists on private ones.
if [[ -d $SCRATCH/blobs ]]; then
    mkdir -p "$SCRATCH/blobs/tmp"
    find "$SCRATCH/blobs" -type d -exec chmod 700 {} +
fi
[[ -f $SCRATCH/tls/key.pem ]] && chmod 600 "$SCRATCH/tls/key.pem"

export SEALBOOK_DATA_DIR=$SCRATCH
export SEALBOOK_STORAGE_KEY_FILE=$KEY
export SEALBOOK_SNAPSHOT_INTERVAL=0
unset SEALBOOK_DB SEALBOOK_BLOB_DIR SEALBOOK_TLS_DIR SEALBOOK_ENV

if ! "$BINARY" --verify-storage; then
    echo "restore FAILED: the attachment check did not pass" >&2
    exit 1
fi

echo "starting a temporary server against the restored copy on 127.0.0.1:$PORT"
(
    cd "$SCRATCH"
    SEALBOOK_BIND=127.0.0.1:$PORT "$BINARY" >"$SCRATCH/server.log" 2>&1
) &
SERVER_PID=$!

for _ in $(seq 1 40); do
    if SEALBOOK_BIND=127.0.0.1:$PORT "$BINARY" --health-check 2>/dev/null; then
        echo "restore verified: attachments open and the server answered /health"
        exit 0
    fi
    kill -0 "$SERVER_PID" 2>/dev/null || break
    sleep 0.5
done

echo "restore FAILED; server output follows" >&2
cat "$SCRATCH/server.log" >&2
exit 1

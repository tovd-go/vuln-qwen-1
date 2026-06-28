#!/bin/sh
set -e

MODE="${MODE:-server}"
CONFIG="${CONFIG:-/app/config.yaml}"

case "$MODE" in
    server)
        echo "[vuln] Starting server (config: $CONFIG)"
        exec /app/vuln-server -config "$CONFIG"
        ;;
    worker)
        echo "[vuln] Starting worker (server: ${VULN_WORKER_SERVER_URL:-http://server:8080})"
        exec /app/vuln-worker -config "$CONFIG"
        ;;
    *)
        echo "Unknown MODE: $MODE (expected 'server' or 'worker')"
        exit 1
        ;;
esac

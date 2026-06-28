#!/bin/bash

set -e

echo "Starting Vuln Worker..."

./vuln-worker \
  -config config.yaml \
  -name "worker-$(hostname)" \
  -server http://localhost:8080 \
  -max-tasks 5

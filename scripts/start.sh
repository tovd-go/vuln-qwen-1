#!/bin/bash
set -e

echo "Starting Vuln Platform..."

# Start PostgreSQL with Docker
echo "Starting PostgreSQL..."
docker run -d \
  --name vuln-postgres \
  -e POSTGRES_USER=vuln \
  -e POSTGRES_PASSWORD=vuln123 \
  -e POSTGRES_DB=vuln_platform \
  -p 5432:5432 \
  -v $(pwd)/migrations:/docker-entrypoint-initdb.d:ro \
  postgres:16-alpine

# Wait for PostgreSQL to be ready
echo "Waiting for PostgreSQL to be ready..."
until docker exec vuln-postgres pg_isready -U vuln -d vuln_platform; do
  sleep 2
done
echo "PostgreSQL is ready!"

# Start Redis with Docker
echo "Starting Redis..."
docker run -d \
  --name vuln-redis \
  -p 6379:6379 \
  redis:7-alpine

# Wait for Redis to be ready
echo "Waiting for Redis to be ready..."
until docker exec vuln-redis redis-cli ping; do
  sleep 1
done
echo "Redis is ready!"

# Start NATS with Docker
echo "Starting NATS..."
docker run -d \
  --name vuln-nats \
  -p 4222:4222 \
  -p 8222:8222 \
  nats:2.10-alpine \
  -js

echo "All services started!"
echo ""
echo "Starting Server..."
./vuln-server -config config.yaml &
SERVER_PID=$!

echo "Server PID: $SERVER_PID"
echo "Server is running on http://localhost:8080"
echo ""
echo "To start a worker, run: ./scripts/worker.sh"
echo ""
echo "Press Ctrl+C to stop"

# Wait for interrupt
trap "echo 'Stopping...' && kill $SERVER_PID; docker stop vuln-postgres vuln-redis vuln-nats; docker rm vuln-postgres vuln-redis vuln-nats; exit 0" INT TERM

wait

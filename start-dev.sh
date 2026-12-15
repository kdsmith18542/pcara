#!/bin/bash
# Legacy v1 development startup (opt-in Compose profile only).
# The supported local path is the Rust PCARA CLI; see README.md.

set -euo pipefail

if ! docker info > /dev/null 2>&1; then
    echo "Docker is not running. Please start Docker first."
    exit 1
fi

if [ ! -f .env ]; then
    echo "Creating .env from .env.example..."
    cp .env.example .env
fi

JWT_VALUE="$(grep -E '^JWT_SECRET=' .env | cut -d= -f2- || true)"
if [ ${#JWT_VALUE} -lt 32 ] || [ "$JWT_VALUE" = "your-secret-key-here" ]; then
    echo "JWT_SECRET must be set to a strong value (at least 32 characters; e.g. openssl rand -hex 32)."
    exit 1
fi

echo "Building and starting the legacy v1 Compose profile..."
docker compose -f docker-compose.dev.yml --profile legacy down
docker compose -f docker-compose.dev.yml --profile legacy up --build -d

echo "Waiting for services..."
sleep 10

docker compose -f docker-compose.dev.yml --profile legacy exec -T postgres pg_isready -U pcara_user > /dev/null 2>&1 \
    && echo "PostgreSQL is ready" || echo "PostgreSQL is not ready"
docker compose -f docker-compose.dev.yml --profile legacy exec -T redis redis-cli -a "${REDIS_PASSWORD:-pcara_dev_redis_password}" ping 2>/dev/null | grep -q PONG \
    && echo "Redis is ready" || echo "Redis is not ready"
curl -fsS http://localhost:8081/health > /dev/null && echo "API Gateway is ready" || echo "API Gateway is not ready"
curl -fsS http://localhost:3001 > /dev/null && echo "Frontend is ready" || echo "Frontend is not ready"

echo "Legacy v1 UI: http://localhost:3001  API: http://localhost:8081"
echo "Stop with: docker compose -f docker-compose.dev.yml --profile legacy down"

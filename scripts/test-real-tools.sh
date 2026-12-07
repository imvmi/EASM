#!/bin/sh
set -eu
# Run from the repository root. The database URL must be reachable FROM Docker.
: "${EASM_TEST_DATABASE_URL:?Set a PostgreSQL URL reachable from the container}"
image=${EASM_TEST_IMAGE:-easm:local}
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
mkdir -p bin
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o bin/scanner-linux.test ./internal/scanner
docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN --add-host host.docker.internal:host-gateway \
  -e EASM_TEST_DATABASE_URL -e EASM_REAL_TOOLS=1 \
  -v "$PWD:/workspace:ro" -w /workspace/internal/scanner \
  --entrypoint /workspace/bin/scanner-linux.test "$image" \
  -test.run 'TestRealTools(LocalServices|SYNDiscovery)' -test.v -test.timeout 6m

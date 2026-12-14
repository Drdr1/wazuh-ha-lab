#!/usr/bin/env bash
# Stop the lab and delete its volumes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT/upstream/wazuh-docker/multi-node"
docker compose down -v

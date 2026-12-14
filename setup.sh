#!/usr/bin/env bash
# Bring up the lab cluster: 3 Wazuh indexer nodes, a manager master and
# worker, the dashboard and the agent load balancer.
#
# The cluster itself is Wazuh's own multi-node Docker deployment, cloned
# at a pinned release. This repo adds the failure, the fix, the drill and
# the health check on top of it.
set -euo pipefail

WAZUH_TAG="${WAZUH_TAG:-v4.14.11}"
ROOT="$(cd "$(dirname "$0")" && pwd)"
UPSTREAM="$ROOT/upstream/wazuh-docker"
MULTI="$UPSTREAM/multi-node"

command -v docker >/dev/null || { echo "docker is not installed" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "docker compose v2 is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }

mem_kb="$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
if [ "$mem_kb" -gt 0 ] && [ "$mem_kb" -lt 7500000 ]; then
  echo "warning: less than 8 GB of RAM; three indexer nodes may not start" >&2
fi

# The indexer (OpenSearch) refuses to start below this value.
current="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
if [ "$current" -lt 262144 ]; then
  echo "raising vm.max_map_count from $current to 262144 (needs sudo)"
  sudo sysctl -w vm.max_map_count=262144
fi

if [ ! -d "$UPSTREAM/.git" ]; then
  mkdir -p "$ROOT/upstream"
  git clone --depth 1 --branch "$WAZUH_TAG" https://github.com/wazuh/wazuh-docker.git "$UPSTREAM"
fi

cd "$MULTI"
if [ ! -f config/wazuh_indexer_ssl_certs/root-ca.pem ]; then
  docker compose -f generate-indexer-certs.yml run --rm generator
fi
docker compose up -d

cd "$ROOT"
python3 -m lab.wait_ready
echo "lab is up. Next: make evidence"

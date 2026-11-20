#!/usr/bin/env bash
# Smoke mode: start Juice Shop and DVWA (with its MariaDB) in Docker on this VM,
# bound to 127.0.0.1 only, DVWA at Medium. Both apps sit on internal Docker
# networks with no internet access, behind nginx proxies (lab/juice-proxy.conf,
# lab/dvwa-proxy.conf; the DVWA one also pins the level at Medium). Only the
# proxies are published. Safe to re-run: existing containers
# are replaced. Prints the image digests to pin in config/lab.env.
#
#   ./scripts/start_targets.sh
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"

echo "[targets] pulling images"
docker pull "$JUICE_IMAGE"
docker pull "$DVWA_IMAGE"
docker pull "$DVWA_DB_IMAGE"
DVWA_PROXY_IMAGE="${DVWA_PROXY_IMAGE:-nginx:stable-alpine}"
docker pull "$DVWA_PROXY_IMAGE"

# shellcheck source=targets_lib.sh
source "$REPO/scripts/targets_lib.sh"

echo "[targets] (re)creating networks and containers"
docker rm -f juice-proxy juice-shop dvwa-proxy dvwa dvwa-db >/dev/null 2>&1 || true
for n in juice-net dvwa-net; do docker network rm "$n" >/dev/null 2>&1 || true; done
ensure_networks
create_juice
create_juice_proxy
create_dvwa
create_dvwa_proxy

echo "[targets] waiting for apps"
wait_for "$JUICE_URL"
dvwa_ready

echo "[targets] up. Pin these digests in config/lab.env (both proxies use DVWA_PROXY_IMAGE):"
for c in juice-shop juice-proxy dvwa dvwa-db dvwa-proxy; do
  img="$(docker inspect --format '{{.Config.Image}}' "$c")"
  digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$img" 2>/dev/null || echo "$img")"
  echo "  $c  ->  $digest"
done

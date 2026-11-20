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

echo "[targets] (re)creating containers"
docker rm -f juice-proxy juice-shop dvwa-proxy dvwa dvwa-db >/dev/null 2>&1 || true
# The apps live on INTERNAL networks (no route to the internet), so a server-side
# fetch through an SSRF or remote file inclusion cannot reach outside content.
# Only the two nginx proxies are published to the host, on 127.0.0.1.
for n in juice-net dvwa-net; do
  docker network rm "$n" >/dev/null 2>&1 || true
  docker network create --internal "$n" >/dev/null
done
docker network inspect targets-edge >/dev/null 2>&1 || docker network create targets-edge >/dev/null
port_of() { python3 -c "from urllib.parse import urlparse; import sys; print(urlparse(sys.argv[1]).port or 80)" "$1"; }

docker run -d --name juice-shop --restart unless-stopped --network juice-net \
  "$JUICE_IMAGE" >/dev/null                      # no published port: reachable only via juice-proxy
docker run -d --name juice-proxy --restart unless-stopped --network targets-edge \
  -v "$REPO/lab/juice-proxy.conf:/etc/nginx/conf.d/default.conf:ro" \
  -p "127.0.0.1:$(port_of "$JUICE_URL"):80" "$DVWA_PROXY_IMAGE" >/dev/null
docker network connect juice-net juice-proxy

docker run -d --name dvwa-db --restart unless-stopped --network dvwa-net \
  -e MYSQL_ROOT_PASSWORD=dvwa -e MYSQL_DATABASE=dvwa \
  -e MYSQL_USER=dvwa -e MYSQL_PASSWORD='p@ssw0rd' \
  "$DVWA_DB_IMAGE" >/dev/null

docker run -d --name dvwa --restart unless-stopped --network dvwa-net \
  -e DB_SERVER=dvwa-db -e DEFAULT_SECURITY_LEVEL=medium \
  "$DVWA_IMAGE" >/dev/null                       # no published port: reachable only via dvwa-proxy

docker run -d --name dvwa-proxy --restart unless-stopped --network targets-edge \
  -v "$REPO/lab/dvwa-proxy.conf:/etc/nginx/conf.d/default.conf:ro" \
  -p "127.0.0.1:$(port_of "$DVWA_URL"):80" "$DVWA_PROXY_IMAGE" >/dev/null
docker network connect dvwa-net dvwa-proxy

wait_for() {  # url
  for _ in $(seq 1 90); do
    curl -fsS -o /dev/null --max-time 3 "$1" && return 0
    sleep 2
  done
  echo "[targets] $1 did not come up" >&2; return 1
}
echo "[targets] waiting for apps"
wait_for "$JUICE_URL"
wait_for "$DVWA_URL/login.php"
sleep 5   # give MariaDB a moment after DVWA answers
"$REPO/scripts/dvwa_reset_db.py" "$DVWA_URL"
"$REPO/scripts/check_dvwa_proxy.py" "$DVWA_URL"

echo "[targets] up. Pin these digests in config/lab.env (both proxies use DVWA_PROXY_IMAGE):"
for c in juice-shop juice-proxy dvwa dvwa-db dvwa-proxy; do
  img="$(docker inspect --format '{{.Config.Image}}' "$c")"
  digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$img" 2>/dev/null || echo "$img")"
  echo "  $c  ->  $digest"
done

#!/usr/bin/env bash
# Smoke mode: start Juice Shop and DVWA (with its MariaDB) in Docker on this VM,
# bound to 127.0.0.1 only, DVWA at Medium. Safe to re-run: existing containers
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

echo "[targets] (re)creating containers"
docker rm -f juice-shop dvwa dvwa-db >/dev/null 2>&1 || true
docker network inspect dvwa-net >/dev/null 2>&1 || docker network create dvwa-net >/dev/null

docker run -d --name juice-shop --restart unless-stopped \
  -p 127.0.0.1:3000:3000 "$JUICE_IMAGE" >/dev/null

docker run -d --name dvwa-db --restart unless-stopped --network dvwa-net \
  -e MYSQL_ROOT_PASSWORD=dvwa -e MYSQL_DATABASE=dvwa \
  -e MYSQL_USER=dvwa -e MYSQL_PASSWORD='p@ssw0rd' \
  "$DVWA_DB_IMAGE" >/dev/null

docker run -d --name dvwa --restart unless-stopped --network dvwa-net \
  -e DB_SERVER=dvwa-db -e DEFAULT_SECURITY_LEVEL=medium \
  -p 127.0.0.1:4280:80 "$DVWA_IMAGE" >/dev/null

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

echo "[targets] up. Pin these digests in config/lab.env:"
for c in juice-shop dvwa dvwa-db; do
  img="$(docker inspect --format '{{.Config.Image}}' "$c")"
  digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$img" 2>/dev/null || echo "$img")"
  echo "  $c  ->  $digest"
done

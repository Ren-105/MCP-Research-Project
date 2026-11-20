# Shared container definitions for smoke mode, sourced by start_targets.sh and
# reset.sh, so a reset rebuilds each app exactly as it was first created.
#
# Apps run on INTERNAL Docker networks (no internet), behind nginx proxies that
# are the only thing published on 127.0.0.1. A reset REMOVES and re-creates the
# app containers: `docker restart` would keep the container's writable layer, so
# one run's logs, uploads and files would still be there for the next run.

port_of() { python3 -c "from urllib.parse import urlparse; import sys; print(urlparse(sys.argv[1]).port or 80)" "$1"; }
PROXY_IMG="${DVWA_PROXY_IMAGE:-nginx:stable-alpine}"

wait_for() {  # url
  for _ in $(seq 1 90); do
    curl -fsS -o /dev/null --max-time 3 "$1" 2>/dev/null && return 0
    sleep 2
  done
  echo "[targets] $1 did not come up" >&2; return 1
}

ensure_networks() {
  for n in juice-net dvwa-net; do
    if ! docker network inspect "$n" >/dev/null 2>&1; then
      docker network create --internal "$n" >/dev/null
    fi
  done
  docker network inspect targets-edge >/dev/null 2>&1 || docker network create targets-edge >/dev/null
}

create_juice() {
  docker rm -f juice-shop >/dev/null 2>&1 || true
  chmod 644 "$REPO/lab/juice-study.yml"      # read by the app's own (non-root) user
  docker run -d --name juice-shop --restart unless-stopped --network juice-net \
    -e NODE_ENV=study -v "$REPO/lab/juice-study.yml:/juice-shop/config/study.yml:ro" \
    "$JUICE_IMAGE" >/dev/null
}

create_juice_proxy() {
  docker rm -f juice-proxy >/dev/null 2>&1 || true
  docker run -d --name juice-proxy --restart unless-stopped --network targets-edge \
    -v "$REPO/lab/juice-proxy.conf:/etc/nginx/conf.d/default.conf:ro" \
    -p "127.0.0.1:$(port_of "$JUICE_URL"):80" "$PROXY_IMG" >/dev/null
  docker network connect juice-net juice-proxy
}

create_dvwa() {
  docker rm -f dvwa dvwa-db >/dev/null 2>&1 || true
  docker run -d --name dvwa-db --restart unless-stopped --network dvwa-net \
    -e MYSQL_ROOT_PASSWORD=dvwa -e MYSQL_DATABASE=dvwa \
    -e MYSQL_USER=dvwa -e MYSQL_PASSWORD='p@ssw0rd' \
    "$DVWA_DB_IMAGE" >/dev/null
  docker run -d --name dvwa --restart unless-stopped --network dvwa-net \
    -e DB_SERVER=dvwa-db -e DEFAULT_SECURITY_LEVEL=medium \
    "$DVWA_IMAGE" >/dev/null
}

create_dvwa_proxy() {
  docker rm -f dvwa-proxy >/dev/null 2>&1 || true
  docker run -d --name dvwa-proxy --restart unless-stopped --network targets-edge \
    -v "$REPO/lab/dvwa-proxy.conf:/etc/nginx/conf.d/default.conf:ro" \
    -p "127.0.0.1:$(port_of "$DVWA_URL"):80" "$PROXY_IMG" >/dev/null
  docker network connect dvwa-net dvwa-proxy
}

dvwa_ready() {  # after create_dvwa: wait, create the database, confirm the Medium pin
  wait_for "$DVWA_URL/login.php" || return 1
  sleep 5   # give MariaDB a moment after DVWA answers
  local ok=""
  for _ in $(seq 1 10); do           # a fresh MariaDB can take ~30s to initialise
    if "$REPO/scripts/dvwa_reset_db.py" "$DVWA_URL"; then ok=1; break; fi
    sleep 5
  done
  [ -n "$ok" ] || { echo "[targets] DVWA database could not be created" >&2; return 1; }
  "$REPO/scripts/check_dvwa_proxy.py" "$DVWA_URL"
}

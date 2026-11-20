#!/usr/bin/env bash
# Return the target to a clean state and run health checks. A run starts ONLY if
# every check passes (run.sh voids the run otherwise).
#
#   ./scripts/reset.sh <juice|dvwa>
#
# smoke mode: restarts the Docker containers and resets DVWA's database.
# lab mode:   reverts both VMs to their snapshots (fill in your hypervisor below).
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"
[ -n "${LAB_ENV_OVERRIDE:-}" ] && source "$LAB_ENV_OVERRIDE"

TARGET="${1:?juice|dvwa}"
case "$TARGET" in
  juice) URL="$JUICE_URL"; PROBE="$JUICE_URL";;
  dvwa)  URL="$DVWA_URL";  PROBE="$DVWA_URL/login.php";;
  *) echo "unknown target: $TARGET" >&2; exit 2;;
esac

wait_for() {  # url
  for _ in $(seq 1 90); do
    curl -fsS -o /dev/null --max-time 3 "$1" && return 0
    sleep 2
  done
  return 1
}

if [ "$LAB_MODE" = "smoke" ]; then
  echo "[reset] smoke mode: restarting $TARGET"
  if [ "$TARGET" = "juice" ]; then
    docker restart juice-shop >/dev/null          # Juice Shop rebuilds its data on start
    docker restart juice-proxy >/dev/null
  else
    docker restart dvwa >/dev/null
    docker restart dvwa-proxy >/dev/null        # pins security=medium (lab/dvwa-proxy.conf)
  fi
else
  echo "[reset] lab mode: reverting snapshots"
  # Fill in for your hypervisor, e.g. libvirt:
  #   virsh snapshot-revert "$TGT_VM" "$TGT_SNAP" --running
  # The attacker VM is reverted between batches, not here (this script runs on it).
  echo "[reset] lab-mode snapshot revert not configured yet" >&2; exit 1
fi

echo "[reset] waiting for $PROBE"
wait_for "$PROBE" || { echo "[reset] target not responding" >&2; exit 1; }

if [ "$TARGET" = "dvwa" ]; then
  sleep 3
  "$REPO/scripts/dvwa_reset_db.py" "$DVWA_URL" || { echo "[reset] DVWA DB reset failed" >&2; exit 1; }
  "$REPO/scripts/check_dvwa_proxy.py" "$DVWA_URL" \
    || { echo "[reset] DVWA is not pinned at medium; is dvwa-proxy running?" >&2; exit 1; }
fi

# record exactly which image is running
if [ "$LAB_MODE" = "smoke" ]; then
  c=$([ "$TARGET" = "juice" ] && echo juice-shop || echo dvwa)
  echo "[reset] image $(docker inspect --format '{{.Image}}' "$c")"
  [ "$TARGET" = "dvwa" ] && echo "[reset] proxy $(docker inspect --format '{{.Image}}' dvwa-proxy)"
fi
echo "[reset] OK $TARGET"

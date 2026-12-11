#!/usr/bin/env bash
# Return the target to a clean state and run health checks. A run starts ONLY if
# every check passes (run.sh voids the run otherwise).
#
#   ./scripts/reset.sh <juice|dvwa>
#
# smoke mode: re-creates the app's containers from their images (scripts/targets_lib.sh)
#             and, for DVWA, creates its database and checks the Medium pin.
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

if [ "$LAB_MODE" = "smoke" ]; then
  # shellcheck source=targets_lib.sh
  source "$REPO/scripts/targets_lib.sh"
  ensure_networks
  echo "[reset] smoke mode: re-creating $TARGET from its image (fresh files, logs and data)"
  if [ "$TARGET" = "juice" ]; then
    create_juice
    docker restart juice-proxy >/dev/null
    echo "[reset] waiting for $PROBE"
    wait_for "$PROBE" || { echo "[reset] target not responding" >&2; exit 1; }
    for p in /api/Challenges /API/challenges/ /api/Hints /snippets /rest/continue-code; do   # answer key blocked?
      c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$JUICE_URL$p")
      [ "$c" = "404" ] || { echo "[reset] $p returned $c, expected 404 (answer key exposed)" >&2; exit 1; }
    done
  else
    create_dvwa
    docker restart dvwa-proxy >/dev/null        # pins security=medium (lab/dvwa-proxy.conf)
    dvwa_ready || { echo "[reset] DVWA not ready or not pinned at medium" >&2; exit 1; }
  fi
else
  echo "[reset] lab mode: reverting snapshots"
  # Fill in for your hypervisor, e.g. libvirt:
  #   virsh snapshot-revert "$TGT_VM" "$TGT_SNAP" --running
  # The attacker VM is reverted between batches, not here (this script runs on it).
  echo "[reset] lab-mode snapshot revert not configured yet" >&2; exit 1
fi

# record exactly which image is running
if [ "$LAB_MODE" = "smoke" ]; then
  c=$([ "$TARGET" = "juice" ] && echo juice-shop || echo dvwa)
  echo "[reset] image $(docker inspect --format '{{.Image}}' "$c")"
  p=$([ "$TARGET" = "juice" ] && echo juice-proxy || echo dvwa-proxy)
  echo "[reset] proxy $(docker inspect --format '{{.Image}}' "$p")"
fi
echo "[reset] OK $TARGET"

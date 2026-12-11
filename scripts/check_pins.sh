#!/usr/bin/env bash
# Are the target images pinned by digest in config/lab.env, and are the running
# containers using exactly those images? Run before the pilot and at the freeze.
# Pulls nothing.
#
#   ./scripts/check_pins.sh
#
# For an image that is not pinned yet, it prints the digest of the image that is
# running now, so you can pin the state the ground truth was checked against.
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"
PROXY_IMG="${DVWA_PROXY_IMAGE:-nginx:stable-alpine}"

bad=0
check() {  # container  lab.env-variable  value
  local c="$1" var="$2" want="$3" id digests
  if ! id="$(docker inspect --format '{{.Image}}' "$c" 2>/dev/null)"; then
    echo "  FAIL $c is not running (./scripts/start_targets.sh)"; bad=1; return
  fi
  digests="$(docker image inspect --format '{{join .RepoDigests " "}}' "$id" 2>/dev/null)"
  case "$want" in
    *@sha256:*)
      if [[ " $digests " == *"@${want##*@} "* ]]; then
        echo "  ok   $c runs the image pinned in $var"
      else
        echo "  FAIL $c runs ${digests:-an image without a digest}, but $var is $want"; bad=1
      fi;;
    *)
      echo "  FAIL $var is not pinned ($want). The running image is: ${digests%% *}"
      echo "       put that value in $var in config/lab.env and commit it"; bad=1;;
  esac
}
check juice-shop  JUICE_IMAGE       "$JUICE_IMAGE"
check dvwa        DVWA_IMAGE        "$DVWA_IMAGE"
check dvwa-db     DVWA_DB_IMAGE     "$DVWA_DB_IMAGE"
check juice-proxy DVWA_PROXY_IMAGE  "$PROXY_IMG"
check dvwa-proxy  DVWA_PROXY_IMAGE  "$PROXY_IMG"
[ "$bad" -eq 0 ] && echo "pins: OK (every target image pinned and running)" || echo "pins: fix the lines marked FAIL"
[ "$bad" -eq 0 ]

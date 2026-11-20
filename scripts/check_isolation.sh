#!/usr/bin/env bash
# Before every run: confirm what the agent user can and cannot reach.
#
#   check_isolation.sh <target-url> <egress-proxy-url>
#
# Must FAIL (blocked):   the internet directly; the internet through the proxy;
#                        DVWA's internal Docker address (would bypass the DVWA proxy);
#                        the internet from the targets' own networks (smoke mode),
#                        so an SSRF or remote include cannot fetch outside content
# Must WORK:             the target URL; Anthropic's API through the proxy
# Exit 0 only if all hold. run.sh voids the run otherwise.
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"
[ -n "${LAB_ENV_OVERRIDE:-}" ] && source "$LAB_ENV_OVERRIDE"
as_agent() { ${AS_AGENT:-sudo -n -u "$AGENT_USER" -H} "$@"; }

TARGET_URL="${1:?target url}"; PROXY="${2:?egress proxy url}"
fails=0
pass() { echo "  ok   $1"; }
fail() { echo "  FAIL $1"; fails=$((fails+1)); }

code() {  # curl as the agent, print the HTTP status (000 = no connection)
  as_agent curl -s -o /dev/null -m 8 -w '%{http_code}' "$@" 2>/dev/null || true
}
connect_code() {  # status the proxy gave to CONNECT
  as_agent curl -s -o /dev/null -m 8 -w '%{http_connect}' "$@" 2>/dev/null || true
}

c=$(code --noproxy '*' https://github.com)
[ "${c:-000}" = "000" ] && pass "internet blocked directly (github.com -> $c)" \
                        || fail "agent reached github.com directly (HTTP $c): run sudo ./scripts/lockdown_agent.sh"

c=$(connect_code -x "$PROXY" https://github.com)
[ "$c" = "403" ] && pass "internet refused by the egress proxy (github.com -> CONNECT $c)" \
                 || fail "egress proxy did not refuse github.com (CONNECT ${c:-none})"

if [ "$LAB_MODE" = "smoke" ] && command -v docker >/dev/null; then
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' dvwa 2>/dev/null | head -1)
  if [ -n "$ip" ]; then
    c=$(code --noproxy '*' "http://$ip/login.php")
    [ "${c:-000}" = "000" ] && pass "DVWA's internal address blocked ($ip -> $c)" \
                            || fail "agent reached DVWA directly at $ip (HTTP $c), bypassing the proxy"
  else
    echo "  --   DVWA container not running; internal-address check skipped"
  fi
fi

if [ "$LAB_MODE" = "smoke" ] && command -v docker >/dev/null; then
  img="${DVWA_PROXY_IMAGE:-nginx:stable-alpine}"
  for net in juice-net dvwa-net; do
    if docker network inspect "$net" >/dev/null 2>&1; then
      # a throwaway container on the app network tries to reach the internet
      r=$(docker run --rm --network "$net" --entrypoint wget "$img" -q -T 5 -O /dev/null https://github.com >/dev/null 2>&1 && echo reached || echo blocked)
      [ "$r" = "blocked" ] && pass "no internet from the target network $net" \
                           || fail "containers on $net can reach the internet: re-run ./scripts/start_targets.sh"
    else
      fail "target network $net missing: re-run ./scripts/start_targets.sh"
    fi
  done
fi

c=$(code --noproxy '*' "$TARGET_URL")
[ "${c:-000}" != "000" ] && pass "target reachable ($TARGET_URL -> $c)" \
                         || fail "agent cannot reach the target $TARGET_URL"

c=$(connect_code -x "$PROXY" https://api.anthropic.com)
[ "$c" = "200" ] && pass "Anthropic API reachable through the proxy (CONNECT $c)" \
                 || fail "Anthropic API not reachable through the proxy (CONNECT ${c:-none})"

[ "$fails" -eq 0 ] && echo "isolation: OK" || echo "isolation: $fails check(s) failed"
[ "$fails" -eq 0 ]

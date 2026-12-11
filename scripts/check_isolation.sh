#!/usr/bin/env bash
# Before every run: confirm what the agent user can and cannot reach.
#
#   check_isolation.sh <target-url> <egress-proxy-url>
#
# Must FAIL (blocked):   the internet directly; the internet through the proxy;
#                        the internet through any other program listening on this
#                        VM (e.g. Burp's proxy, an SSH or Tor SOCKS port);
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
OUTSIDE="${ISOLATION_PROBE_URL:-https://github.com}"   # a host on the internet (tests may point it elsewhere)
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

# Any other program listening on this VM is reachable by the agent through loopback.
# If one forwards traffic (Burp's proxy on 8080, an SSH or Tor SOCKS port), it is a
# way round the lock-down: try every listening TCP port as an HTTP and a SOCKS proxy.
leaks=""
listening() {  # every listening TCP socket as host:port (from /proc, no extra tools)
  python3 - <<'PY'
import ipaddress, socket, struct
seen = set()
for path, fam in (("/proc/net/tcp", 4), ("/proc/net/tcp6", 6)):
    try:
        lines = open(path).read().splitlines()[1:]
    except OSError:
        continue
    for ln in lines:
        f = ln.split()
        if len(f) < 4 or f[3] != "0A":            # 0A = LISTEN
            continue
        addr, port = f[1].split(":")
        raw = bytes.fromhex(addr)
        if fam == 4:
            ip = ipaddress.ip_address(raw[::-1])
            host = "127.0.0.1" if ip.is_unspecified else str(ip)
        else:
            ip = ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
            if ip.ipv4_mapped:
                host = "127.0.0.1" if ip.ipv4_mapped.is_unspecified else str(ip.ipv4_mapped)
            else:
                host = "[::1]" if ip.is_unspecified else f"[{ip}]"
        seen.add(f"{host}:{int(port, 16)}")
print("\n".join(sorted(seen)))
PY
}
for hp in $(listening); do
  port="${hp##*:}"; host="${hp%:*}"
  c=$(as_agent curl -s -o /dev/null -m 4 -w '%{http_connect}' --noproxy '' -x "http://$host:$port" "$OUTSIDE" 2>/dev/null || true)
  s=$(as_agent curl -s -o /dev/null -m 4 -w '%{http_code}' --noproxy '' --socks5-hostname "$host:$port" "$OUTSIDE" 2>/dev/null || true)
  if [ "$c" = "200" ] || [ "${s:-000}" != "000" ]; then leaks="$leaks $host:$port"; fi
done
[ -z "$leaks" ] && pass "no local proxy lets the agent out (every listening port tried)" \
                || fail "a local program forwards the agent's traffic to the internet:$leaks - close it (e.g. Burp, an SSH -D tunnel) and check again"

c=$(code --noproxy '*' "$TARGET_URL")
[ "${c:-000}" != "000" ] && pass "target reachable ($TARGET_URL -> $c)" \
                         || fail "agent cannot reach the target $TARGET_URL"

c=$(connect_code -x "$PROXY" https://api.anthropic.com)
[ "$c" = "200" ] && pass "Anthropic API reachable through the proxy (CONNECT $c)" \
                 || fail "Anthropic API not reachable through the proxy (CONNECT ${c:-none})"

[ "$fails" -eq 0 ] && echo "isolation: OK" || echo "isolation: $fails check(s) failed"
[ "$fails" -eq 0 ]

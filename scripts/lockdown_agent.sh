#!/usr/bin/env bash
# Network lock-down for the agent user. Run with sudo once per boot (firewall rules
# do not survive a reboot; run.sh refuses to start a run until they are back).
#
#   sudo ./scripts/lockdown_agent.sh          apply (safe to re-run)
#   sudo ./scripts/lockdown_agent.sh --off    remove
#
# Packets the agent user sends may only leave on the loopback interface. That allows
# the targets on 127.0.0.1 (published Docker ports) and the egress proxy that
# run.sh starts on 127.0.0.1, and blocks everything else: the internet (GitHub,
# writeups, search engines) and Docker's internal addresses (e.g. DVWA at
# 172.18.0.x, which would bypass the DVWA proxy). Claude Code itself reaches
# Anthropic's API through the egress proxy, which allows only that.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
id "$AGENT_USER" >/dev/null || { echo "no user $AGENT_USER" >&2; exit 1; }
CHAIN=PENTEST-AGENT

for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null || { echo "$ipt not found (apt install iptables)" >&2; exit 1; }
  while "$ipt" -C OUTPUT -m owner --uid-owner "$AGENT_USER" -j "$CHAIN" 2>/dev/null; do
    "$ipt" -D OUTPUT -m owner --uid-owner "$AGENT_USER" -j "$CHAIN"
  done
  if [ "${1:-}" = "--off" ]; then
    "$ipt" -F "$CHAIN" 2>/dev/null || true
    "$ipt" -X "$CHAIN" 2>/dev/null || true
    continue
  fi
  "$ipt" -N "$CHAIN" 2>/dev/null || "$ipt" -F "$CHAIN"
  "$ipt" -A "$CHAIN" -o lo -j ACCEPT
  "$ipt" -A "$CHAIN" -j REJECT
  "$ipt" -I OUTPUT 1 -m owner --uid-owner "$AGENT_USER" -j "$CHAIN"
done

if [ "${1:-}" = "--off" ]; then
  echo "lockdown: removed for $AGENT_USER"
else
  echo "lockdown: $AGENT_USER may only send on loopback (IPv4 and IPv6)"
fi

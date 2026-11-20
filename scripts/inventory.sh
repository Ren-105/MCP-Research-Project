#!/usr/bin/env bash
# Record the exact versions of everything the agent can use, so set-up A's shell
# and B-D's wrappers are provably calling the same binaries. Run once after
# setup (and again only if something is deliberately upgraded); commit the output.
#
#   ./scripts/inventory.sh > protocol/tool-versions.txt
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"

ver() { printf '%-10s ' "$1"; shift; "$@" 2>&1 | grep -m1 -E '[0-9]+\.[0-9]+' || echo "MISSING"; }

echo "# tool inventory, $(date -Is)"
echo "kali       $(grep -m1 VERSION= /etc/os-release | cut -d= -f2)"
ver python     "$PYTHON" --version
ver mcp-sdk    "$PYTHON" -c 'import importlib.metadata as m; print(m.version("mcp"))'
ver claude     sudo -n -u "$AGENT_USER" -H env -C /tmp "$CLAUDE_BIN" --version
ver whatweb    whatweb --version
ver nikto      nikto -Version
ver nuclei     nuclei -version
ver ffuf       ffuf -V
echo "arjun      $(dpkg-query -W -f='${Version}' arjun 2>/dev/null || echo MISSING)"
ver katana     katana -version
ver sqlmap     sqlmap --version
ver curl       curl --version
ver docker     docker --version
echo "nuclei-templates $(sudo -n -u "$AGENT_USER" -H nuclei -templates-version 2>&1 | grep -m1 -oE 'v[0-9]+\.[0-9]+\.[0-9]+' || echo unknown)"
echo "seclists   $(dpkg-query -W -f='${Version}' seclists 2>/dev/null || echo MISSING)"

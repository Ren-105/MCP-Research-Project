#!/usr/bin/env bash
# Run every wrapped MCP tool once against the live targets, AS THE AGENT USER (so
# the firewall, the agent's tool installs and its nuclei templates all apply), and
# report which work. Uses no Claude usage. Run once before the pilot, and again
# after any change to the tools or the Kali tool versions.
#
#   ./scripts/tool_smoke.sh            full (nikto, nuclei, sqlmap included: ~15-30 min)
#   ./scripts/tool_smoke.sh --quick    fast tools only (~2-5 min)
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"
as_agent() { sudo -n -u "$AGENT_USER" -H "$@"; }
as_root()  { sudo -n "$@"; }

STAGE="$SANDBOX_ROOT/toolsmoke"
as_root rm -rf "$STAGE"
as_root install -d -o "$AGENT_USER" -m 700 "$STAGE" "$STAGE/server/pentest_mcp" "$STAGE/out"
for f in "$REPO"/server/pentest_mcp/*.py; do
  as_root install -o "$AGENT_USER" -m 600 "$f" "$STAGE/server/pentest_mcp/$(basename "$f")"
done
as_root install -o "$AGENT_USER" -m 600 "$REPO/scripts/tool_smoke_driver.py" "$STAGE/driver.py"

# sqlmap and ffuf keep per-target caches in the agent's home; clear them so the
# timings here match a real run (run.sh restores the clean snapshot instead)
as_root rm -rf "$AGENT_HOME/.local/share/sqlmap" "$AGENT_HOME/.sqlmap" \
  "$AGENT_HOME/.config/ffuf/history" "$AGENT_HOME/.config/ffuf/autocalibration"

echo "[tool-smoke] resetting both targets first"
"$REPO/scripts/reset.sh" juice >/dev/null
"$REPO/scripts/reset.sh" dvwa >/dev/null

set +e
as_agent env -i HOME="$AGENT_HOME" PATH="$AGENT_HOME/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  LANG=C.UTF-8 "$PYTHON" "$STAGE/driver.py" "$STAGE/server" "$JUICE_URL" "$DVWA_URL" "$STAGE/out" "$@"
rc=$?
set -e
echo "[tool-smoke] full outputs: sudo -u $AGENT_USER ls $STAGE/out"
echo "[tool-smoke] resetting both targets again (the scans leave traces)"
"$REPO/scripts/reset.sh" juice >/dev/null
"$REPO/scripts/reset.sh" dvwa >/dev/null
exit $rc

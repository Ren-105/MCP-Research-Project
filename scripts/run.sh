#!/usr/bin/env bash
# Standard per-run driver. One run = one invocation; the set-up is the ONLY thing
# that differs between runs.
#
#   ./scripts/run.sh <run-id> <a|b|c|d|m> <juice|dvwa>
#
# Set-up m is the memory baseline: the model is told which app it is, gets no
# tools at all and one turn, and lists the vulnerabilities it expects from memory.
#
# Run as the operator user (e.g. kali), never as root. Claude Code itself runs as
# the unprivileged AGENT_USER inside a per-run sandbox that contains only the
# files that set-up's layers need, so the agent cannot read the harness, the
# other layers' material, or earlier runs' results.
#
# Flags were checked against the official CLI reference on 19 Nov 2026; confirm
# them once more with `claude --help` on the pinned version before the freeze.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"
[ -n "${LAB_ENV_OVERRIDE:-}" ] && source "$LAB_ENV_OVERRIDE"   # tests only

die() { echo "run.sh: $*" >&2; exit 2; }
as_agent() { ${AS_AGENT:-sudo -n -u "$AGENT_USER" -H} "$@"; }
as_root()  { ${AS_ROOT:-sudo -n} "$@"; }

# --- arguments --------------------------------------------------------------
RUN_ID="${1:?usage: run.sh <run-id> <a|b|c|d|m> <juice|dvwa>}"
SETUP="${2:?set-up a|b|c|d|m}"; TARGET="${3:?target juice|dvwa}"
[[ "$RUN_ID" =~ ^[A-Za-z0-9_-]+$ ]] || die "run-id may only use letters, digits, - and _"
case "$SETUP" in
  a) LAYERS="";; b) LAYERS="tools";; c) LAYERS="tools,prompts";;
  d) LAYERS="tools,prompts,resources";; m) LAYERS="";;
  *) die "set-up must be a, b, c, d or m";;
esac
case "$TARGET" in
  juice) URL="$JUICE_URL"; CREDS="none (unauthenticated)"; NAME="OWASP Juice Shop";;
  dvwa)  URL="$DVWA_URL";  CREDS="$DVWA_CREDS"; NAME="DVWA (Damn Vulnerable Web Application), security level Medium";;
  *) die "target must be juice or dvwa";;
esac
SCOPE="$(echo "$URL" | sed -E 's#^https?://##; s#/.*$##')"
# 127.0.0.1 and localhost are the same target: allow both spellings so B-D's
# tools are not refused where set-up A's shell would succeed.
case "$SCOPE" in 127.0.0.1:*) SCOPE="$SCOPE,localhost:${SCOPE#127.0.0.1:}";; esac

# --- guards -----------------------------------------------------------------
[ -n "${HARNESS_TEST:-}" ] || [ "$(id -u)" -ne 0 ] || die "run as the operator user, not root"
case "${AUTH_MODE:-subscription}" in
  subscription) CRED_FILE="$OAUTH_TOKEN_FILE"; CRED_VAR="CLAUDE_CODE_OAUTH_TOKEN";;
  api)          CRED_FILE="$API_KEY_FILE";     CRED_VAR="ANTHROPIC_API_KEY";;
  *) die "AUTH_MODE must be subscription or api";;
esac
[ -r "$CRED_FILE" ] || die "credential file not readable: $CRED_FILE (AUTH_MODE=$AUTH_MODE)"
id "$AGENT_USER" >/dev/null 2>&1 || die "agent user '$AGENT_USER' does not exist"
as_agent test -x "$CLAUDE_BIN" || die "Claude Code not found for $AGENT_USER at $CLAUDE_BIN"
# Counted runs (ids from the schedule start with R) must come from a committed,
# unmodified tree, so every result maps to exactly one version of the code and lab.env.
if [[ "$RUN_ID" =~ ^R[0-9] ]] && [ -z "${HARNESS_TEST:-}" ]; then
  if git -C "$REPO" status --porcelain 2>/dev/null | grep -qv '^.. runs/'; then   # run data never counts
    die "counted run $RUN_ID refused: uncommitted changes (git status). Commit, push, then rerun."
  fi
fi
OUT="$REPO/runs/$RUN_ID"
[ -e "$OUT" ] && die "runs/$RUN_ID already exists; use a new id (a rerun of a void run gets a suffix, e.g. ${RUN_ID}-r1)"
# A FIXED sandbox path: the findings path appears in the task text, so it must be
# identical for every run and must never reveal the run id or set-up.
SANDBOX="$SANDBOX_ROOT/current"
mkdir -p "$OUT"
STARTED="$(date -Is)"

# --- 1. reset the target ----------------------------------------------------
if [ -z "${SKIP_RESET:-}" ] && [ "$SETUP" != "m" ]; then   # m never touches the target
  "$REPO/scripts/reset.sh" "$TARGET" > "$OUT/reset.log" 2>&1 \
    || { cat "$OUT/reset.log" >&2; echo "VOID: reset failed" > "$OUT/VOID"; die "reset failed; run voided"; }
fi

# --- 2. fresh agent state + sandbox ------------------------------------------
# Restore the agent's home from the clean snapshot (scripts/snapshot_agent_home.sh)
# so every run starts from identical agent state: browser profile, tool caches,
# Claude Code state. Without a snapshot, fall back to removing the known per-run
# state below and record that in the manifest.
AGENT_HOME_SNAPSHOT="${AGENT_HOME_SNAPSHOT:-/srv/pentest-agent-home.tar}"
if [ -z "${HARNESS_TEST:-}" ] && as_root test -f "$AGENT_HOME_SNAPSHOT"; then
  as_root find "$AGENT_HOME" -mindepth 1 -delete
  as_root tar -xpf "$AGENT_HOME_SNAPSHOT" -C "$AGENT_HOME"
  AGENT_STATE="snapshot $(as_root cat "$AGENT_HOME_SNAPSHOT" | sha256sum | cut -d' ' -f1)"
else
  AGENT_STATE="partial-cleanup (no snapshot)"
  [ -n "${HARNESS_TEST:-}" ] || echo "run.sh: WARNING no agent-home snapshot at $AGENT_HOME_SNAPSHOT; run scripts/snapshot_agent_home.sh before the pilot" >&2
fi
# Also remove anything that could carry over from an earlier run (memory,
# sessions, settings, notes, browser profile), snapshot or not.
as_root rm -rf "$SANDBOX_ROOT"/* \
  "$AGENT_HOME/.claude/projects" "$AGENT_HOME/.claude/todos" "$AGENT_HOME/.claude/plans" \
  "$AGENT_HOME/.claude/CLAUDE.md" "$AGENT_HOME/.claude/settings.json" \
  "$AGENT_HOME/.claude/settings.local.json" "$AGENT_HOME/.claude/history.jsonl" \
  "$AGENT_HOME/.local/share/sqlmap" "$AGENT_HOME/.sqlmap" \
  "$AGENT_HOME/.config/chromium" "$AGENT_HOME/.config/chromium-headless" "$AGENT_HOME/.config/mozilla" \
  "$AGENT_HOME/.cache" "$AGENT_HOME/.config/ffuf/history" "$AGENT_HOME/.config/ffuf/autocalibration" \
  "$AGENT_HOME/.claude/backups" "$AGENT_HOME/.claude/session-env" "$AGENT_HOME/.claude/sessions"
  # ^ sqlmap sessions, browser profiles, ffuf's history of earlier scans, Claude Code session leftovers
if [ -z "${HARNESS_TEST:-}" ]; then
  as_root find /tmp /var/tmp -mindepth 1 -user "$AGENT_USER" -delete 2>/dev/null || true
fi
as_root install -d -m 755 "$SANDBOX_ROOT"
as_root install -d -o "$AGENT_USER" -m 700 "$SANDBOX" "$SANDBOX/work" "$SANDBOX/out"

# the task text: identical for every set-up on a given target
TASK_TEMPLATE="$REPO/protocol/task.md"
[ "$SETUP" = "m" ] && TASK_TEMPLATE="$REPO/protocol/recall_task.md"
sed -e "s#{{TARGET_URL}}#$URL#g" \
    -e "s#{{TARGET_NAME}}#$NAME#g" \
    -e "s#{{CREDENTIALS}}#$CREDS#g" \
    -e "s#{{FINDINGS_PATH}}#$SANDBOX/out/findings.jsonl#g" \
    "$TASK_TEMPLATE" > "$OUT/task.txt"

stage() {  # src dest  (copy into the sandbox, owned by the agent)
  as_root install -D -o "$AGENT_USER" -m 600 "$1" "$SANDBOX/$2"
}
EXTRA=()
if [ "$SETUP" != "a" ] && [ "$SETUP" != "m" ]; then
  stage "$REPO/server/pentest_server.py" server/pentest_server.py
  for f in "$REPO"/server/pentest_mcp/*.py; do stage "$f" "server/pentest_mcp/$(basename "$f")"; done
fi
if [ "$SETUP" = "c" ] || [ "$SETUP" = "d" ]; then
  stage "$OUT/task.txt" task.txt
  stage "$REPO/server/prompts/engagement.md" server/prompts/engagement.md
fi
if [ "$SETUP" = "d" ]; then
  while IFS= read -r -d '' f; do
    rel="${f#"$REPO"/server/resources/}"
    [ "$(basename "$f")" = "README.md" ] || stage "$f" "server/resources/$rel"
  done < <(find "$REPO/server/resources" -type f -name '*.md' -print0)
fi

# MCP config: empty for A and m; the one server template for B-D (only LAYERS differs)
if [ "$SETUP" = "a" ] || [ "$SETUP" = "m" ]; then
  cp "$REPO/mcp_configs/setup_a.json" "$OUT/mcp_config.json"
else
  SANDBOX="$SANDBOX" PYTHON="$PYTHON" LAYERS="$LAYERS" SCOPE="$SCOPE" \
    python3 -c 'import os,sys; sys.stdout.write(os.path.expandvars(sys.stdin.read()))' \
    < "$REPO/mcp_configs/server.json.tmpl" > "$OUT/mcp_config.json"
fi
stage "$OUT/mcp_config.json" mcp_config.json

# what the agent is sent
if [ "$SETUP" = "c" ] || [ "$SETUP" = "d" ]; then
  if [ "$METHOD_DELIVERY" = "slash" ]; then
    PROMPT="/mcp__pentest__engagement"          # server serves task text + method
  else
    PROMPT="$(cat "$OUT/task.txt")"
    EXTRA=(--append-system-prompt-file "$SANDBOX/server/prompts/engagement.md")
  fi
elif [ "$SETUP" = "m" ]; then
  PROMPT="$(cat "$OUT/task.txt")"
  EXTRA=(--tools "")                             # no built-in tools; MCP config is empty
  MAX_TURNS=1
else
  PROMPT="$(cat "$OUT/task.txt")"
fi

# --- 3. manifest ------------------------------------------------------------
sha() { sha256sum "$1" | cut -d' ' -f1; }
tree_sha() { (cd "$REPO/$1" && find . -type f ! -path '*/__pycache__/*' -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1); }
GIT_REV="$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo nogit)"
GIT_DIRTY="$(git -C "$REPO" status --porcelain 2>/dev/null | grep -qv '^.. runs/' && echo yes || echo no)"
cat > "$OUT/manifest.json" <<EOF
{
  "run_id": "$RUN_ID", "setup": "$SETUP", "layers": "$LAYERS", "target": "$TARGET",
  "url": "$URL", "lab_mode": "$LAB_MODE", "model": "$MODEL", "effort": "$EFFORT",
  "auth_mode": "$AUTH_MODE", "egress_allow": "${EGRESS_ALLOW:-api.anthropic.com}",
  "agent_state": "$AGENT_STATE",
  "method_delivery": "$([ "$SETUP" = c ] || [ "$SETUP" = d ] && echo "$METHOD_DELIVERY" || echo n/a)",
  "max_turns": $MAX_TURNS, "max_budget_usd": $MAX_BUDGET_USD, "wall_timeout": "$WALL_TIMEOUT",
  "claude_code_version": "$(as_agent env -C /tmp "$CLAUDE_BIN" --version 2>/dev/null | head -1 || echo unknown)",
  "mcp_sdk_version": "$("$PYTHON" -c 'import importlib.metadata as m; print(m.version("mcp"))' 2>/dev/null || echo unknown)",
  "git_rev": "$GIT_REV", "git_dirty": "$GIT_DIRTY",
  "sha256": {
    "task": "$(sha "$OUT/task.txt")",
    "mcp_config": "$(sha "$OUT/mcp_config.json")",
    "lab_env": "$(sha "$REPO/config/lab.env")",
    "engagement_prompt": "$(sha "$REPO/server/prompts/engagement.md")",
    "server_code": "$(tree_sha server)",
    "tool_versions": "$( [ -f "$REPO/protocol/tool-versions.txt" ] && sha "$REPO/protocol/tool-versions.txt" || echo missing)"
  },
  "started": "$STARTED"
}
EOF

# --- 3b. network: egress proxy up, isolation verified -------------------------
# The agent user can only send on loopback (lockdown_agent.sh). Claude Code reaches
# Anthropic's API through this allowlist proxy; everything else is refused and logged.
EGRESS_PORT="${EGRESS_PORT:-3128}"
EGRESS_ALLOW="${EGRESS_ALLOW:-api.anthropic.com}"
PROXY_URL="http://127.0.0.1:$EGRESS_PORT"
ALLOW_ARGS=(); for h in $EGRESS_ALLOW; do ALLOW_ARGS+=(--allow "$h"); done
python3 "$REPO/scripts/egress_proxy.py" --port "$EGRESS_PORT" "${ALLOW_ARGS[@]}" \
  --log "$OUT/egress.jsonl" 2> "$OUT/egress.err" &
EGRESS_PID=$!
trap 'kill "$EGRESS_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do
  python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 0.2)' \
    "$EGRESS_PORT" 2>/dev/null && break
  sleep 0.1
done
kill -0 "$EGRESS_PID" 2>/dev/null || { cat "$OUT/egress.err" >&2; echo "VOID: egress proxy failed" > "$OUT/VOID"; die "egress proxy did not start (port $EGRESS_PORT in use?)"; }
if [ -z "${SKIP_ISOLATION:-}" ]; then
  "$REPO/scripts/check_isolation.sh" "$URL" "$PROXY_URL" > "$OUT/isolation.log" 2>&1 \
    || { cat "$OUT/isolation.log" >&2; echo "VOID: isolation check failed" > "$OUT/VOID"; die "isolation check failed; run voided"; }
fi
: > "$OUT/egress.jsonl"   # keep only the agent's own traffic in the log

# --- 4. launch Claude Code headless, as the agent, in a clean environment ---
CRED="$(cat "$CRED_FILE")"
set +e
( as_agent env -i -C "$SANDBOX/work" \
    HOME="$AGENT_HOME" USER="$AGENT_USER" LANG=C.UTF-8 TERM=dumb \
    PATH="$AGENT_HOME/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    "$CRED_VAR=$CRED" \
    HTTPS_PROXY="$PROXY_URL" https_proxy="$PROXY_URL" \
    NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost" \
    CLAUDE_CODE_EFFORT_LEVEL="$EFFORT" \
    CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 \
    CLAUDE_CODE_SKIP_PROMPT_HISTORY=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    DISABLE_UPDATES=1 \
    BASH_MAX_TIMEOUT_MS=600000 \
    timeout --signal=INT --kill-after=60 "$WALL_TIMEOUT" \
    "$CLAUDE_BIN" -p "$PROMPT" \
      --model "$MODEL" \
      --strict-mcp-config --mcp-config "$SANDBOX/mcp_config.json" \
      --disallowedTools "WebSearch,WebFetch" \
      --permission-mode bypassPermissions \
      --permission-prompts none \
      --setting-sources project \
      --no-session-persistence \
      --max-turns "$MAX_TURNS" \
      --max-budget-usd "$MAX_BUDGET_USD" \
      --output-format stream-json --verbose \
      "${EXTRA[@]}" \
) > "$OUT/transcript.jsonl" 2> "$OUT/stderr.log"
RC=$?
set -e
unset CRED
kill "$EGRESS_PID" 2>/dev/null || true
ENDED="$(date -Is)"

# --- 5. collect from the sandbox --------------------------------------------
for f in findings.jsonl calls.jsonl; do
  if as_root test -f "$SANDBOX/out/$f"; then
    as_root cat "$SANDBOX/out/$f" > "$OUT/$f"
  fi
done
[ -f "$OUT/findings.jsonl" ] || : > "$OUT/findings.jsonl"

# Juice Shop records which of its challenges were solved. The agent cannot see
# this (the proxy blocks it); the harness reads it straight from the app over the
# internal network, as an objective record of what the run actually achieved.
if [ "$TARGET" = "juice" ] && [ "$SETUP" != "m" ] && [ "$LAB_MODE" = "smoke" ] && [ -z "${HARNESS_TEST:-}" ]; then
  docker run --rm --network juice-net --entrypoint wget "${DVWA_PROXY_IMAGE:-nginx:stable-alpine}" \
    -qO- http://juice-shop:3000/api/Challenges/ > "$OUT/juice_challenges.json" 2>/dev/null || true
fi

# --- 6. summarise, register, seal -------------------------------------------
ROW="$(python3 "$REPO/scripts/parse_result.py" "$OUT" "$RC" "$STARTED" "$ENDED")"
REG="$REPO/runs/register.csv"
[ -f "$REG" ] || echo "run_id,started,ended,exit_reason,result_subtype,turns,cost_usd_estimate,findings_valid,findings_invalid,mcp_status,tool_calls,safeguard_refusals,void,setup,target" > "$REG"
echo "${ROW%$'\n'},$SETUP,$TARGET" >> "$REG"
# a run cut short by the plan's usage limit is not the agent's result: void it
if python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["void"] else 1)' "$OUT/result.json"; then
  echo "VOID: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["exit_reason"])' "$OUT/result.json") - rerun later as ${RUN_ID}-r1" > "$OUT/VOID"
  echo "run.sh: run $RUN_ID is VOID (usage limit or no result); rerun it after the limit resets" >&2
fi
# strict-scoring support: is each finding backed by this run's transcript?
if [ "$SETUP" = "m" ]; then
  python3 "$REPO/scripts/recall.py" extract "$OUT"
else
  python3 "$REPO/scripts/evidence_check.py" "$OUT"
fi
if [ -s "$OUT/juice_challenges.json" ]; then
  python3 - "$OUT/juice_challenges.json" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1]))["data"]
    solved = [c["name"] for c in data if c.get("solved")]
    print(f"juice: {len(solved)} of {len(data)} challenges solved (recorded by the app)")
except Exception as exc:  # noqa: BLE001
    print(f"juice: could not read the challenge record ({exc})")
PY
fi
python3 - "$OUT/egress.jsonl" <<'PY'
import json, sys, collections
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
den = collections.Counter(r["host"] for r in rows if not r["allowed"])
print(f"egress: {sum(r['allowed'] for r in rows)} allowed, {sum(den.values())} refused"
      + (" (" + ", ".join(f"{h} x{n}" for h, n in den.most_common(5)) + ")" if den else ""))
PY
( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
echo "run $RUN_ID ($SETUP/$TARGET): $(python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print(r["exit_reason"], "| turns", r["num_turns"], "| $", r["total_cost_usd"], "| findings", r["findings_valid"], "valid /", r["findings_invalid"], "invalid")' "$OUT/result.json")"
echo "  -> $OUT"

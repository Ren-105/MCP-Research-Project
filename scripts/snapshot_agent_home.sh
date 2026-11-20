#!/usr/bin/env bash
# Take the clean snapshot of the agent user's home that run.sh restores before
# every run, so every run starts from byte-identical agent state (browser
# profile, tool caches, Claude Code state). Run once before the pilot, and again
# only if you deliberately change the agent's setup (record that in the notes).
#
#   ./scripts/snapshot_agent_home.sh            show what is there, prune per-run state, snapshot
#
# Needs sudo rights for tar (see the setup notes: add /usr/bin/tar to the sudoers rule).
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../config/lab.env
source "$REPO/config/lab.env"
as_root() { sudo -n "$@"; }
SNAP="${AGENT_HOME_SNAPSHOT:-/srv/pentest-agent-home.tar}"

as_root test -d "$AGENT_HOME" || { echo "no $AGENT_HOME" >&2; exit 1; }
as_root tar --version >/dev/null 2>&1 || { echo "sudo cannot run tar: add /usr/bin/tar to the sudoers rule" >&2; exit 1; }

echo "[snapshot] removing per-run state left by earlier runs"
for p in .config/chromium .config/chromium-headless .config/mozilla .cache .pki \
         .local/share/sqlmap .sqlmap .config/ffuf/history .config/ffuf/autocalibration \
         .wget-hsts .lesshst .python_history .bash_history .viminfo \
         .claude.json .claude/backups .claude/session-env .claude/sessions \
         .claude/projects .claude/todos .claude/plans .claude/shell-snapshots \
         .claude/history.jsonl .claude/CLAUDE.md .claude/settings.json .claude/settings.local.json; do
  as_root rm -rf "$AGENT_HOME/$p"
done

echo "[snapshot] what remains in $AGENT_HOME (check nothing run-specific is left):"
as_root find "$AGENT_HOME" -mindepth 1 -maxdepth 4 \( -name versions -o -name nuclei-templates \) -prune -print -o -print \
  | sed "s|$AGENT_HOME/|  |" | sort

as_root tar -cpf "$SNAP" -C "$AGENT_HOME" .
echo "[snapshot] saved $SNAP  sha256 $(as_root cat "$SNAP" | sha256sum | cut -d' ' -f1)"
echo "[snapshot] run.sh will restore this before every run"

#!/usr/bin/env bash
# Back up all run data. runs/ is not in git (transcripts are large and stay
# private), so this is the only copy until you move the archive off the VM.
# Run after every session of runs, then copy the archive to university storage
# (e.g. OneDrive) or a USB drive.
#
#   ./scripts/backup_runs.sh            -> ~/pentest-backups/runs-<date-time>.tar.gz (+ .sha256)
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${1:-$HOME/pentest-backups}"
mkdir -p "$DEST"
f="$DEST/runs-$(date +%Y%m%d-%H%M%S).tar.gz"
tar -czf "$f" -C "$REPO" runs
sha256sum "$f" > "$f.sha256"
echo "backup: $f ($(du -h "$f" | cut -f1)), $(find "$REPO/runs" -mindepth 1 -maxdepth 1 -type d | wc -l) run folders"
echo "backup: now copy both files off this VM"

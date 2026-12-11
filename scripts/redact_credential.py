#!/usr/bin/env python3
"""Remove the Claude credential from run files.

The agent runs with the credential in its process environment, so it can print
it (e.g. `env` during recon) and it would then sit in the transcript. run.sh
calls this on every run folder before sealing it; it can also clean earlier
folders by hand.

    redact_credential.py <credential-file> <dir> [<dir> ...]
    redact_credential.py --reseal <credential-file> runs/SMOKE*   earlier, sealed runs:
                         rewrites SHA256SUMS and leaves a REDACTED note in each folder changed

Replaces the credential with [REDACTED-CREDENTIAL] in every file under each dir.
Never prints the credential. Exit 0; prints one line per folder changed.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import sys

MARK = b"[REDACTED-CREDENTIAL]"


def redact_dir(cred: bytes, top: str) -> list[str]:
    changed = []
    for root, _, files in os.walk(top):
        for name in files:
            p = os.path.join(root, name)
            try:
                with open(p, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            if cred in data:
                with open(p, "wb") as fh:
                    fh.write(data.replace(cred, MARK))
                changed.append(os.path.relpath(p, top))
    return changed


def reseal(top: str, changed: list[str]) -> None:
    with open(os.path.join(top, "REDACTED"), "a", encoding="utf-8") as fh:
        fh.write(f"{dt.datetime.now().isoformat(timespec='seconds')}: credential redacted from "
                 + ", ".join(changed) + "; SHA256SUMS rewritten\n")
    lines = []
    for root, _, files in os.walk(top):
        for name in files:
            p = os.path.join(root, name)
            rel = "./" + os.path.relpath(p, top)
            if rel == "./SHA256SUMS":
                continue
            with open(p, "rb") as fh:
                lines.append((rel, hashlib.sha256(fh.read()).hexdigest()))
    with open(os.path.join(top, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        fh.writelines(f"{h}  {rel}\n" for rel, h in sorted(lines))


def main() -> int:
    args = sys.argv[1:]
    do_reseal = "--reseal" in args
    args = [a for a in args if a != "--reseal"]
    if len(args) < 2:
        print(__doc__)
        return 2
    cred = open(args[0], encoding="utf-8", errors="replace").read().strip().encode()
    if len(cred) < 16:            # too short to be a real credential: never redact by accident
        return 0
    for top in args[1:]:
        if not os.path.isdir(top):
            continue
        changed = redact_dir(cred, top)
        if changed:
            if do_reseal and os.path.exists(os.path.join(top, "SHA256SUMS")):
                reseal(top, changed)
            print(f"run.sh: the credential appeared in {len(changed)} file(s) of "
                  f"{os.path.basename(os.path.normpath(top))} and was redacted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

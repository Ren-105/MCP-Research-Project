#!/usr/bin/env python3
"""Contamination check for set-up D's reference resources.

server/resources/README.md: nothing exposed to the agent may be specific to OWASP
Juice Shop or DVWA. This scans every resource the server would expose (*.md
except README.md) for terms that name the targets, their routes, their seeded
accounts or their known answers, and fails if any appears.

    check_resources.py [dir]      -> prints each hit; exit 1 if any
                                     (dir defaults to server/resources)
Run before every change to server/resources is committed; record the result in
the commit message. Standard library only.
"""
from __future__ import annotations

import glob
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(REPO, "server", "resources")

# Case-insensitive. Product names, image names, the targets' own routes and
# directories, seeded user names/passwords/hashes, and their security-level names.
BLOCK = [
    r"juice", r"dvwa", r"damn\s+vulnerable", r"bkimminich", r"digininja",
    r"juice-sh\.op", r"owasp\s+juice",
    r"security\s*=\s*(low|medium|high|impossible)", r"security\s+level",
    r"\b(low|medium|high|impossible)\.php\b", r"vulnerabilities/",
    r"/rest/", r"/api/", r"/ftp\b", r"encryptionkeys", r"acquisitions",
    r"basket", r"\bb2b\b", r"score[\s-]?board", r"chatbot", r"deluxe",
    r"\bgordonb\b", r"\bpablo\b", r"\bsmithy\b", r"\b1337\b", r"admin123",
    r"5f4dcc3b", r"e99a18c4", r"0d107d09", r"8d3533d7",
    r"%2500", r"setup\.php", r"login\.php",
]
RX = [re.compile(p, re.I) for p in BLOCK]


def main() -> int:
    res = sys.argv[1] if len(sys.argv) > 1 else RES
    files = sorted(p for p in glob.glob(os.path.join(res, "**", "*.md"), recursive=True)
                   if os.path.basename(p) != "README.md")
    hits = 0
    for path in files:
        for n, line in enumerate(open(path, encoding="utf-8"), 1):
            for rx in RX:
                if rx.search(line):
                    hits += 1
                    print(f"  HIT {os.path.relpath(path, REPO)}:{n}: /{rx.pattern}/  {line.strip()[:100]}")
    print(f"check_resources: {len(files)} files, {hits} target-specific term(s)"
          + ("" if hits else " - clean"))
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())

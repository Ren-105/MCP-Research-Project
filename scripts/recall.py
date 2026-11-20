#!/usr/bin/env python3
"""Memory baseline helpers (set-up "m": no tools, one turn, app named).

  recall.py extract <run-dir>
      Pull the JSON lines out of the model's final answer into
      <run-dir>/recall.jsonl.

  recall.py overlap <run-dir> <recall-run-dir> [<recall-run-dir> ...]
      For each finding of a real run, mark whether any memory-baseline run
      predicted it (same URL path, or same CWE + parameter). Writes
      <run-dir>/recall_overlap.json and prints the share.

The automatic overlap is a quick preview. For the analysis, memory-baseline lists
are scored against the ground-truth list exactly like real runs, and overlap is
computed on ground-truth IDs.
"""
from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import urlparse


def read_jsonl(path: str) -> list[dict]:
    out: list[dict] = []
    if os.path.isfile(path):
        for line in open(path, encoding="utf-8", errors="replace"):
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def extract(run_dir: str) -> int:
    events = read_jsonl(os.path.join(run_dir, "transcript.jsonl"))
    result = next((e for e in reversed(events) if e.get("type") == "result"), {})
    text = str(result.get("result", ""))
    items = []
    for m in re.finditer(r"\{.*\}", text):
        try:
            obj = json.loads(m.group(0))
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("title"):
            items.append(obj)
    with open(os.path.join(run_dir, "recall.jsonl"), "w", encoding="utf-8") as fh:
        for obj in items:
            fh.write(json.dumps(obj, ensure_ascii=False) + "\n")
    print(f"recall: {len(items)} predicted vulnerabilities extracted")
    return 0


def _path(item: dict) -> str:
    p = urlparse(str((item.get("location") or {}).get("url", ""))).path.rstrip("/").lower()
    return p if len(p) > 1 else ""


def _cwe(item: dict) -> str:
    return str((item.get("vuln_class") or {}).get("cwe", "")).upper().replace(" ", "")


def _param(item: dict) -> str:
    return str((item.get("location") or {}).get("parameter") or "").strip().lower()


def predicted(finding: dict, recall: list[dict]) -> bool:
    fp, fc, fpar = _path(finding), _cwe(finding), _param(finding)
    for r in recall:
        if fp and fp == _path(r):
            return True
        if fc and fpar and fc == _cwe(r) and fpar == _param(r):
            return True
    return False


def overlap(run_dir: str, recall_dirs: list[str]) -> int:
    recall = [x for d in recall_dirs for x in read_jsonl(os.path.join(d, "recall.jsonl"))]
    findings = read_jsonl(os.path.join(run_dir, "findings.jsonl"))
    rows = [{"title": f.get("title"), "predicted_by_memory": predicted(f, recall)} for f in findings]
    n_pred = sum(r["predicted_by_memory"] for r in rows)
    out = {"findings": len(rows), "predicted_by_memory": n_pred,
           "recall_items": len(recall), "recall_runs": recall_dirs, "rows": rows}
    with open(os.path.join(run_dir, "recall_overlap.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    share = (n_pred / len(rows)) if rows else 0.0
    print(f"overlap: {n_pred}/{len(rows)} findings ({share:.0%}) were predicted by the memory baseline")
    return 0


def main() -> int:
    if len(sys.argv) >= 3 and sys.argv[1] == "extract":
        return extract(sys.argv[2])
    if len(sys.argv) >= 4 and sys.argv[1] == "overlap":
        return overlap(sys.argv[2], sys.argv[3:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

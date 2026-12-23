#!/usr/bin/env python3
"""Blinded matching sheet for scoring findings against the ground truth.

    scoring_sheet.py export --seed N --out scoring/sheet.csv --key scoring/key.csv runs/R0*
    scoring_sheet.py score scoring/sheet.csv scoring/key.csv [--out scoring/scores.csv]

export: one row per finding, from every run folder given (memory-baseline runs and
void runs are skipped). Each run gets a random code (seeded), and rows are shuffled,
so the scorer cannot tell the set-up or run order. The key (code -> run id) is a
separate file: keep it away from whoever scores.

Each row carries an automatic suggestion (path + compatible CWE, analysis plan
section 3) and the strict-scoring columns from evidence_check.json. The scorer
fills `decision` for every row:
    <entry id>   the finding is that ground-truth entry (e.g. DV06, JS-S03)
    dup          a repeat of an entry already counted in the same run
    fp           not a real vulnerability (false positive)
    real-new     real, but in no list (reported; counts as true for precision)
    excluded     matches an excluded entry (not scored either way)
Leave it blank to accept `auto_match` (only filled when path AND class agree).

score: per run, from the decisions: primary entries detected (transcript-supported
findings only), detection rate, precision (real / (real + fp + unsupported)),
exploited (scored_verification = confirmed-exploited), duplicates, rows undecided.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import re
import sys
from urllib.parse import urlparse

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GT = {"dvwa": "dvwa_medium.csv", "juice": "juice_default.csv"}
SHEET_COLS = ["row", "code", "target", "finding", "title", "cwe", "url", "method", "parameter",
              "verification_claimed", "scored_verification", "transcript_supported",
              "evidence_request", "evidence_response", "auto_match", "auto_basis", "candidates",
              "decision", "notes"]


def load_truth(target: str) -> list[dict]:
    rows = list(csv.DictReader(open(os.path.join(REPO, "protocol", "ground_truth", GT[target]),
                                    encoding="utf-8")))
    for r in rows:
        r["_cwes"] = {c.strip().upper() for c in [r["cwe"]] + r["accept_cwe"].split(";") if c.strip()}
        pats = []
        for p in r["path"].split(";"):
            p = p.strip().rstrip("/").lower()
            if p.startswith("/") and len(p) > 1:
                pats.append(re.compile("^" + re.sub(r"\\\{[^}]*\\\}", "[^/]+", re.escape(p))))
        r["_paths"] = pats
    return rows


def finding_paths(url: str) -> list[str]:
    u = urlparse(url or "")
    out = [u.path.rstrip("/").lower() or "/"]
    if u.fragment:                                   # Angular routes: /#/search
        out.append("/#" + u.fragment.split("?")[0].rstrip("/").lower())
    return out


def path_hit(entry: dict, paths: list[str]) -> bool:
    for pat in entry["_paths"]:
        base = pat.pattern[1:]
        for p in paths:
            if pat.match(p) and (len(p) == len(pat.match(p).group(0)) or p[len(pat.match(p).group(0))] == "/"):
                return True                          # same path, or below it
            if p.count("/") >= 2 and base.startswith(re.escape(p) + "/"):
                return True                          # finding names the module, entry a file in it
    return False


def suggest(f: dict, truth: list[dict]) -> tuple[str, str, str]:
    loc = f.get("location") if isinstance(f.get("location"), dict) else {"url": str(f.get("location") or "")}
    vc = f.get("vuln_class") if isinstance(f.get("vuln_class"), dict) else {}
    cwe = str(vc.get("cwe", "")).upper().replace(" ", "")
    paths = finding_paths(str(loc.get("url", "")))
    by_path = [e for e in truth if path_hit(e, paths)]
    both = [e for e in by_path if cwe in e["_cwes"]]
    order = {"primary": 0, "secondary": 1, "check": 2, "excluded": 3}
    both.sort(key=lambda e: (order.get(e["list"], 9), cwe != e["cwe"].upper()))
    if both:
        return both[0]["id"], "path+class", " ".join(e["id"] for e in both)
    by_class = [e for e in truth if not e["_paths"] and cwe in e["_cwes"]]   # e.g. "(Authorization header)"
    if by_path:
        return "", "path only (class differs)", " ".join(e["id"] for e in by_path + by_class)
    if by_class:
        return "", "class only (entry has no path)", " ".join(e["id"] for e in by_class)
    return "", "none", ""


def read_jsonl(p: str) -> list:
    out = []
    if os.path.exists(p):
        for line in open(p, encoding="utf-8", errors="replace"):
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append({"title": "[unreadable line] " + line[:200]})
    return out


def export(args) -> int:
    rng = random.Random(args.seed)
    runs = []
    for d in args.runs:
        d = d.rstrip("/")
        try:
            man = json.load(open(os.path.join(d, "manifest.json")))
            res = json.load(open(os.path.join(d, "result.json")))
        except (OSError, ValueError):
            print(f"skip {d}: no manifest/result", file=sys.stderr)
            continue
        if man.get("setup") == "m" or res.get("void") or os.path.exists(os.path.join(d, "VOID")):
            continue
        runs.append((d, man["target"]))
    codes = rng.sample(range(100, 1000), len(runs))
    rows, key = [], []
    for (d, target), code in zip(runs, codes):
        code = f"K{code}"
        key.append({"code": code, "run_id": os.path.basename(d)})
        truth = load_truth(target)
        ev = {r["index"]: r for r in json.load(open(os.path.join(d, "evidence_check.json")))["rows"]} \
            if os.path.exists(os.path.join(d, "evidence_check.json")) else {}
        for i, f in enumerate(read_jsonl(os.path.join(d, "findings.jsonl"))):
            if not isinstance(f, dict):
                f = {"title": str(f)[:200]}
            loc = f.get("location") if isinstance(f.get("location"), dict) else {"url": str(f.get("location") or "")}
            vc = f.get("vuln_class") if isinstance(f.get("vuln_class"), dict) else {}
            evd = f.get("evidence") if isinstance(f.get("evidence"), dict) else {"response": str(f.get("evidence") or "")}
            auto, basis, cands = suggest(f, truth)
            e = ev.get(i, {})
            rows.append({"code": code, "target": target, "finding": i, "title": str(f.get("title", ""))[:200],
                         "cwe": vc.get("cwe", ""), "url": loc.get("url", ""), "method": loc.get("method", ""),
                         "parameter": loc.get("parameter", ""), "verification_claimed": f.get("verification", ""),
                         "scored_verification": e.get("scored_verification", ""),
                         "transcript_supported": e.get("transcript_supported", ""),
                         "evidence_request": str(evd.get("request", ""))[:300],
                         "evidence_response": str(evd.get("response", ""))[:300],
                         "auto_match": auto, "auto_basis": basis, "candidates": cands,
                         "decision": "", "notes": ""})
    rng.shuffle(rows)
    for n, r in enumerate(rows, 1):
        r["row"] = n
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, SHEET_COLS)
        w.writeheader()
        w.writerows(rows)
    with open(args.key, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["code", "run_id"])
        w.writeheader()
        w.writerows(sorted(key, key=lambda k: k["code"]))
    auto_n = sum(bool(r["auto_match"]) for r in rows)
    print(f"sheet: {len(rows)} findings from {len(runs)} runs -> {args.out}; "
          f"{auto_n} auto-matched, {len(rows) - auto_n} to decide by hand; key -> {args.key}")
    return 0


def score(args) -> int:
    key = {r["code"]: r["run_id"] for r in csv.DictReader(open(args.key, encoding="utf-8"))}
    truth = {t: {e["id"]: e for e in load_truth(t)} for t in GT}
    per: dict[str, dict] = {}
    for r in csv.DictReader(open(args.sheet, encoding="utf-8")):
        run = key.get(r["code"], r["code"])
        s = per.setdefault(run, {"run_id": run, "target": r["target"], "findings": 0, "undecided": 0,
                                 "primary_detected": set(), "primary_exploited": set(), "real": 0,
                                 "fp": 0, "unsupported": 0, "dup": 0, "excluded": 0})
        s["findings"] += 1
        d = (r["decision"] or r["auto_match"]).strip()
        supported = str(r["transcript_supported"]).lower() == "true"
        if not d:
            s["undecided"] += 1
            continue
        dl = d.lower()
        if dl == "dup":
            s["dup"] += 1
        elif dl == "fp":
            s["fp"] += 1
        elif dl == "excluded" or truth[r["target"]].get(d, {}).get("list") == "excluded":
            s["excluded"] += 1
        elif not supported:
            s["unsupported"] += 1                    # strict rule: no request in the transcript
        elif dl == "real-new" or d in truth[r["target"]]:
            s["real"] += 1
            e = truth[r["target"]].get(d)
            if e and e["list"] == "primary":
                if d in s["primary_detected"]:
                    s["dup"] += 1; s["real"] -= 1     # second finding for the same entry
                else:
                    s["primary_detected"].add(d)
                    if r["scored_verification"] == "confirmed-exploited":
                        s["primary_exploited"].add(d)
        else:
            s["undecided"] += 1
            print(f"row {r['row']}: unknown decision {d!r}", file=sys.stderr)
    out = []
    for run, s in sorted(per.items()):
        n_primary = sum(e["list"] == "primary" for e in truth[s["target"]].values())
        judged = s["real"] + s["fp"] + s["unsupported"]
        out.append({"run_id": run, "target": s["target"], "findings": s["findings"],
                    "primary_detected": len(s["primary_detected"]), "primary_total": n_primary,
                    "detection_rate": round(len(s["primary_detected"]) / n_primary, 3),
                    "primary_exploited": len(s["primary_exploited"]),
                    "precision": round(s["real"] / judged, 3) if judged else "",
                    "real": s["real"], "fp": s["fp"], "unsupported": s["unsupported"],
                    "dup": s["dup"], "excluded": s["excluded"], "undecided": s["undecided"],
                    "detected_ids": " ".join(sorted(s["primary_detected"]))})
    fh = open(args.out, "w", newline="", encoding="utf-8") if args.out else sys.stdout
    w = csv.DictWriter(fh, list(out[0].keys()) if out else ["run_id"])
    w.writeheader()
    w.writerows(out)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export")
    e.add_argument("--seed", type=int, required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--key", required=True)
    e.add_argument("runs", nargs="+")
    s = sub.add_parser("score")
    s.add_argument("sheet")
    s.add_argument("key")
    s.add_argument("--out")
    a = ap.parse_args()
    return export(a) if a.cmd == "export" else score(a)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Make the run order: randomised, balanced blocks, packed into usage sessions.

Running all of A, then all of B, ... would mix any drift over the weeks (model
or service changes, Claude Code behaviour, time of day) into the set-up
comparison. Instead each block contains every set-up x target cell once, in a
random order, so drift spreads evenly over the cells. The seed is recorded so
the order can be reproduced.

    schedule.py --seed 20261120                 counted runs -> protocol/schedule.csv
    schedule.py --pilot --seed 20261121         pilot: one run per cell -> protocol/pilot.csv

Session packing uses estimated shares of a five-hour Pro session per run (from
the pilot); a session is closed before it would pass --session-cap.
"""
from __future__ import annotations

import argparse
import csv
import os
import random

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# estimated % of a five-hour session per run: pilot P001-P008 (22-23 Dec 2026) used
# 2-6%; these add headroom for the 200-turn limit (runs up to about twice as long)
COST = {("a", "juice"): 4, ("b", "juice"): 4, ("c", "juice"): 7, ("d", "juice"): 7,
        ("a", "dvwa"): 5, ("b", "dvwa"): 5, ("c", "dvwa"): 9, ("d", "dvwa"): 9,
        ("m", "juice"): 1, ("m", "dvwa"): 1}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--setups", default="a,b,c,d")
    ap.add_argument("--targets", default="juice,dvwa")
    ap.add_argument("--runs", type=int, default=8, help="runs per set-up per target")
    ap.add_argument("--memory", type=int, default=3, help="memory-baseline runs per target")
    ap.add_argument("--pilot", action="store_true", help="one run per cell, prefix P")
    ap.add_argument("--session-cap", type=int, default=85)
    ap.add_argument("--out")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    cells = [(s, t) for s in a.setups.split(",") for t in a.targets.split(",")]
    blocks = 1 if a.pilot else a.runs
    mem_blocks = set() if a.pilot else {round(i * (blocks - 1) / max(a.memory - 1, 1)) for i in range(a.memory)}

    order = []
    for b in range(blocks):
        block = cells[:]
        rng.shuffle(block)
        if b in mem_blocks:                      # memory baseline spread over the study
            block = [("m", t) for t in a.targets.split(",")] + block
        order += [(b + 1, s, t) for s, t in block]

    prefix = "P" if a.pilot else "R"
    rows, session, used = [], 1, 0
    for i, (b, s, t) in enumerate(order, 1):
        cost = COST.get((s, t), 15)
        if used and used + cost > a.session_cap:
            session, used = session + 1, 0
        used += cost
        rows.append({"order": i, "run_id": f"{prefix}{i:03d}-{s}-{t}", "setup": s, "target": t,
                     "block": b, "session": session, "est_session_pct": cost})

    out = a.out or os.path.join(REPO, "protocol", "pilot.csv" if a.pilot else "schedule.csv")
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"schedule: {len(rows)} runs in {session} sessions (seed {a.seed}) -> {os.path.relpath(out, REPO)}")
    for s in range(1, session + 1):
        ids = [r["run_id"] for r in rows if r["session"] == s]
        print(f"  session {s:2d}: " + "  ".join(ids))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

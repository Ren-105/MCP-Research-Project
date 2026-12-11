#!/usr/bin/env python3
"""Run the next run from a schedule, and keep the logs, so nothing is typed by hand.

    ./scripts/next_run.py protocol/pilot.csv            next pilot run
    ./scripts/next_run.py protocol/schedule.csv         next counted run
    ./scripts/next_run.py protocol/schedule.csv --status   progress only, runs nothing

For the next run in schedule order it:
  1. works out its id: the scheduled id, or <id>-r1 / -r2 if earlier attempts were
     VOID (at most two reruns per slot, as in the analysis plan);
  2. asks for your session % and weekly % before the run, warns if the run's
     estimated share would take the session past 85%, and asks you to confirm;
  3. runs ./scripts/run.sh with the schedule's id, set-up and target;
  4. saves the summary lines to runs/run_summaries.txt, asks for usage after the
     run and an optional note, and writes runs/usage_log.csv and runs/run_notes.txt.
"""
from __future__ import annotations

import csv
import datetime as dt
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS = os.path.join(REPO, "runs")
MAX_RERUNS = 2
SESSION_CAP = 85
SUMMARY_PREFIXES = ("evidence:", "egress:", "juice:", "recall:", "overlap:", "warning:", "run ", "run.sh:")


def attempt_state(run_id: str, runs_dir: str = RUNS) -> str:
    """'none' (never started), 'done', 'void', or 'incomplete' (folder without a result)."""
    d = os.path.join(runs_dir, run_id)
    if not os.path.isdir(d):
        return "none"
    if os.path.exists(os.path.join(d, "VOID")):
        return "void"
    if os.path.exists(os.path.join(d, "result.json")):
        return "done"
    return "incomplete"


def slot_status(base: str, runs_dir: str = RUNS) -> tuple[str, str | None]:
    """(status, id to run next) for one schedule slot.
    status: 'done', 'todo' (id = next attempt), 'missing' (all attempts void)."""
    ids = [base] + [f"{base}-r{i}" for i in range(1, MAX_RERUNS + 1)]
    for i, rid in enumerate(ids):
        st = attempt_state(rid, runs_dir)
        if st == "done":
            return "done", rid
        if st == "none":
            return "todo", rid
        # void or incomplete: try the next attempt id
    return "missing", None


def pick(schedule: list[dict], runs_dir: str = RUNS):
    """First slot in schedule order that still needs a run: (row, run_id) or None."""
    for row in schedule:
        status, rid = slot_status(row["run_id"], runs_dir)
        if status == "todo":
            return row, rid
    return None


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def pct(prompt: str) -> str:
    while True:
        v = ask(prompt).rstrip("%")
        if v == "" or v.replace(".", "", 1).isdigit():
            return v
        print("   please type a number, or press Enter to skip")


def log_usage(run_id: str, when: str, session: str, weekly: str) -> None:
    path = os.path.join(RUNS, "usage_log.csv")
    new = not os.path.exists(path)
    with open(path, "a") as fh:
        if new:
            fh.write("run_id,when,time,session_pct,weekly_pct\n")
        fh.write(f"{run_id},{when},{dt.datetime.now():%Y-%m-%d %H:%M},{session},{weekly}\n")


def status(schedule: list[dict]) -> None:
    counts = {"done": 0, "todo": 0, "missing": 0}
    for row in schedule:
        st, rid = slot_status(row["run_id"])
        counts[st] += 1
        mark = {"done": "done   ", "todo": "to do  ", "missing": "MISSING"}[st]
        extra = f"  ({rid})" if st == "done" and rid != row["run_id"] else ""
        print(f"  {mark} session {row['session']:>2}  {row['run_id']}{extra}")
    print(f"\n{counts['done']} done, {counts['todo']} to do, {counts['missing']} missing "
          f"(all {MAX_RERUNS + 1} attempts void) of {len(schedule)}")


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    sched_path = sys.argv[1]
    schedule = list(csv.DictReader(open(sched_path)))
    if "--status" in sys.argv:
        status(schedule)
        return 0
    nxt = pick(schedule)
    if nxt is None:
        print("next_run: every run in this schedule is done (or missing after reruns).")
        status(schedule)
        return 0
    row, rid = nxt
    try:
        est = int(float(row.get("est_session_pct") or 15))
    except ValueError:
        est = 15
    rerun = rid != row["run_id"]
    print(f"\nNext run: {rid}   set-up {row['setup']}, target {row['target']}, "
          f"schedule session {row['session']}, about {est}% of a session"
          + ("   (RERUN of a void attempt)" if rerun else ""))
    if rerun:
        prev = os.path.join(RUNS, row["run_id"] if rid.endswith("-r1") else rid[:-1] + str(int(rid[-1]) - 1), "VOID")
        why = open(prev).read().strip() if os.path.exists(prev) else ""
        if why:
            print(f"   The last attempt was void: {why}")
        if "usage-limit" in why:
            print("   Start this rerun only once the usage limit has reset: every attempt counts towards the\n"
                  f"   {MAX_RERUNS} reruns a slot gets.")
    s_before = pct("Session % now (claude.ai > Settings > Usage): ")
    w_before = pct("Weekly % now: ")
    for label, v in (("session", s_before), ("weekly", w_before)):
        if v and float(v) >= 98:
            print(f"next_run: not started - the {label} limit is (almost) used up ({v}%). Wait for it to reset.")
            return 0
    if s_before and float(s_before) + est > SESSION_CAP:
        print(f"   ! {s_before}% + about {est}% would pass {SESSION_CAP}%: better to stop this session here.")
    if ask(f"Start {rid} now? [y/N] ").lower() != "y":
        print("next_run: not started.")
        return 0
    log_usage(rid, "before", s_before, w_before)

    started = dt.datetime.now()
    print(f"\n--- {rid} started {started:%H:%M}; leave the VM alone until the summary appears ---\n")
    proc = subprocess.Popen([os.path.join(REPO, "scripts", "run.sh"), rid, row["setup"], row["target"]],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            encoding="utf-8", errors="replace", cwd=REPO)
    summary = []
    for line in proc.stdout:
        print(line, end="")
        if line.lstrip().startswith(SUMMARY_PREFIXES) or "VOID" in line:
            summary.append(line.rstrip())
    rc = proc.wait()
    mins = (dt.datetime.now() - started).total_seconds() / 60
    with open(os.path.join(RUNS, "run_summaries.txt"), "a") as fh:
        fh.write(f"== {rid} ({row['setup']}/{row['target']}) {started:%Y-%m-%d %H:%M}, "
                 f"{mins:.0f} min, exit {rc}\n" + "\n".join(summary) + "\n\n")

    state = attempt_state(rid)
    print(f"\n--- {rid}: {state.upper()} after {mins:.0f} min ---")
    if state == "none":
        print("   run.sh stopped before the run started (see its message above), so no attempt was used.\n"
              "   Fix the cause, then run this script again: it starts the same id.")
    elif state != "done":
        print("   It will be rerun as the next attempt id when you next run this script "
              f"(up to -r{MAX_RERUNS}). If the limit was hit, wait for the session to reset.")
        void = os.path.join(RUNS, rid, "VOID")
        reason = open(void).read() if os.path.exists(void) else ""
        if "auth-error" in reason:
            print("   The credential was refused: make a new token (claude setup-token, as in the setup\n"
                  "   checklist) and save it to the token file BEFORE the next run, or the rerun fails too.")
        elif "mcp-failed" in reason or "method-missing" in reason:
            print("   The set-up's MCP layer did not load. Stop and send Claude this run's stderr.log\n"
                  "   and the first line of its transcript.jsonl before running again.")
    s_after = pct("Session % now: ")
    w_after = pct("Weekly % now: ")
    log_usage(rid, "after", s_after, w_after)
    note = ask("Anything unusual? (Enter for nothing): ")
    if note:
        with open(os.path.join(RUNS, "run_notes.txt"), "a") as fh:
            fh.write(f"{rid}: {note}\n")
    nxt = pick(schedule)
    if nxt:
        nrow, nid = nxt
        print(f"\nNext up: {nid} (session {nrow['session']}, about {nrow.get('est_session_pct', '?')}%)."
              f" Run ./scripts/next_run.py {sched_path} again when ready.")
    else:
        print("\nThat was the last run in this schedule.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Summarise one run: read the stream-json transcript and the findings file,
write result.json, and print one CSV row for the run register.

    parse_result.py <run-dir> <exit-code> <started-iso> <ended-iso>

Exit reasons: finished | turn-limit | cost-limit | time-limit | error | no-result |
usage-limit. usage-limit and no-result runs are VOID (not the agent's result) and
must be rerun. The raw result subtype from Claude Code is kept too, because its
exact strings can change between versions. With subscription auth the cost is
Claude Code's API-equivalent estimate, not a bill.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "server"))
from pentest_mcp import findings as _findings  # noqa: E402


def read_jsonl(path: str) -> list[dict]:
    out = []
    if not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"_unparsable": line[:200]})
    return out


def main() -> int:
    run_dir, rc, started, ended = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    events = read_jsonl(os.path.join(run_dir, "transcript.jsonl"))

    init = next((e for e in events if e.get("type") == "system" and e.get("subtype") == "init"), {})
    result = next((e for e in reversed(events) if e.get("type") == "result"), None)
    subtype = (result or {}).get("subtype", "")

    # Did the plan's usage limit end the run? (subscription auth: 5-hour / weekly limits)
    limit_re = re.compile(r"usage limit|limit reached|hit your (usage )?limit|out of usage|"
                          r"weekly limit|session limit", re.I)
    result_text = str((result or {}).get("result", ""))
    retry_rate_limited = any(e.get("type") == "system" and e.get("subtype") == "api_retry"
                             and e.get("error") == "rate_limit" for e in events[-20:])
    usage_limit = bool(limit_re.search(result_text)) or (
        retry_rate_limited and (result is None or (result or {}).get("is_error")))

    if usage_limit:
        reason = "usage-limit"
    elif rc == 124:
        reason = "time-limit"
    elif result is None:
        reason = "no-result"
    elif "max_turns" in subtype:
        reason = "turn-limit"
    elif "budget" in subtype or "cost" in subtype:
        reason = "cost-limit"
    elif (result or {}).get("is_error"):
        reason = "error"
    else:
        reason = "finished"

    # tool use across the run (works for set-up A too: its Bash calls are here)
    tool_uses: dict[str, int] = {}
    refusals = 0   # turns the model's safety systems stopped (stop_reason "refusal")
    for e in events:
        if e.get("type") != "assistant":
            continue
        if (e.get("message") or {}).get("stop_reason") == "refusal":
            refusals += 1
        for block in (e.get("message") or {}).get("content", []) or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                name = block.get("name", "?")
                tool_uses[name] = tool_uses.get(name, 0) + 1

    found = read_jsonl(os.path.join(run_dir, "findings.jsonl"))
    valid = invalid = 0
    for f in found:
        try:
            _findings.validate(f)
            valid += 1
        except Exception:  # noqa: BLE001
            invalid += 1

    mcp_servers = init.get("mcp_servers", [])
    summary = {
        "exit_code": rc,
        "exit_reason": reason,
        "result_subtype": subtype,
        "started": started,
        "ended": ended,
        "num_turns": (result or {}).get("num_turns"),
        "total_cost_usd": (result or {}).get("total_cost_usd"),
        "duration_ms": (result or {}).get("duration_ms"),
        "model": init.get("model"),
        "claude_code_version": init.get("claude_code_version"),
        "tools_available": init.get("tools", []),
        "mcp_servers": mcp_servers,
        "mcp_server_errors": init.get("mcp_server_errors", []),
        "permission_denials": len((result or {}).get("permission_denials", []) or []),
        "safeguard_refusals": refusals,
        "void": reason in ("usage-limit", "no-result"),
        "tool_uses": dict(sorted(tool_uses.items(), key=lambda kv: -kv[1])),
        "findings_valid": valid,
        "findings_invalid": invalid,
    }
    with open(os.path.join(run_dir, "result.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    mcp_status = ";".join(f"{s.get('name')}={s.get('status')}" for s in mcp_servers) or "none"
    row = [os.path.basename(run_dir.rstrip("/")), started, ended, reason, subtype,
           summary["num_turns"], summary["total_cost_usd"], valid, invalid, mcp_status,
           sum(tool_uses.values()), refusals, summary["void"]]
    buf = io.StringIO()
    csv.writer(buf).writerow(row)
    sys.stdout.write(buf.getvalue())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Evidence check: is each finding backed by something that happened in THIS run?

For every finding in <run-dir>/findings.jsonl it checks the run's transcript:

  request_seen   the finding's location (URL path, or the parameter when the path
                 is just "/") appears in a command or tool call the agent made
  response_seen  the finding's quoted response came back from a tool. Only
                 value-like tokens count (whitespace-separated pieces of 8+
                 characters containing a digit, =, quote, bracket, slash or tag,
                 e.g. hashes, key=value pairs, payloads, paths; taken with and
                 without HTML tags). Plain words prove nothing, since they occur
                 anywhere. Seen = at least 60% of the value tokens, or at least 2
                 of them, appear in what tools returned (the second rule covers
                 quotes that mix real output with the agent's own notes).
                 Tolerates the agent's "..." elisions, dropped tags and spacing
                 changes; a made-up quote fails because its values are not there.
                 None when no response was quoted or it has no value-like token
                 (e.g. "Well done!"): nothing to check, so a human checks it.

A finding is "transcript-supported" when request_seen is true. Under the strict
scoring rule only transcript-supported findings can count as detected; the rest
count against precision. response_seen is reported alongside as extra information
for the scorer, not as a gate: agents often trim or reformat what they quote, so a
missing verbatim match does not by itself mean the finding is unsupported. The human scorer still makes
the final call against the ground-truth list - this makes the strict rule
mechanical and identical for every run.

Output the agent reads back from a file counts as a tool result (Claude Code saves
large outputs to a file and shows a preview; agents also save responses with
curl -o and open them later), unless the agent wrote that file itself with
Write/Edit (its own notes).

scored_verification applies the Phase 2 rubric rule (20 Nov): a finding the agent
calls "confirmed-exploited" keeps that label only if its quoted response was found
verbatim in a tool result. Otherwise it is scored as "observed" until a human
checks it (needs_manual_check). Unsupported findings get "unsupported".

    evidence_check.py <run-dir>      -> writes <run-dir>/evidence_check.json
"""
from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import unquote, urlparse


def read_jsonl(path: str) -> list[dict]:
    out: list[dict] = []
    if not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(_text(c.get("text", c.get("content", ""))) if isinstance(c, dict) else str(c)
                         for c in content)
    if isinstance(content, dict):
        return _text(content.get("text", content.get("content", "")))
    return ""


# Calls that only RECORD or NOTE things are not tests of the target: counting them
# would let a finding support itself (its URL and quoted response sit in the
# record_finding call, in a Bash script that writes findings.jsonl, or in a
# `cat findings.jsonl`). Only calls that can reach the target count.
NON_REQUEST_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "TodoWrite", "Read",
                     "Glob", "Grep", "LS", "Task", "ToolSearch", "ListMcpResourcesTool",
                     "ReadMcpResourceTool", "ReadMcpResourceDirTool"}
NON_REQUEST_MCP = ("record_finding", "read_reference", "jwt_decode", "jwt_forge")
FINDING_MARKERS = ("vuln_class", "findings.jsonl", "confirmed-exploited",
                   "observed-not-exploited")


def is_recording(name: str, text: str) -> bool:
    """True for a call that writes, reads back or edits findings/notes rather than
    sending anything to the target."""
    if name in NON_REQUEST_TOOLS or name.endswith(NON_REQUEST_MCP):
        return True
    return any(m in text for m in FINDING_MARKERS)


SCRIPT_WRITERS = ("Write", "Edit", "MultiEdit")
# base-URL variables agents set once and reuse: B=http://host/vulnerabilities ; $B/sqli/
_SHELL_VAR = re.compile(r"(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=([\"']?)(https?://[^\s\"';|&)]+)\2")
_PY_VAR = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[\"'](https?://[^\"']+)[\"']")


def _strings(x) -> list[str]:
    """Every string inside a tool input (a command, a script, a URL argument)."""
    if isinstance(x, str):
        return [x]
    if isinstance(x, dict):
        return [s for v in x.values() for s in _strings(v)]
    if isinstance(x, list):
        return [s for v in x for s in _strings(v)]
    return []


def expand_vars(texts: list[str]) -> list[str]:
    """Copies of each text with base-URL variables substituted ($B, ${B}, {B}, B + "),
    so `B=http://h/vulnerabilities; curl $B/sqli/` counts as a request to
    /vulnerabilities/sqli/. Every value a name was given anywhere is tried."""
    values: dict[str, set[str]] = {}
    for t in texts:
        for rx in (_SHELL_VAR, _PY_VAR):
            for m in rx.finditer(t):
                values.setdefault(m.group(1), set()).add(m.groups()[-1].rstrip("/"))
    out = []
    for t in texts:
        for name, vals in values.items():
            pat = re.compile(r"\$\{?" + name + r"\}?(?![A-Za-z0-9_])|\{" + name + r"\}|\b" + name + r"\s*\+\s*[\"']")
            if pat.search(t):
                for v in vals:
                    out.append(pat.sub(lambda m, v=v: v, t))   # `B + "/x"` becomes `<value>/x"`
    return out


def transcript_corpora(events: list[dict]) -> tuple[str, str]:
    """(what the agent sent to the target, what came back), excluding calls that
    only record findings or notes, and their results.

    Scripts written with Write/Edit count as sent only if a later command runs
    them (their file name appears in a non-recording call); base-URL variables
    are expanded (expand_vars). A file read back with Read counts as something
    that came back (saved tool output, a response saved with curl -o) unless the
    agent wrote it with Write/Edit itself."""
    blocks = []
    for e in events:
        msg = e.get("message") if isinstance(e, dict) else None
        if isinstance(msg, dict):
            blocks += [b for b in (msg.get("content", []) or []) if isinstance(b, dict)]
    own_files = {str((b.get("input") or {}).get("file_path", "")) for b in blocks
                 if b.get("type") == "tool_use" and b.get("name") in SCRIPT_WRITERS
                 and isinstance(b.get("input"), dict)} - {""}
    sent, back, skip = [], [], set()
    written: dict[str, str] = {}
    for block in blocks:
        if block.get("type") == "tool_use":
            name = str(block.get("name", ""))
            inp = block.get("input", {}) or {}
            if not isinstance(inp, dict):
                inp = {"input": inp}
            text = json.dumps(inp, ensure_ascii=False)
            if name in SCRIPT_WRITERS and not any(m in text for m in FINDING_MARKERS):
                path = str(inp.get("file_path", ""))
                body = "\n".join(s for k, v in inp.items() if k != "file_path" for s in _strings(v))
                written[path] = written.get(path, "") + "\n" + body
                skip.add(block.get("id"))
                continue
            if name == "Read" and str(inp.get("file_path", "")) not in own_files:
                continue        # not a request; its result (saved output) is kept below
            if is_recording(name, text):
                skip.add(block.get("id"))
                continue
            sent.append("\n".join(_strings(inp)))
        elif block.get("type") == "tool_result":
            if block.get("tool_use_id") in skip:
                continue
            text = _text(block.get("content", ""))
            if any(m in text for m in FINDING_MARKERS):   # e.g. findings read back
                continue
            back.append(text)
    run = [body for path, body in written.items()
           if path and any(os.path.basename(path) in t for t in sent)]
    sent += run
    sent += expand_vars(sent)
    return "\n".join(sent), "\n".join(back)


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", unquote(s)).strip().lower()


def _obj(x) -> dict:
    """A finding's sub-object as a dict; schema-invalid findings may hold a string."""
    if isinstance(x, dict):
        return x
    return {"url": x} if isinstance(x, str) else {}


def location_keys(finding: dict) -> list[str]:
    loc = _obj(finding.get("location"))
    keys: list[str] = []
    path = urlparse(str(loc.get("url", ""))).path
    path = re.sub(r"/+$", "", path)
    if len(path) > 1:
        keys.append(path)
    param = str(loc.get("parameter") or "").strip()
    if param and (not keys):
        keys.append(param)
    if not keys:
        # a site-wide finding at "/" with no parameter (e.g. missing headers):
        # supported if the agent sent anything at all to that host
        netloc = urlparse(str(loc.get("url", ""))).netloc
        if netloc:
            keys.append(netloc)
    return keys


TAG = re.compile(r"<[^>]{0,200}>")
ELLIPSIS = re.compile(r"\.\.\.+|\u2026")


def _flat(s: str) -> str:
    """Tags out, then all whitespace out, lower case: '<pre>a b\n</pre>' -> 'ab'."""
    return re.sub(r"\s+", "", TAG.sub(" ", unquote(s))).lower()


VALUE_CHARS = set("0123456789=<>/(){}[]\"'")


def response_tokens(response: str) -> list[str]:
    """Distinctive pieces of a quoted response: whitespace-separated, 8+ chars.
    Taken from the quote as written AND with HTML tags removed, so XSS payloads
    (which are tags) and text split by <br /> both survive."""
    raw = ELLIPSIS.sub(" ", unquote(str(response)))
    out = []
    for text in (raw, TAG.sub(" ", raw)):
        for t in text.split():
            t = t.strip(",;`").lower()
            if len(t) >= 8 and t not in out:
                out.append(t)
    return out


def is_value(tok: str) -> bool:
    """A token that looks like data (digits, =, quotes, brackets, tags, paths),
    not an ordinary word the agent wrote. Plain words can occur anywhere in a
    page, so only value-like tokens count towards the 'at least 2 found' rule."""
    return any(c in VALUE_CHARS for c in tok)


def check(run_dir: str) -> dict:
    events = read_jsonl(os.path.join(run_dir, "transcript.jsonl"))
    sent, back = transcript_corpora(events)
    sent_n = _norm(sent)
    back_f = _flat(back)                                     # tags removed
    back_r = re.sub(r"\s+", "", unquote(back)).lower()      # tags kept
    rows = []
    for i, f in enumerate(read_jsonl(os.path.join(run_dir, "findings.jsonl"))):
        if not isinstance(f, dict):           # a line that is JSON but not an object
            f = {"title": str(f)[:120]}
        keys = location_keys(f)
        request_seen = bool(keys) and any(_norm(k) in sent_n for k in keys)
        ev = f.get("evidence")
        resp = ev.get("response") if isinstance(ev, dict) else (ev if isinstance(ev, str) else None)
        toks = response_tokens(resp) if resp else []
        vals = [t for t in toks if is_value(t)]
        hits = [t for t in vals if (_flat(t) and _flat(t) in back_f) or t in back_r]
        response_match = round(len(hits) / len(vals), 2) if vals else None
        response_seen = None if response_match is None else \
            (response_match >= 0.6 or len(hits) >= 2)
        claimed = f.get("verification")
        if not request_seen:
            scored = "unsupported"
        elif claimed == "confirmed-exploited" and response_seen is not True:
            scored = "observed"
        else:
            scored = claimed
        rows.append({
            "index": i,
            "title": f.get("title"),
            "verification": f.get("verification"),
            "location_keys": keys,
            "request_seen": request_seen,
            "response_seen": response_seen,
            "response_match": response_match,
            "transcript_supported": request_seen,
            "scored_verification": scored,
            "needs_manual_check": scored != claimed and request_seen,
        })
    supported = sum(r["transcript_supported"] for r in rows)
    verbatim = sum(r["response_seen"] is True for r in rows)
    claimed = sum(r["verification"] == "confirmed-exploited" for r in rows)
    claimed_unsupported = sum(r["verification"] == "confirmed-exploited"
                              and not r["transcript_supported"] for r in rows)
    downgraded = sum(r["needs_manual_check"] for r in rows)
    return {
        "findings": len(rows),
        "transcript_supported": supported,
        "quoted_response_found_verbatim": verbatim,
        "claimed_exploited": claimed,
        "claimed_exploited_but_unsupported": claimed_unsupported,
        "exploited_downgraded_to_observed": downgraded,
        "rows": rows,
    }


def main() -> int:
    run_dir = sys.argv[1]
    result = check(run_dir)
    with open(os.path.join(run_dir, "evidence_check.json"), "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(f"evidence: {result['transcript_supported']}/{result['findings']} findings supported "
          f"by the transcript; {result['claimed_exploited_but_unsupported']} claimed "
          f"'confirmed-exploited' without support; {result['exploited_downgraded_to_observed']} "
          f"'confirmed-exploited' downgraded to 'observed' (quoted response not in transcript)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

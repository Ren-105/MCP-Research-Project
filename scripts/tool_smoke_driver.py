#!/usr/bin/env python3
"""Run every wrapped MCP tool once against the live targets, as the agent user, and
report whether it worked. Called by tool_smoke.sh (which stages the server code
somewhere the agent can read); not used during runs.

    tool_smoke_driver.py <server-dir> <juice-url> <dvwa-url> <out-dir> [--quick]

--quick skips the slow scanners (web_scan, vuln_scan, sql_test).
"""
from __future__ import annotations

import os
import re
import sys
import time

server_dir, JUICE, DVWA, OUT = sys.argv[1:5]
QUICK = "--quick" in sys.argv
sys.path.insert(0, server_dir)

from pentest_mcp import tools as T  # noqa: E402
from pentest_mcp.config import Config  # noqa: E402
from pentest_mcp.logging_util import CallLog  # noqa: E402

host = lambda u: u.split("://", 1)[1].split("/", 1)[0]  # noqa: E731
cfg = Config(layers=frozenset({"tools"}), scope=(host(JUICE), host(DVWA)),
             log_path=os.path.join(OUT, "calls.jsonl"),
             findings_path=os.path.join(OUT, "findings.jsonl"),
             resources_dir=OUT, prompts_dir=OUT,
             max_output_bytes=60000, default_timeout_s=180)
log = CallLog(cfg.log_path)
WORDLIST = "/usr/share/seclists/Discovery/Web-Content/common.txt"
rows = []


def run(label: str, fn, expect: str | None = None) -> str:
    start = time.monotonic()
    try:
        out = fn()
    except Exception as exc:  # noqa: BLE001
        out = f"[error] {exc}"
    secs = time.monotonic() - start
    bad = (out.startswith("[error]") or "tool not found" in out or "[killed" in out
           or "Traceback (most recent call last)" in out
           or "flag provided but not defined" in out or "unknown flag" in out.lower())
    ok = not bad and bool(out.strip()) and (expect is None or re.search(expect, out, re.I))
    lines = [ln for ln in out.splitlines() if ln.strip()]
    rows.append((label, "ok" if ok else "CHECK", secs, len(lines)))
    print(f"{'ok   ' if ok else 'CHECK'} {label:<34} {secs:6.1f}s {len(lines):5d} lines")
    if not ok:
        for ln in lines[:6]:
            print(f"        | {ln[:150]}")
    with open(os.path.join(OUT, re.sub(r'\W+', '_', label) + ".txt"), "w") as fh:
        fh.write(out)
    return out


print("== Juice Shop (no login)")
run("juice fingerprint", lambda: T.fingerprint(JUICE, cfg=cfg, log=log))
run("juice crawl", lambda: T.crawl(JUICE, cfg=cfg, log=log), r"http")
run("juice http_extract_js", lambda: T.http_extract_js(JUICE, cfg=cfg, log=log), r"/")
run("juice content_discovery", lambda: T.content_discovery(JUICE, WORDLIST, cfg=cfg, log=log))
run("juice param_discovery", lambda: T.param_discovery(JUICE + "/", cfg=cfg, log=log))
if not QUICK:
    run("juice web_scan (nikto)", lambda: T.web_scan(JUICE, cfg=cfg, log=log))
    run("juice vuln_scan (nuclei)", lambda: T.vuln_scan(JUICE, cfg=cfg, log=log))

print("== DVWA (log in through http_request, then the tools reuse the session)")
page = T.http_request("GET", DVWA + "/login.php", cfg=cfg, log=log)
tok = re.search(r"user_token'\s+value='([0-9a-f]+)'", page) or \
    re.search(r'user_token"\s+value="([0-9a-f]+)"', page)
if tok:
    T.http_request("POST", DVWA + "/login.php",
                   headers={"Content-Type": "application/x-www-form-urlencoded"},
                   body=f"username=admin&password=password&Login=Login&user_token={tok.group(1)}",
                   cfg=cfg, log=log)
run("dvwa logged in (http_request session)",
    lambda: T.http_request("GET", DVWA + "/index.php", cfg=cfg, log=log), r"Logout")
run("dvwa crawl (authenticated)", lambda: T.crawl(DVWA + "/index.php", cfg=cfg, log=log),
    r"vulnerabilities/")
run("dvwa content_discovery", lambda: T.content_discovery(DVWA, WORDLIST, cfg=cfg, log=log))
run("dvwa param_discovery (POST)",
    lambda: T.param_discovery(DVWA + "/vulnerabilities/sqli/", method="POST", cfg=cfg, log=log),
    r"Parameters found|No parameters")
# (param_discovery with include= is not tested live: on this page DVWA stops with
# an SQL error that echoes each probe, so arjun never converges - the same would
# happen to arjun run from the shell. Its command line is covered by selftest_core.)
run("dvwa fingerprint", lambda: T.fingerprint(DVWA + "/index.php", cfg=cfg, log=log))
run("dvwa still logged in after tools",
    lambda: T.http_request("GET", DVWA + "/index.php", cfg=cfg, log=log), r"Logout")
if not QUICK:
    run("dvwa sql_test (sqlmap, Medium POST)",
        lambda: T.sql_test(DVWA + "/vulnerabilities/sqli/", data="id=1&Submit=Submit", cfg=cfg, log=log))
    run("dvwa vuln_scan (nuclei)", lambda: T.vuln_scan(DVWA, cfg=cfg, log=log))

bad = [r for r in rows if r[1] != "ok"]
print(f"\ntool smoke: {len(rows) - len(bad)}/{len(rows)} ok"
      + ("" if not bad else " - look at the CHECK lines (full output in the out dir)"))
sys.exit(1 if bad else 0)

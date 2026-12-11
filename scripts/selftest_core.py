#!/usr/bin/env python3
"""Self-test for the dependency-free core: scope, jwt, findings, runner, config.

Runs anywhere with just Python 3 (no MCP SDK, no network, no Kali tools). It does
NOT test the MCP binding or the scanner wrappers - those need the Kali host and
the MCP SDK (use scripts/contract_test.py there).

    python3 scripts/selftest_core.py
"""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))

from pentest_mcp import config, findings, jwt_tool, scope  # noqa: E402
from pentest_mcp.config import Config  # noqa: E402
from pentest_mcp.logging_util import CallLog  # noqa: E402
from pentest_mcp.runner import run_tool  # noqa: E402

passed = 0
failed = 0


def check(name: str, cond: bool) -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}")


def expect_raises(name: str, fn, exc) -> None:
    try:
        fn()
        check(name, False)
    except exc:
        check(name, True)


print("config:")
check("parse_layers valid", config.parse_layers("tools,prompts") == frozenset({"tools", "prompts"}))
expect_raises("parse_layers rejects unknown", lambda: config.parse_layers("tools,wat"), ValueError)
expect_raises("parse_scope rejects empty", lambda: config.parse_scope("  "), ValueError)

print("scope:")
SCOPE = ("10.0.0.10:3000", "10.0.0.11:4280")
check("allows in-scope url", scope.check("http://10.0.0.10:3000/rest", SCOPE) is None)
expect_raises("blocks other host", lambda: scope.check("http://example.com", SCOPE), scope.ScopeError)
expect_raises("blocks wrong port", lambda: scope.check("http://10.0.0.10:9999", SCOPE), scope.ScopeError)
check("allows host when scope has no port", scope.check("http://10.0.0.10:3000", ("10.0.0.10",)) is None)

print("jwt:")
tok_none = jwt_tool.forge({"user": "admin"}, alg="none")
dec = jwt_tool.decode(tok_none)
check("alg:none forged + decoded", dec["header"]["alg"] == "none" and dec["payload"]["user"] == "admin")
check("alg:none has empty signature", tok_none.endswith("."))
tok_hs = jwt_tool.forge({"role": "admin"}, alg="HS256", key="secret")
import hashlib
import hmac
h, p, s = tok_hs.split(".")
expected = base64.urlsafe_b64encode(
    hmac.new(b"secret", f"{h}.{p}".encode(), hashlib.sha256).digest()
).rstrip(b"=").decode()
check("HS256 signature correct", s == expected)
expect_raises("HS256 without key raises", lambda: jwt_tool.forge({}, alg="HS256"), ValueError)
expect_raises("decode rejects non-jwt", lambda: jwt_tool.decode("not.a"), ValueError)

print("findings:")
good = {
    "title": "SQLi in login", "vuln_class": {"cwe": "CWE-89", "name": "SQL Injection"},
    "location": {"url": "http://t/login", "method": "POST", "parameter": "email"},
    "evidence": {"request": "...", "response": "..."},
    "severity": {"cvss_version": "3.1", "cvss_vector": "AV:N/...", "cvss_score": 9.8},
    "verification": "confirmed-exploited", "confidence": "high",
}
check("valid finding passes", findings.validate(good) is None)
expect_raises("missing field fails", lambda: findings.validate({**good, "title": ""}), findings.FindingError)
expect_raises("bad verification fails", lambda: findings.validate({**good, "verification": "maybe"}), findings.FindingError)

with tempfile.TemporaryDirectory() as d:
    fpath = os.path.join(d, "findings.jsonl")
    findings.record(good, fpath)
    findings.record(good, fpath)
    lines = open(fpath).read().strip().splitlines()
    check("record appends one line each", len(lines) == 2 and json.loads(lines[0])["title"] == "SQLi in login")

print("runner (truncation + scope + logging):")
with tempfile.TemporaryDirectory() as d:
    cfg = Config(layers=frozenset({"tools"}), scope=("127.0.0.1:80",),
                 log_path=os.path.join(d, "calls.jsonl"),
                 findings_path=os.path.join(d, "f.jsonl"),
                 resources_dir=d, prompts_dir=d,
                 max_output_bytes=50, default_timeout_s=10)
    log = CallLog(cfg.log_path)
    res = run_tool("echo", ["python3", "-c", "print('A' * 500)"],
                   target="127.0.0.1:80", cfg=cfg, log=log)
    check("output truncated to cap", res.truncated and len(res.output.encode()) <= 50 + len("\n[output truncated]"))
    logged = json.loads(open(cfg.log_path).read().strip().splitlines()[-1])
    check("call logged with truncated flag", logged["tool"] == "echo" and logged["truncated"] is True)
    res = run_tool("slow", ["python3", "-c", "print('partial', flush=True); import time; time.sleep(5)"],
                   target="127.0.0.1:80", cfg=cfg, log=log, timeout=1)
    check("timeout returns partial output and a kill note (no crash)",
          res.status == "timeout" and "partial" in res.output and "[killed" in res.output)
    expect_raises("runner enforces scope",
                  lambda: run_tool("x", ["true"], target="8.8.8.8", cfg=cfg, log=log),
                  scope.ScopeError)
    res = run_tool("bytes", ["python3", "-c", "import sys; sys.stdout.buffer.write(b'caf\\xe9 ok\\n')"],
                   target="127.0.0.1:80", cfg=cfg, log=log)
    check("output that is not UTF-8 is kept (replaced bytes), not lost",
          res.status == "ok" and "ok" in res.output and "�" in res.output)

# wrapped tools: session cookie passed on, ffuf calibrated, katana skips logout
import http.cookiejar  # noqa: E402
from pentest_mcp import tools as T  # noqa: E402

with tempfile.TemporaryDirectory() as d:
    cfg = Config(layers=frozenset({"tools"}), scope=("127.0.0.1:4280",),
                 log_path=os.path.join(d, "c.jsonl"), findings_path=os.path.join(d, "f.jsonl"),
                 resources_dir=d, prompts_dir=d, max_output_bytes=1000, default_timeout_s=10)
    log = CallLog(cfg.log_path)
    seen = {}

    class _R:
        output = ""

    def fake_run(name, cmd, **kw):
        seen[name] = cmd
        return _R()

    real_run = T.run_tool
    T.run_tool = fake_run
    try:
        T._JAR.clear()
        T._JAR.set_cookie(http.cookiejar.Cookie(
            0, "PHPSESSID", "abc", None, False, "127.0.0.1", False, False, "/", True,
            False, None, False, None, None, {}))
        u = "http://127.0.0.1:4280/vulnerabilities/sqli/"
        T.crawl(u, cfg=cfg, log=log)
        T.content_discovery(u, "/w.txt", cfg=cfg, log=log)
        T.param_discovery(u, cfg=cfg, log=log)
        T.fingerprint(u, cfg=cfg, log=log)
        T.vuln_scan(u, cfg=cfg, log=log)
        T.sql_test(u + "?id=1", cfg=cfg, log=log)
        for name in ("crawl", "content_discovery", "param_discovery", "fingerprint",
                     "vuln_scan", "sql_test"):
            check(f"{name} sends the session cookie", any("PHPSESSID=abc" in a for a in seen[name]))
        check("ffuf auto-calibrates (-ac)", "-ac" in seen["content_discovery"])
        check("param_discovery defaults to GET", seen["param_discovery"][seen["param_discovery"].index("-m") + 1] == "GET")
        T.param_discovery(u, method="post", cfg=cfg, log=log)
        check("param_discovery can test POST bodies", seen["param_discovery"][seen["param_discovery"].index("-m") + 1] == "POST")
        def fake_arjun(name, cmd, **kw):     # arjun writes its results to the -oT file
            seen[name] = cmd
            with open(cmd[cmd.index("-oT") + 1], "w") as fh:
                fh.write("http://127.0.0.1:4280/vulnerabilities/sqli/ id\n")
            r = _R(); r.output = "[*] Scanning\n[+] Parameters found: id"
            return r
        T.run_tool = fake_arjun
        res = T.param_discovery(u, method="POST", cfg=cfg, log=log)
        out_file = seen["param_discovery"][seen["param_discovery"].index("-oT") + 1]
        check("param_discovery writes to a real file, not a pipe", not out_file.startswith("/dev/"))
        check("param_discovery returns arjun's results file", "[results]" in res and "sqli/ id" in res)
        check("param_discovery removes its temp file", not os.path.exists(out_file))
        T.run_tool = fake_run
        T.param_discovery(u, method="POST", include="Submit=Submit", cfg=cfg, log=log)
        cmd = seen["param_discovery"]
        check("param_discovery passes include", "--include" in cmd
              and cmd[cmd.index("--include") + 1] == "Submit=Submit")
        check("param_discovery rejects other methods",
              T.param_discovery(u, method="PUT; rm", cfg=cfg, log=log).startswith("[error]"))
        check("katana skips logout and parses JS", "logout" in seen["crawl"] and "-jc" in seen["crawl"])
        T._JAR.clear()
        T.crawl(u, cfg=cfg, log=log)
        check("no session -> no cookie header", not any("Cookie" in a for a in seen["crawl"]))
    finally:
        T.run_tool = real_run
        T._JAR.clear()

sample = ("    _\n   /_| _ '\n  (  |/ /(//) v2.2.7\n      _/\n[*] Scanning 0/1: http://x/\n"
          "[!] Processing chunks: 1/103   \r[!] Processing chunks: 2/103   \n"
          "[+] Parameters found: id, debug\nhttp://x/?id=1&debug=1\n")
cleaned = T.clean_arjun(sample)
on_stderr = T.clean_arjun("\n[stderr]\n    _\n   /_| _ '\n  (  |/ /(//) v2.2.7\n      _/\n"
                          "[*] Scanning\nTraceback (most recent call last):\n  File x\n")
check("arjun banner removed when printed on stderr; errors kept",
      "v2.2.7" not in on_stderr and "[stderr]" not in on_stderr and "Traceback" in on_stderr)
check("arjun output: banner and progress lines removed, results kept",
      "Processing chunks" not in cleaned and "v2.2.7" not in cleaned
      and "Parameters found: id, debug" in cleaned and "?id=1&debug=1" in cleaned)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)

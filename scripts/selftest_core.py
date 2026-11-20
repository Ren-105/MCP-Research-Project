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
    expect_raises("runner enforces scope",
                  lambda: run_tool("x", ["true"], target="8.8.8.8", cfg=cfg, log=log),
                  scope.ScopeError)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)

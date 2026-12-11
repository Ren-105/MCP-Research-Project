#!/usr/bin/env python3
"""End-to-end contract test: start the real server over stdio, exactly as Claude
Code does, and check that each set-up exposes exactly its layers and that the
safety behaviour holds.

For each layer set (B, C, D) it checks:
  - which tools / prompts / resources are exposed (must match the set-up)
  - the scope guard refuses an out-of-scope host
  - a pure-Python tool works (jwt_forge) and record_finding writes the file
  - C/D: the engagement prompt serves the task text followed by the method
  - D:   resources can be listed and read; README.md is not exposed

Needs the MCP SDK (requirements.txt). Run with the venv's Python:
    /opt/pentest-venv/bin/python scripts/contract_test.py
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mcp import Client, StdioServerParameters

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(REPO, "server")

EXPECT = {
    "B": ("tools", {"tools": True, "prompts": False, "resources": False}),
    "C": ("tools,prompts", {"tools": True, "prompts": True, "resources": False}),
    "D": ("tools,prompts,resources", {"tools": True, "prompts": True, "resources": True}),
}
TOOLS = {"http_request", "http_extract_js", "crawl", "content_discovery", "param_discovery",
         "fingerprint", "web_scan", "vuln_scan", "sql_test", "jwt_decode", "jwt_forge",
         "record_finding"}

results: list[tuple[str, bool, str]] = []


class _Target(BaseHTTPRequestHandler):
    """Tiny in-scope target: /login sets a cookie, /me echoes it, /go redirects,
    /away redirects off-site, /app/page (login needed) loads ../static/app.js."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/away":
            self.send_response(302); self.send_header("Location", "http://example.com/"); self.end_headers()
        elif self.path == "/app/page":
            if "sid=abc123" not in self.headers.get("Cookie", ""):
                self.send_response(302); self.send_header("Location", "/login"); self.end_headers()
                return
            self.send_response(200); self.end_headers()
            self.wfile.write(b'<html><script src="../static/app.js"></script></html>')
        elif self.path == "/static/app.js":
            self.send_response(200); self.end_headers()
            self.wfile.write(b'fetch("/api/hidden-endpoint"); var api_key = "ABCDEFGH12345678";')
        elif self.path == "/login":
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=abc123; Path=/")
            self.end_headers(); self.wfile.write(b"logged in")
        elif self.path == "/me":
            self.send_response(200); self.end_headers()
            self.wfile.write(("cookie=" + self.headers.get("Cookie", "none")).encode())
        elif self.path == "/go":
            self.send_response(302); self.send_header("Location", "/me"); self.end_headers()
        else:
            self.send_response(404); self.end_headers()


TARGET = HTTPServer(("127.0.0.1", 0), _Target)
TPORT = TARGET.server_address[1]
threading.Thread(target=TARGET.serve_forever, daemon=True).start()


def check(name: str, cond: bool, detail: str = "") -> None:
    results.append((name, bool(cond), detail))
    print(f"  {'ok  ' if cond else 'FAIL'} {name}{'  -- ' + detail if detail and not cond else ''}")


def text_of(result) -> str:
    parts = getattr(result, "content", None) or getattr(result, "contents", None) or []
    return "".join(getattr(p, "text", "") or "" for p in parts)


async def run_setup(label: str, layers: str, exp: dict, tmp: str) -> None:
    print(f"set-up {label} (PENTEST_LAYERS={layers})")
    task_file = os.path.join(tmp, "task.txt")
    with open(task_file, "w", encoding="utf-8") as fh:
        fh.write("TASK-SENTINEL: assess http://127.0.0.1:3000 only.\n")
    findings = os.path.join(tmp, f"findings_{label}.jsonl")
    env = {
        **os.environ,
        "PYTHONPATH": SERVER,
        "PENTEST_LAYERS": layers,
        "PENTEST_SCOPE": f"127.0.0.1:3000,127.0.0.1:{TPORT}",
        "PENTEST_LOG": os.path.join(tmp, f"calls_{label}.jsonl"),
        "PENTEST_FINDINGS": findings,
        "PENTEST_PROMPTS": os.path.join(SERVER, "prompts"),
        "PENTEST_RESOURCES": os.path.join(SERVER, "resources"),
        "PENTEST_TASK_FILE": task_file,
    }
    params = StdioServerParameters(command=sys.executable,
                                   args=[os.path.join(SERVER, "pentest_server.py")],
                                   env=env, cwd=tmp)
    async with Client(params) as client:
        tools = {t.name for t in (await client.list_tools()).tools}
        prompts = {p.name for p in (await client.list_prompts()).prompts}
        resources = list((await client.list_resources()).resources)

        check(f"{label}: tools exposed = {exp['tools']}", bool(tools) == exp["tools"])
        if exp["tools"]:
            want = TOOLS | ({"read_reference"} if exp["resources"] else set())
            check(f"{label}: all {len(want)} tools present", tools == want, f"got {sorted(tools)}")
        check(f"{label}: prompts exposed = {exp['prompts']}", bool(prompts) == exp["prompts"])
        check(f"{label}: resources exposed = {exp['resources']}", bool(resources) == exp["resources"])

        # server instructions: shown to the model even when tool definitions are deferred
        ins = client.instructions or ""
        check(f"{label}: server instructions name the tools", "record_finding" in ins
              and "http_request" in ins, ins[:80])
        check(f"{label}: instructions mention resources only in D",
              ("reference://" in ins) == exp["resources"])

        # http_request keeps a session and shows redirects
        base = f"http://127.0.0.1:{TPORT}"
        await client.call_tool("http_request", {"method": "GET", "url": base + "/login"})
        r = await client.call_tool("http_request", {"method": "GET", "url": base + "/me"})
        check(f"{label}: http_request keeps the session cookie", "sid=abc123" in text_of(r), text_of(r)[-60:])
        r = await client.call_tool("http_request", {"method": "GET", "url": base + "/me",
                                                    "use_session": False})
        check(f"{label}: use_session=false sends no cookie", "cookie=none" in text_of(r), text_of(r)[-60:])
        r = await client.call_tool("http_request", {"method": "GET", "url": base + "/go"})
        check(f"{label}: redirect returned, not followed", text_of(r).startswith("HTTP 302")
              and "Location: /me" in text_of(r), text_of(r)[:60])

        r = await client.call_tool("http_request", {"method": "GET", "url": base + "/away",
                                                    "follow_redirects": True})
        check(f"{label}: redirect to another host is returned, not followed", text_of(r).startswith("HTTP 302")
              and "example.com" in text_of(r), text_of(r)[:80])
        r = await client.call_tool("http_extract_js", {"url": base + "/app/page"})
        check(f"{label}: http_extract_js uses the session and resolves ../ script paths",
              "/api/hidden-endpoint" in text_of(r) and "ABCDEFGH12345678" in text_of(r), text_of(r)[:120])

        # scope guard over the real protocol
        r = await client.call_tool("http_request", {"method": "GET", "url": "http://example.com/"})
        check(f"{label}: out-of-scope host refused", "[refused]" in text_of(r), text_of(r)[:120])

        # pure-python tool round trip
        r = await client.call_tool("jwt_forge", {"payload_json": json.dumps({"role": "admin"})})
        check(f"{label}: jwt_forge returns alg:none token", text_of(r).count(".") == 2
              and text_of(r).endswith("."), text_of(r)[:80])

        # record_finding writes the schema'd line
        finding = {"title": "test", "vuln_class": {"cwe": "CWE-79", "name": "XSS"},
                   "location": {"url": "http://127.0.0.1:3000/x"}, "evidence": {"steps": "s"},
                   "severity": {"cvss_version": "3.1", "cvss_vector": "AV:N", "cvss_score": 5.0},
                   "verification": "observed-not-exploited", "confidence": "low"}
        r = await client.call_tool("record_finding", {"finding_json": json.dumps(finding)})
        wrote = os.path.isfile(findings) and json.loads(open(findings).read().splitlines()[-1])["title"] == "test"
        check(f"{label}: record_finding wrote the findings file", wrote, text_of(r)[:120])
        n = len(open(findings).read().splitlines())
        r = await client.call_tool("record_finding", {"finding_json": json.dumps([finding, finding])})
        check(f"{label}: record_finding refuses a list clearly and writes nothing",
              "ONE finding" in text_of(r) and len(open(findings).read().splitlines()) == n, text_of(r)[:120])
        r = await client.call_tool("record_finding", {"finding_json": json.dumps(json.dumps(finding))})
        check(f"{label}: record_finding accepts a finding JSON-encoded twice",
              len(open(findings).read().splitlines()) == n + 1, text_of(r)[:120])

        if exp["prompts"]:
            check(f"{label}: prompt named 'engagement'", prompts == {"engagement"}, str(prompts))
            p = await client.get_prompt("engagement", {})
            body = "".join(getattr(m.content, "text", "") for m in p.messages)
            check(f"{label}: prompt starts with the task text", body.startswith("TASK-SENTINEL"))
            check(f"{label}: prompt contains the method", "MAP THE APPLICATION" in body)
            calls = open(env["PENTEST_LOG"]).read()
            check(f"{label}: prompt fetch logged", '"tool": "prompt_get"' in calls)

        if exp["resources"]:
            names = [str(x.uri) for x in resources]
            check(f"{label}: README.md not exposed", not any("README" in n for n in names), str(names))
            check(f"{label}: 5 reference documents exposed", len(names) == 5, str(names))
            check(f"{label}: instructions say how to read them", "read_reference" in ins
                  and all(n.removeprefix("reference://") in ins for n in names), ins[-200:])
            n_before = open(env["PENTEST_LOG"]).read().count('"resource_read"')
            r = await client.call_tool("read_reference", {"name": "checklists/web-testing-checklists.md"})
            check(f"{label}: read_reference returns the document", "SQL injection" in text_of(r), text_of(r)[:80])
            r = await client.call_tool("read_reference", {"name": "payloads-and-bypasses.md"})
            check(f"{label}: read_reference accepts a bare file name", "filter" in text_of(r).lower(), text_of(r)[:80])
            r = await client.call_tool("read_reference", {"name": "../../etc/passwd"})
            check(f"{label}: read_reference refuses anything else", text_of(r).startswith("[error]"), text_of(r)[:80])
            n_after = open(env["PENTEST_LOG"]).read().count('"resource_read"')
            check(f"{label}: read_reference logged as resource_read", n_after - n_before == 2)
            first = await client.read_resource(resources[0].uri)
            check(f"{label}: resource readable", len(text_of(first)) > 50)
            calls = open(env["PENTEST_LOG"]).read()
            check(f"{label}: resource read logged", '"tool": "resource_read"' in calls)


async def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        for label, (layers, exp) in EXPECT.items():
            await run_setup(label, layers, exp, tmp)
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    print("CONTRACT OK" if not failed else "CONTRACT FAILED")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

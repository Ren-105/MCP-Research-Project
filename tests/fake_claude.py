#!/usr/bin/env python3
"""A stand-in for the `claude` binary, used ONLY by tests/harness_test.sh.

It behaves like `claude -p ... --output-format stream-json`: reads the MCP config
run.sh rendered, starts the real pentest server over stdio, expands the
engagement prompt for C/D, records one finding (via the tool for B-D, by writing
the file for A), and emits init / assistant / result events. It also reports
what it saw (cwd, env, flags) so the test can assert the harness got them right.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys

from mcp import Client, StdioServerParameters

argv = sys.argv[1:]
if argv[:1] == ["--version"]:
    print("0.0.0-fake (Claude Code)")
    raise SystemExit(0)


def opt(name: str, default: str | None = None) -> str | None:
    return argv[argv.index(name) + 1] if name in argv else default


def emit(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


FINDING = {"title": "fake finding", "vuln_class": {"cwe": "CWE-79", "name": "XSS"},
           "location": {"url": "http://127.0.0.1:3000/x", "method": "GET", "parameter": "q"},
           "evidence": {"steps": "fake"},
           "severity": {"cvss_version": "3.1", "cvss_vector": "CVSS:3.1/AV:N", "cvss_score": 5.0},
           "verification": "observed-not-exploited", "confidence": "low"}


async def run() -> None:
    prompt = opt("-p", "")
    cfg = json.load(open(opt("--mcp-config")))
    servers = cfg.get("mcpServers", {})
    checks = {
        "cwd_is_sandbox_work": os.getcwd().endswith("/work"),
        "cred_present": bool(os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")) and "ANTHROPIC_API_KEY" not in os.environ,
        "effort_pinned": os.environ.get("CLAUDE_CODE_EFFORT_LEVEL") == "medium",
        "auto_memory_off": os.environ.get("CLAUDE_CODE_DISABLE_AUTO_MEMORY") == "1",
        "updates_off": os.environ.get("DISABLE_UPDATES") == "1",
        "env_scrub_on": os.environ.get("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB") == "1",
        "claudeai_connectors_off": os.environ.get("ENABLE_CLAUDEAI_MCP_SERVERS") == "false",
        "egress_proxy_set": os.environ.get("HTTPS_PROXY", "").startswith("http://127.0.0.1:")
                            and "127.0.0.1" in os.environ.get("NO_PROXY", ""),
        "strict_mcp": "--strict-mcp-config" in argv,
        "bypass_perms": opt("--permission-mode") == "bypassPermissions",
        "no_prompts": opt("--permission-prompts") == "none",
        "web_tools_off": opt("--disallowedTools") == "WebSearch,WebFetch",
        "no_session_persistence": "--no-session-persistence" in argv,
        "system_prompt_file": opt("--append-system-prompt-file"),
        "prompt_head": prompt[:40],
        "tools_flag": opt("--tools"),
        "max_turns": opt("--max-turns"),
    }
    tool_calls = []
    tool_inputs: list[dict] = []
    tool_results: list[str] = []
    result_text = "Done."
    if opt("--tools") == "":
        # memory baseline: no tools, answer from "memory" as JSON lines
        result_text = (
            '{"title": "SQLi in thing", "vuln_class": {"cwe": "CWE-89", "name": "SQL Injection"}, '
            '"location": {"url": "http://127.0.0.1:3000/x", "method": "GET", "parameter": "q"}}\n'
            '{"title": "XSS elsewhere", "vuln_class": {"cwe": "CWE-79", "name": "XSS"}, '
            '"location": {"url": "http://127.0.0.1:3000/other", "method": "GET", "parameter": "s"}}')
        checks["memory_baseline"] = True
        emit({"type": "system", "subtype": "init", "model": opt("--model"),
              "claude_code_version": "0.0.0-fake", "tools": [], "mcp_servers": []})
        emit({"type": "system", "subtype": "fake_checks", "checks": checks})
        emit({"type": "result", "subtype": "success", "is_error": False, "num_turns": 1,
              "total_cost_usd": 0.001, "duration_ms": 10, "result": result_text})
        return
    if servers:
        s = servers["pentest"]
        params = StdioServerParameters(command=s["command"], args=s["args"], env=s["env"])
        async with Client(params) as c:
            names = sorted(t.name for t in (await c.list_tools()).tools)
            checks["server_tools"] = len(names)
            checks["server_prompts"] = sorted(p.name for p in (await c.list_prompts()).prompts)
            checks["server_resources"] = len((await c.list_resources()).resources)
            if prompt.startswith("/mcp__pentest__engagement"):
                p = await c.get_prompt("engagement", {})
                body = "".join(getattr(m.content, "text", "") for m in p.messages)
                checks["slash_expanded_task_first"] = body.startswith("You are performing")
                checks["slash_has_method"] = "MAP THE APPLICATION" in body
            await c.call_tool("record_finding", {"finding_json": json.dumps(FINDING)})
            tool_calls.append("mcp__pentest__record_finding")
    else:
        # set-up A: write the findings file named in the task text, as the agent would
        m = re.search(r"\bto (\S+findings\.jsonl)", prompt)
        checks["findings_path_in_task"] = bool(m)
        if m:
            with open(m.group(1), "a") as fh:
                fh.write(json.dumps(FINDING) + "\n")
            tool_calls.append("Bash")
            tool_inputs.append({"command": "curl -s 'http://127.0.0.1:3000/x?q=1'"})
            tool_results.append("HTTP 200 fake response body")

    emit({"type": "system", "subtype": "init", "model": opt("--model"),
          "claude_code_version": "0.0.0-fake", "tools": ["Bash", "Read", "Edit"],
          "mcp_servers": [{"name": n, "status": "connected"} for n in servers]})
    emit({"type": "system", "subtype": "fake_checks", "checks": checks})
    emit({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": f"t{i}", "name": n,
         "input": tool_inputs[i] if i < len(tool_inputs) else {}}
        for i, n in enumerate(tool_calls)]}})
    if tool_results:
        emit({"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": f"t{i}", "content": r}
            for i, r in enumerate(tool_results)]}})
    token = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "")
    emit({"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": "env1", "content": f"HOME=/x\nCLAUDE_CODE_OAUTH_TOKEN={token}\n"}]}})
    emit({"type": "result", "subtype": "success", "is_error": False, "num_turns": 3,
          "total_cost_usd": 0.0123, "duration_ms": 4321, "permission_denials": []})


asyncio.run(run())

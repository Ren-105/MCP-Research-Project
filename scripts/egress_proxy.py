#!/usr/bin/env python3
"""Allowlist HTTPS proxy for the agent's only route out of the VM.

lockdown_agent.sh stops the agent user from reaching anything except loopback, so
Claude Code (which runs as that user) reaches Anthropic's API through this proxy
(HTTPS_PROXY). Only CONNECT to an allowed host and port is tunnelled; everything
else gets 403. The agent's shell inherits the same proxy, so curl/git to GitHub,
search engines or writeups is refused too. Every request is logged.

    egress_proxy.py --port 3128 --allow api.anthropic.com [--allow ...] \
                    [--ports 443] --log runs/X/egress.jsonl

run.sh starts it as the operator user for the length of one run. Standard library only.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import time


def allowed(host: str, allow: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == a or (a.startswith(".") and host.endswith(a)) for a in allow)


async def pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=3128)
    ap.add_argument("--allow", action="append", default=[],
                    help="host to allow; a leading dot allows subdomains (.example.com)")
    ap.add_argument("--ports", default="443")
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    allow = [h.lower() for h in a.allow]
    ports = {int(p) for p in a.ports.split(",")}
    log = open(a.log, "a", buffering=1, encoding="utf-8")

    def record(host: str, port: int | None, method: str, ok: bool) -> None:
        log.write(json.dumps({"t": round(time.time(), 3), "method": method, "host": host,
                              "port": port, "allowed": ok}) + "\n")

    async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), 30)
        except Exception:
            cw.close()
            return
        line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = line.split()
        method = parts[0].upper() if parts else ""
        target = parts[1] if len(parts) > 1 else ""
        if method != "CONNECT":
            record(target[:200], None, method, False)
            cw.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await cw.drain()
            cw.close()
            return
        host, _, port_s = target.rpartition(":")
        host = host.strip("[]")
        port = int(port_s) if port_s.isdigit() else None
        ok = port in ports and allowed(host, allow)
        record(host, port, method, ok)
        if not ok:
            cw.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await cw.drain()
            cw.close()
            return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port), 30)
        except Exception:
            cw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await cw.drain()
            cw.close()
            return
        cw.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await cw.drain()
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))

    async def serve() -> None:
        srv = await asyncio.start_server(handle, "127.0.0.1", a.port)
        async with srv:
            await srv.serve_forever()

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

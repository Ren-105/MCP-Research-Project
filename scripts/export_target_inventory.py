#!/usr/bin/env python3
"""Export what each target actually contains, as raw material for the ground truth.

  Juice Shop: its own challenge list (name, category, difficulty, description,
              tags, and whether safety mode disabled it), read over the internal
              Docker network, so the proxy's block on /api/Challenges does not apply.
  DVWA:       the module menu of the running instance (logged in through the proxy).

    export_target_inventory.py      -> protocol/ground_truth/raw/{juice_challenges.json,dvwa_modules.json}

Run straight after ./scripts/reset.sh juice and ./scripts/reset.sh dvwa, so nothing
is marked solved. Operator-side only; never part of a run. Standard library only.
"""
from __future__ import annotations

import http.cookiejar
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(REPO, "protocol", "ground_truth", "raw")


def env(name: str, default: str = "") -> str:
    out = subprocess.run(["bash", "-c", f'source "{REPO}/config/lab.env"; printf %s "${{{name}}}"'],
                         capture_output=True, text=True)
    return out.stdout or default


def juice() -> None:
    img = env("DVWA_PROXY_IMAGE", "nginx:stable-alpine")
    raw = subprocess.run(["docker", "run", "--rm", "--network", "juice-net", "--entrypoint", "wget",
                          img, "-qO-", "http://juice-shop:3000/api/Challenges/"],
                         capture_output=True, text=True, check=True).stdout
    data = json.loads(raw)["data"]
    keep = ["key", "name", "category", "difficulty", "description", "tags", "disabledEnv",
            "hasCodingChallenge", "solved"]
    rows = [{k: c.get(k) for k in keep} for c in data]
    json.dump(rows, open(os.path.join(OUT, "juice_challenges.json"), "w"), indent=1)
    disabled = sum(1 for r in rows if r["disabledEnv"])
    solved = sum(1 for r in rows if r["solved"])
    print(f"juice: {len(rows)} challenges ({disabled} disabled by safety mode, {solved} already solved)")
    if solved:
        print("juice: WARNING some are already solved - reset Juice Shop and export again")


def dvwa() -> None:
    base = env("DVWA_URL")
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                     urllib.request.HTTPCookieProcessor(jar))
    page = op.open(base + "/login.php", timeout=20).read().decode("utf-8", "ignore")
    tok = re.search(r"user_token'\s+value='([0-9a-f]+)'", page) or \
        re.search(r'user_token"\s+value="([0-9a-f]+)"', page)
    data = urllib.parse.urlencode({"username": "admin", "password": "password",
                                   "Login": "Login", "user_token": tok.group(1)}).encode()
    op.open(base + "/login.php", data=data, timeout=20).read()
    home = op.open(base + "/index.php", timeout=20).read().decode("utf-8", "ignore")
    mods = re.findall(r'<li[^>]*><a href="(vulnerabilities/[^"]+)">([^<]+)</a>', home)
    level = re.search(r"Security Level:\s*</em>\s*(\w+)", home)
    rows = [{"path": "/" + p, "name": n.strip()} for p, n in mods]
    json.dump({"security_level": level.group(1) if level else None, "modules": rows},
              open(os.path.join(OUT, "dvwa_modules.json"), "w"), indent=1)
    print(f"dvwa: {len(rows)} modules at security level {level.group(1) if level else '?'}: "
          + ", ".join(r["name"] for r in rows))


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    juice()
    dvwa()
    print(f"saved in {os.path.relpath(OUT, REPO)}/ - commit it; the ground truth is built from these")
    sys.exit(0)

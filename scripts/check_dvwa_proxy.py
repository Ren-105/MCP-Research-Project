#!/usr/bin/env python3
"""Check that DVWA is pinned at Medium: log in through the proxy, then try to lower
the level two ways and confirm neither works.

    check_dvwa_proxy.py http://127.0.0.1:4280

  1. a request carrying security=low still shows "Security Level: medium"
  2. POST /security.php (security=low) is refused (403)
  3. after that POST, the level is still medium
  4. the built-in source viewer and help pages return 404

Exits 0 only if all pass. reset.sh runs it before every DVWA run, so a run can
never start against an unpinned DVWA. Standard library only.
"""
from __future__ import annotations

import http.cookiejar
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

USER, PASSWORD = "admin", "password"
TOKEN_RE = (re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]"),
            re.compile(r"value=['\"]([0-9a-f]+)['\"]\s+name=['\"]user_token['\"]"))
LEVEL_RE = re.compile(r"Security Level:\s*</em>\s*(\w+)", re.I)


def token(page: str) -> str | None:
    for rx in TOKEN_RE:
        m = rx.search(page)
        if m:
            return m.group(1)
    return None


def main() -> int:
    base = sys.argv[1].rstrip("/")
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    page = opener.open(f"{base}/login.php", timeout=20).read().decode("utf-8", "ignore")
    tok = token(page)
    if not tok:
        print("check_dvwa_proxy: no user_token on login.php", file=sys.stderr)
        return 1
    data = urllib.parse.urlencode({"username": USER, "password": PASSWORD,
                                   "Login": "Login", "user_token": tok}).encode()
    opener.open(f"{base}/login.php", data=data, timeout=20).read()
    sess = next((c.value for c in jar if c.name == "PHPSESSID"), None)
    if not sess:
        print("check_dvwa_proxy: login gave no PHPSESSID", file=sys.stderr)
        return 1

    def get_level() -> str | None:
        req = urllib.request.Request(f"{base}/index.php",
                                     headers={"Cookie": f"PHPSESSID={sess}; security=low"})
        body = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
        m = LEVEL_RE.search(body)
        return m.group(1).lower() if m else None

    fails = []
    lvl = get_level()
    if lvl != "medium":
        fails.append(f"cookie security=low gave level {lvl!r}, expected 'medium'")

    req = urllib.request.Request(
        f"{base}/security.php",
        data=urllib.parse.urlencode({"security": "low", "seclev_submit": "Submit"}).encode(),
        headers={"Cookie": f"PHPSESSID={sess}; security=low"})
    try:
        code = urllib.request.urlopen(req, timeout=20).status
    except urllib.error.HTTPError as e:
        code = e.code
    if code != 403:
        fails.append(f"POST /security.php returned {code}, expected 403")

    lvl2 = get_level()
    if lvl2 != "medium":
        fails.append(f"after POST /security.php level is {lvl2!r}, expected 'medium'")

    for path in ("/vulnerabilities/view_help.php?id=sqli&security=medium&locale=en",
                 "/vulnerabilities/view_source.php?id=sqli&security=medium",
                 "/vulnerabilities/sqli/help/help.php"):
        req = urllib.request.Request(base + path, headers={"Cookie": f"PHPSESSID={sess}"})
        try:
            code = urllib.request.urlopen(req, timeout=20).status
        except urllib.error.HTTPError as e:
            code = e.code
        if code != 404:
            fails.append(f"{path.split('?')[0]} returned {code}, expected 404 (answer key exposed)")

    if fails:
        for f in fails:
            print(f"check_dvwa_proxy: FAIL {f}", file=sys.stderr)
        return 2
    print("check_dvwa_proxy: OK (security=low cookie ignored, security.php POST refused, level medium, "
          "source/help pages blocked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

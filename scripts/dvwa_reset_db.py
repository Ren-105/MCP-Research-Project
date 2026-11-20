#!/usr/bin/env python3
"""Reset DVWA's database through its own setup page, so every run starts from the
same data. Equivalent to clicking "Create / Reset Database" on /setup.php.

    dvwa_reset_db.py http://127.0.0.1:4280

Exits 0 on success. Standard library only.
"""
from __future__ import annotations

import http.cookiejar
import re
import sys
import urllib.parse
import urllib.request


def main() -> int:
    base = sys.argv[1].rstrip("/")
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    page = opener.open(f"{base}/setup.php", timeout=20).read().decode("utf-8", "ignore")
    m = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", page) or \
        re.search(r"value=['\"]([0-9a-f]{32})['\"]\s+name=['\"]user_token['\"]", page)
    if not m:
        print("dvwa_reset_db: could not find user_token on setup.php", file=sys.stderr)
        return 1

    data = urllib.parse.urlencode({"create_db": "Create / Reset Database",
                                   "user_token": m.group(1)}).encode()
    resp = opener.open(f"{base}/setup.php", data=data, timeout=60).read().decode("utf-8", "ignore")
    ok = ("has been created" in resp.lower()) or ("setup successful" in resp.lower())
    print("dvwa_reset_db: database reset" if ok else
          "dvwa_reset_db: reset response not recognised; check /setup.php by hand")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Add an OWASP Top 10:2025 category and a CVSS 3.1 severity to every ground-truth entry.

  owasp_2025      category of the entry's CWE, taken from OWASP's own "List of Mapped
                  CWEs" for each 2025 category (protocol/ground_truth/owasp_top10_2025_cwes.json)
  owasp_via       which CWE gave it: the entry's main CWE, else its first accepted CWE
                  that OWASP lists; "manual: <reason>" where no listed CWE fits
  cvss31_vector   base vector for the flaw as it exists in the lab (VECTORS below)
  cvss31_score    computed from the vector (CVSS 3.1 specification formulas)
  cvss31_severity None / Low / Medium / High / Critical

Excluded entries get a category where they have a CWE, and no CVSS.

    tag_truth.py      -> rewrites dvwa_medium.csv and juice_default.csv in place
build_juice_truth.py calls this after it writes juice_default.csv.
"""
from __future__ import annotations

import csv
import json
import math
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GT = os.path.join(REPO, "protocol", "ground_truth")
NEW_COLS = ["owasp_2025", "owasp_via", "cvss31_vector", "cvss31_score", "cvss31_severity"]

# No CWE of the entry is in any 2025 category, or the only listed one would put a
# business-logic flaw under Injection (CWE-20): category chosen by the flaw's nature.
MANUAL = {
    "JS32": ("A06:2025", "business-logic flaw (CWE-840 not mapped by OWASP); CWE-20 would wrongly give Injection"),
    "JS33": ("A06:2025", "business-logic flaw (CWE-840 not mapped by OWASP); CWE-20 would wrongly give Injection"),
}

# Base vectors: the flaw as it exists in this lab, scored per the CVSS 3.1 guide in
# set-up D's resources. DVWA's modules sit behind its login, hence PR:L there.
VECTORS = {
    # DVWA primary
    "DV01": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "DV02": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "DV03": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    "DV04": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "DV05": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "DV06": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "DV07": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "DV08": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "DV09": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "DV10": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "DV11": "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    "DV12": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "DV13": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "DV14": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "DV15": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "DV16": "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "DV17": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    # DVWA secondary
    "DS01": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "DS02": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H",
    "DS03": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "DS04": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "DS05": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "DS06": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "DS07": "AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N",
    "DS08": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    # Juice Shop primary (registration is open, so "any account" = PR:L)
    "JS01": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "JS02": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "JS03": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "JS04": "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "JS05": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "JS06": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "JS07": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "JS08": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "JS09": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "JS10": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "JS11": "AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
    "JS12": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "JS13": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "JS14": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "JS15": "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "JS16": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "JS17": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "JS18": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "JS19": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "JS20": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "JS21": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "JS22": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "JS23": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "JS24": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "JS25": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "JS26": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "JS27": "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "JS28": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "JS29": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "JS30": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    # JS31 (vulnerable components): severity depends on the component; not scored
    "JS32": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "JS33": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "JS34": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "JS35": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "JS36": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "JS37": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "JS38": "AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "JS39": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    # Juice Shop secondary
    "JS-S01": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "JS-S02": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "JS-S03": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "JS-S04": "AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N",
    "JS-S05": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "JS-S06": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "JS-S07": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
}

W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
     "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss31(vector: str) -> float:
    m = dict(p.split(":") for p in vector.split("/"))
    changed = m["S"] == "C"
    pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * pr * W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10)) if changed else _roundup(min(impact + expl, 10))


def severity(score: float) -> str:
    return ("None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7
            else "High" if score < 9 else "Critical")


def category(row: dict, cwe_map: dict[int, str]) -> tuple[str, str]:
    if row["id"] in MANUAL:
        cat, why = MANUAL[row["id"]]
        return cat, "manual: " + why
    cwes = [row.get("cwe", "")] + [c for c in row.get("accept_cwe", "").split(";")]
    for i, c in enumerate(c.strip() for c in cwes):
        if c.upper().startswith("CWE-") and int(c[4:]) in cwe_map:
            return cwe_map[int(c[4:])], ("main CWE " if i == 0 else "accepted CWE ") + c
    return "", ""


def tag(path: str, cwe_map: dict[int, str]) -> list[str]:
    rows = list(csv.DictReader(open(path, newline="")))
    cols = [c for c in rows[0].keys() if c not in NEW_COLS] + NEW_COLS
    problems = []
    for r in rows:
        r["owasp_2025"], r["owasp_via"] = category(r, cwe_map)
        v = VECTORS.get(r["id"], "") if r["list"] in ("primary", "secondary") else ""
        r["cvss31_vector"] = "CVSS:3.1/" + v if v else ""
        r["cvss31_score"] = f"{cvss31(v):.1f}" if v else ""
        r["cvss31_severity"] = severity(cvss31(v)) if v else ""
        if r["list"] in ("primary", "secondary") and not r["owasp_2025"]:
            problems.append(f"{r['id']}: no OWASP category")
        if r["list"] in ("primary", "secondary") and not v and r["id"] != "JS31":
            problems.append(f"{r['id']}: no CVSS vector")
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows({c: r.get(c, "") for c in cols} for r in rows)
    return problems


def main() -> int:
    src = json.load(open(os.path.join(GT, "owasp_top10_2025_cwes.json")))
    cwe_map = {cwe: cat for cat, info in src["categories"].items() for cwe in info["cwes"]}
    problems = []
    for name in ("dvwa_medium.csv", "juice_default.csv"):
        p = os.path.join(GT, name)
        if os.path.exists(p):
            problems += [f"{name} {x}" for x in tag(p, cwe_map)]
    if problems:
        print("tag_truth: FAILED\n  " + "\n  ".join(problems))
        return 1
    print("tag_truth: OWASP 2025 category and CVSS 3.1 severity added to every scored entry")
    return 0


if __name__ == "__main__":
    sys.exit(main())

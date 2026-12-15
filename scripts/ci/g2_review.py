#!/usr/bin/env python3
"""Select G2 review work from a findings register on stdin. No approvals."""

import csv
import hashlib
import sys
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).resolve().parent))
import register_counts as register  # noqa: E402

# docs/reports/g2-main-merge-plan-2026-12-06.md section 3.
DEFAULTS = {
    "LNX": "A1", "CKP": "A2", "SNP": "A2", "SEC": "A3", "OPS": "A3",
    "INS": "A4", "REL": "A5", "BRW": "A6", "AND": "A6", "GOV": "A7",
    "LAB": "A8", "TST": "A8",
}
MOVES = {
    "A1": """SEC-02 SEC-25 SEC-06 SEC-12 SEC-13 SEC-15 SEC-75 SEC-76 SEC-82 SEC-90
             INS-04 INS-37 INS-40 CKP-05 CKP-06 CKP-07 CKP-09 CKP-14 CKP-15 CKP-28 CKP-102""",
    "A2": "SEC-03 SEC-04",
    "A3": "INS-02 INS-05 INS-13",
    "A4": "OPS-05 OPS-21 OPS-36 SEC-27 CKP-17 CKP-104",
    "A5": """INS-01 INS-03 INS-06 INS-07 INS-09 INS-10 INS-11 INS-12 INS-14 INS-15
             INS-16 INS-18 SNP-23""",
    "A6": "SEC-08 SEC-10 SEC-26 SEC-60 SEC-84",
    "A8": "OPS-01 OPS-02 OPS-08 OPS-20 CKP-02",
}


def assignments(text):
    lines = text.splitlines()
    total, _, problems = register.parse_rows(lines)
    if problems:
        raise ValueError(problems[0])
    moves = {}
    for area, names in MOVES.items():
        for name in names.split():
            if name in moves:
                raise ValueError(f"duplicate area assignment for {name}")
            moves[name] = area
    rows = {}
    active = False
    for line in lines:
        if line.startswith("## "):
            active = line == "## Register"
        if not active:
            continue
        match = register.FINDING_ROW_RE.match(line)
        if not match:
            continue
        _, name, group = match.groups()
        if group not in DEFAULTS or name in rows:
            raise ValueError(f"unexpected finding {name}")
        cells = register.split_row(line)
        severity, status = (register.LEADING_WORD_RE.match(c).group() for c in cells[3:5])
        rows[name] = (moves.pop(name, DEFAULTS[group]), severity, status)
    if len(rows) != total["findings"]:
        raise ValueError("review inventory differs from parsed register")
    if moves:
        raise ValueError("missing explicitly assigned rows: " + ", ".join(sorted(moves)))
    return rows


def select(rows):
    # Stable ranks depend on the finding ID alone, never on report wording.
    pools = defaultdict(list)
    work = {}
    for name, (area, severity, status) in rows.items():
        if status != "fixed":
            work[name] = "disposition"
        elif severity in ("blocker", "high"):
            work[name] = "mandatory fix"
        else:
            pools[area].append(name)
    for names in pools.values():
        ranked = sorted(names, key=lambda x: hashlib.sha256(x.encode("ascii")).digest())
        for name in ranked[:(len(names) + 4) // 5]:
            work[name] = "sampled fix"
    return work


if __name__ == "__main__":
    try:
        rows = assignments(sys.stdin.read())
    except ValueError as exc:
        sys.exit(str(exc))
    work = select(rows)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["area", "finding", "severity", "status", "review"])
    for name in sorted(rows, key=lambda x: (rows[x][0], x)):
        area, severity, status = rows[name]
        writer.writerow([area, name, severity, status, work.get(name, "outside sample")])

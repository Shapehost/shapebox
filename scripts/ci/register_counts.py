#!/usr/bin/env python3
"""Regenerate the generated counters of docs/security/findings-register.md.

The register's counters are derived from its finding rows:

- in "## Summary": the Severity, Status and Category lines, the found-by-review
  line, every group row of the table and its **Total** row;
- each "### GROUP — ..." section's "N findings." line (or a "(N findings)"
  suffix on the heading);
- the two counts at the top of "## Findings fixed during review".

PR authors add and change rows only. The coordinator refreshes the counters in
its own small PRs with --fix, which also rewrites the stamp line under
"## Summary" ("The counts above are generated from the rows at `<rev>` ...") when any count
changes. Counters are rewritten in place, so --fix never moves a line and never
shifts a `findings-register.md:N` citation.

    python3 scripts/ci/register_counts.py            # same as --check
    python3 scripts/ci/register_counts.py --check    # exit 1 if a counter differs from the rows
    python3 scripts/ci/register_counts.py --fix      # rewrite the counters (and the stamp) in place

Both modes exit 1, without writing anything, on a malformed row and on a
missing counter. Under "## Register" every table row other than a table's
header and separator must be a finding row, so a row that lost its anchor or
has a malformed ID fails instead of dropping out of the counts. A finding row
needs seven cells, a known severity, status and category, an anchor equal to
the lower-case ID, an ID zero-padded to the width of its group's
lowest-numbered ID, a unique ID and its own group's section.
go test ./internal/docscheck runs the same per-row checks;
with AGENTS_CLOUD_REGISTER_COUNTS_STRICT=1 it also compares every counter, and
TestRegisterCountsScriptAgrees checks that this script and the Go test produce
the same counters. Standard library only; Python 3.9+.
"""

import argparse
import difflib
import os
import re
import subprocess
import sys

REGISTER = "docs/security/findings-register.md"

SEVERITIES = ["blocker", "high", "medium", "low"]
STATUSES = ["open", "needs-lab-evidence", "accepted-risk-proposed", "accepted-risk", "fixed"]
# A new category needs an entry here and in register_counters_test.go.
CATEGORIES = ["security", "reliability", "operability", "test-infra"]

# These mirror internal/docscheck/register_counters_test.go.
FINDING_ROW_RE = re.compile(r'^\| *<a name="([^"]*)"></a>\*\*(([A-Z]+)-\d+)\*\*')
GROUP_HEADER_RE = re.compile(r"^### ([A-Z]+) — .*?(?:\((\d+) findings?\))?$")
GROUP_COUNT_RE = re.compile(r"^(\d+) findings?\.$")
LABELLED_COUNT_RE = re.compile(r"([a-z-]+): \*\*(\d+)\*\*")
LEADING_WORD_RE = re.compile(r"^[a-z-]+")
SEPARATOR_RE = re.compile(r"^\|(?: *:?-+:? *\|)+ *$")
GROUP_LINK_RE = re.compile(r"^\[([A-Z]+)\]\(")
REVIEW_SUMMARY_RE = re.compile(
    r"^- Found by review and fixed: \*\*(\d+)\*\*\. Found by review and not yet fixed: \*\*(\d+)\*\*\.$"
)
REVIEW_FIXED_RE = re.compile(r"^\*\*(\d+)\*\* register entries were found by a review pass and fixed")
REVIEW_OPEN_RE = re.compile(r"Another (\d+) review-found entries are still open")
STAMP_RE = re.compile(r"^The counts above are generated from the rows at `([0-9a-f]{7,40})` by `python3 scripts/ci/register_counts\.py --fix`")

LABELLED_PREFIXES = ["- Severity (proposed):", "- Status:", "- Category:"]


class RegisterError(Exception):
    pass


def split_row(row):
    """Split a GFM table row into trimmed cells; `\\|` is a literal pipe."""
    row = row.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|") and not row.endswith("\\|"):
        row = row[:-1]
    cells, cell, i = [], [], 0
    while i < len(row):
        c = row[i]
        if c == "\\" and i + 1 < len(row) and row[i + 1] == "|":
            cell.append("|")
            i += 2
            continue
        if c == "|":
            cells.append("".join(cell).strip())
            cell = []
        else:
            cell.append(c)
        i += 1
    cells.append("".join(cell).strip())
    return cells


class Tally(dict):
    def __missing__(self, key):
        return 0

    def add(self, severity, status, category, review):
        self["findings"] += 1
        self[severity] += 1
        self[status] += 1
        self["category:" + category] += 1
        if review:
            self["review-fixed" if status == "fixed" else "review-unfixed"] += 1


def parse_rows(lines):
    """Count the finding rows under "## Register". Returns (total, groups, problems)."""
    total, groups, problems = Tally(), {}, []
    seen_ids = {}
    ids = []  # (line, group, digits) of every finding row, for the width check
    in_register, group, table_row = False, "", 0
    for i, line in enumerate(lines):
        at = i + 1
        table_row = table_row + 1 if line.startswith("|") else 0
        if line.startswith("## "):
            in_register = line == "## Register"
            group = ""
            continue
        if not in_register:
            continue
        m = GROUP_HEADER_RE.match(line)
        if m:
            group = m.group(1)
            continue
        if not line.startswith("|") or table_row == 1 or (table_row == 2 and SEPARATOR_RE.match(line)):
            continue
        where = "findings-register.md:%d" % at
        m = FINDING_ROW_RE.match(line)
        if not m:
            # A row that lost its anchor or has a malformed ID would otherwise
            # drop out of every count without a word.
            problems.append(
                '%s: table row is not a finding row: want `| <a name="sec-01"></a>**SEC-01** | ...` (anchor lost or ID malformed?)'
                % where
            )
            continue
        anchor, row_id, row_group = m.group(1), m.group(2), m.group(3)
        ids.append((at, row_group, row_id[len(row_group) + 1:]))
        if row_id in seen_ids:
            problems.append("%s: %s is also defined at line %d" % (where, row_id, seen_ids[row_id]))
        else:
            seen_ids[row_id] = at
        if anchor != row_id.lower():
            problems.append('%s: anchor "%s" is not "%s"' % (where, anchor, row_id.lower()))
        cells = split_row(line)
        if len(cells) != 7:
            problems.append(
                "%s: finding row has %d cells, want 7 (escape a literal | as \\| even inside a code span)"
                % (where, len(cells))
            )
            continue
        if group and row_group != group:
            problems.append("%s: %s row sits under the %s section" % (where, row_group, group))
        if cells[2] not in CATEGORIES:
            problems.append('%s: category "%s" is not one of %s' % (where, cells[2], CATEGORIES))
            continue
        sm = LEADING_WORD_RE.match(cells[3])
        severity = sm.group(0) if sm else ""
        if severity not in SEVERITIES:
            problems.append('%s: severity "%s" is not one of %s' % (where, severity, SEVERITIES))
            continue
        status, review = cells[4], False
        if status.endswith("· review"):
            review = True
            status = status[: -len("· review")].strip()
        sm = LEADING_WORD_RE.match(status)
        word = sm.group(0) if sm else ""
        if word not in STATUSES or (len(status) > len(word) and status[len(word)] != " "):
            problems.append('%s: status "%s" does not start with one of %s' % (where, cells[4], STATUSES))
            continue
        total.add(severity, word, cells[2], review)
        groups.setdefault(row_group, Tally()).add(severity, word, cells[2], review)
    problems += id_width_problems(ids)
    problems.sort(key=lambda p: int(p.split(":")[1]) if p.split(":")[1].isdigit() else 0)
    return total, groups, problems


def id_width_problems(ids):
    """Each ID's number must be zero-padded to its group's width: the digit
    count of the group's lowest-numbered ID (CKP-01 gives 2, TST-001 gives 3; of
    two rows with the lowest number, the longer). IDs above the padding keep all
    their digits, so CKP-114 passes while CKP-003 and TST-03 fail. The lowest ID
    does not change as a group grows, so the width never flips."""
    lowest = {}
    for _, g, digits in ids:
        key = (int(digits), -len(digits))
        if g not in lowest or key < lowest[g]:
            lowest[g] = key
    problems = []
    for at, g, digits in ids:
        n, width = lowest[g][0], -lowest[g][1]
        want = "%0*d" % (width, int(digits))
        if digits != want:
            problems.append(
                "findings-register.md:%d: ID %s-%s is malformed: want %s-%s (%d-digit padding, as the lowest %s ID %s-%0*d)"
                % (at, g, digits, g, want, width, g, g, width, n)
            )
    return problems


def plural(n):
    return "%d finding%s" % (n, "" if n == 1 else "s")


def regenerate(text, stamp=None):
    """Return (new_text, problems). stamp replaces the stamp revision when a count changes."""
    lines = text.split("\n")
    total, groups, problems = parse_rows(lines)
    if problems:
        return text, problems
    out = list(lines)
    seen = set()
    section_counted = set()
    table_groups = set()
    stamp_at = None
    section, group, header = "", "", None
    for i, line in enumerate(lines):
        at = i + 1
        if line.startswith("## "):
            section, group, header = line, "", None
            continue
        if section == "## Register":
            m = GROUP_HEADER_RE.match(line)
            if m:
                group = m.group(1)
                if m.group(2) is not None:
                    section_counted.add(group)
                    n = groups.get(group, Tally())["findings"]
                    out[i] = line[: m.start(2) - 1] + "(" + plural(n) + ")"
                continue
            if group and group not in section_counted and GROUP_COUNT_RE.match(line.strip()):
                section_counted.add(group)
                out[i] = plural(groups.get(group, Tally())["findings"]) + "."
            continue
        if section == "## Findings fixed during review":
            if REVIEW_FIXED_RE.search(line):
                seen.add("review-section-fixed")
                line = REVIEW_FIXED_RE.sub(
                    lambda m: m.group(0).replace(m.group(1), str(total["review-fixed"]), 1), line, count=1
                )
            if REVIEW_OPEN_RE.search(line):
                seen.add("review-section-open")
                line = REVIEW_OPEN_RE.sub(
                    lambda m: "Another %d review-found entries are still open" % total["review-unfixed"], line, count=1
                )
            out[i] = line
            continue
        if section != "## Summary":
            continue
        if STAMP_RE.match(line):
            stamp_at = i
            continue
        prefix = next((p for p in LABELLED_PREFIXES if line.startswith(p)), None)
        if prefix:
            seen.add(prefix)
            is_cat = prefix == "- Category:"
            key = (lambda k: "category:" + k) if is_cat else (lambda k: k)
            present = set()

            def sub(m):
                present.add(key(m.group(1)))
                return "%s: **%d**" % (m.group(1), total[key(m.group(1))])

            line = LABELLED_COUNT_RE.sub(sub, line)
            if prefix == "- Status:":
                want = STATUSES
            elif is_cat:
                want = sorted(k for k in total if k.startswith("category:"))
            else:
                want = SEVERITIES
            for k in want:
                if k not in present:
                    line += " · %s: **%d**" % (k[len("category:"):] if is_cat else k, total[k])
            out[i] = line
            continue
        if REVIEW_SUMMARY_RE.match(line):
            seen.add("review-summary")
            out[i] = "- Found by review and fixed: **%d**. Found by review and not yet fixed: **%d**." % (
                total["review-fixed"],
                total["review-unfixed"],
            )
            continue
        if not line.startswith("|"):
            header = None
            continue
        cells = split_row(line)
        if header is None:
            header = cells
            continue
        m = GROUP_LINK_RE.match(cells[0])
        if m:
            table_groups.add(m.group(1))
            counts, bold = groups.get(m.group(1), Tally()), False
        elif cells[0] == "**Total**":
            seen.add("total")
            counts, bold = total, True
        else:
            continue
        if len(cells) != len(header):
            problems.append("findings-register.md:%d: table row has %d cells, header has %d" % (at, len(cells), len(header)))
            continue
        new = [cells[0]]
        for j in range(1, len(cells)):
            n = counts[header[j].lower()]
            new.append("**%d**" % n if bold else str(n))
        out[i] = "| " + " | ".join(new) + " |"

    for g in sorted(groups):
        if g not in section_counted:
            problems.append('findings-register.md: group %s has rows but no "N findings." section count' % g)
        if g not in table_groups:
            problems.append("findings-register.md: group %s has rows but no Summary table row" % g)
    for k in LABELLED_PREFIXES + ["review-summary", "total", "review-section-fixed", "review-section-open"]:
        if k not in seen:
            problems.append("findings-register.md: counter %r not found; has its wording changed?" % k)
    if stamp_at is None:
        problems.append("findings-register.md: no stamp line (The counts above are generated from the rows at `<rev>` ...) under ## Summary")
    if problems:
        return text, problems
    if out != lines and stamp is not None:
        m = STAMP_RE.match(out[stamp_at])
        out[stamp_at] = out[stamp_at][: m.start(1)] + stamp + out[stamp_at][m.end(1):]
    return "\n".join(out), []


def head_rev(repo):
    return subprocess.run(
        ["git", "-C", repo, "rev-parse", "--short=8", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="exit 1 if a counter differs from the rows (default)")
    mode.add_argument("--fix", action="store_true", help="rewrite the counters and the stamp in place")
    ap.add_argument("--file", help="register to read (default: %s in the repository)" % REGISTER)
    ap.add_argument("--stamp", help="revision written into the stamp when a count changes (default: HEAD, 8 hex digits)")
    args = ap.parse_args(argv)

    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    path = args.file or os.path.join(repo, REGISTER)
    with open(path, encoding="utf-8") as f:
        text = f.read()

    stamp = args.stamp
    if stamp is not None and not re.fullmatch(r"[0-9a-f]{7,40}", stamp):
        ap.error("--stamp must be 7 to 40 lower-case hex digits")
    if args.fix and stamp is None:
        stamp = head_rev(repo)
    new, problems = regenerate(text, stamp if args.fix else None)
    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        print("register_counts: fix the rows above first; nothing written", file=sys.stderr)
        return 1
    if new == text:
        print("register_counts: every counter matches the rows")
        return 0
    if args.fix:
        with open(path, "w", encoding="utf-8") as f:
            f.write(new)
        print("register_counts: counters rewritten; stamp %s" % stamp)
        return 0
    for d in difflib.unified_diff(text.split("\n"), new.split("\n"), "register", "from rows", n=0, lineterm=""):
        print(d)
    print("register_counts: counters differ from the rows; run with --fix", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

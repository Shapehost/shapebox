#!/usr/bin/env python3
"""Find and re-map stale `file:line` citations in the repository's documents.

A citation is a whole backquoted code span naming a repository file with a
known extension and a line spec, such as `internal/x/y.go:123`,
`y.go:12-30` or `docs/a.md:4,9-11`. Only this form counts, so IP:port pairs
(`127.0.0.1:18443`), URLs, times, ratios and hostnames are never read as
citations: their "extension" is not a source or document type, and a
citation must fill its code span. A bare `:N` span continues a file cited
earlier in the same paragraph or table row: the nearest one in which those
lines exist and are not blank (when the citation was written), else the
nearest. Such continuations are reported but marked uncertain, because prose
does not always say which file it means.

Scanned: every Markdown file under docs/ except dated reports
(docs/reports/**/*-YYYY-MM-DD.md, which keep their historical citations), the
M5 lab runbooks (docs/runbooks/m5-*.md, historical records since the M5 lab
track closed) and anything under a private/ directory, plus README.md and
SECURITY.md.

A cited path resolves, in order, relative to the repository, to the citing
document, to docs/ and to docs/security/; then to the one tracked file ending
in /PATH; then, if several do, to the one in the directory of the nearest
full-path citation (or directory code span) in the same document. The
docscheck guard (internal/docscheck/doc_citations_test.go) uses the same rule.

Each citation is checked two ways:

* history: `git blame` names the commit C that last wrote the citing line;
  the cited lines are followed from the cited file at C to the working tree
  through `git diff -U0`. "same" means they did not move; "moved" that they
  still exist unchanged at other line numbers (the new range is exact);
  "relocated" that a diff hunk touched them but each cited end line occurs
  exactly once in the current file, at the same distance (or, for a
  single line, that the one line with its HTML anchor, such as a register
  row's `<a name="sec-04"></a>`, is elsewhere now); "fuzzy" that an
  end line was edited and the most similar line the diff added (difflib
  ratio at least 0.8, nearest the predicted place on a tie) stands in for it
  ("fuzzy-same" when that is where the citation already points); "changed"
  that no such line was found. Lines written but not committed yet have no
  history ("unknown"): run on a committed tree.
* content: identifiers named just before the citation (code spans, quoted
  phrases, CamelCase or snake_case words) are looked up, ignoring case and
  underscores, in the cited lines. "ok" means one is there, "near" that one
  is within 4 lines of them, "stale" that
  none is there but some are elsewhere in the file (candidate lines are
  listed), "absent" that none is in the file, and "unchecked" that the text
  names nothing to look for. "base=" gives the same verdict for the cited
  lines at C. When that is "stale" or "absent", the line may have been edited
  long after the citation was written: history then starts instead from the
  first commit whose document holds the exact citation ("origin="), if the
  named text was on the cited lines there. Otherwise "content=stale
  base=stale" means the heuristic, or the citation since it was written, is
  wrong.

`--fix` rewrites moved and relocated citations in place, and with
`--fix-fuzzy` fuzzy ones too (review that diff line by line). Everything else
is left for a manual check; the report lists it (`--all` lists every
citation).

A citation written "`path:N` at `<commit>`" is pinned: it records the line
at that commit (a table of old and new line numbers, a quote from a frozen
release). It is checked against that commit and never re-mapped; docscheck
skips it. A document holding `<!-- citations pinned at <commit> -->` pins every
citation in it that has no commit of its own. The exit status is 1 while any full citation is structurally
broken (missing file, past the end, blank end line), as docscheck would say.

Usage:
  scripts/ci/doc_citations.py [--root DIR] [--fix [--fix-fuzzy]] [--all] [--json] [DOC...]
"""

from __future__ import annotations

import argparse
import bisect
import difflib
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

EXTENSIONS = (
    "md", "go", "py", "sh", "sql", "yaml", "yml", "json", "toml", "txt",
    "mjs", "js", "c", "h", "service", "proto", "rs",
)
_EXT = "|".join(EXTENSIONS)
_RANGE = r"\d+(?:[-–]\d+)?"
_SPECS = _RANGE + r"(?:," + _RANGE + r")*"
# A whole code span: `path.ext:SPECS`. The path may not contain spaces,
# braces, ellipses or anything else that is not a plain repo path.
CITATION_RE = re.compile(
    r"`(?P<path>[A-Za-z0-9_][A-Za-z0-9_./-]*\.(?:" + _EXT + r")):(?P<specs>" + _SPECS + r")`"
)
CONTINUATION_RE = re.compile(r"`:(?P<specs>" + _SPECS + r")`")
# A citation directly followed by "at `<commit>`" is pinned to that commit:
# it records what the line was then, so it is checked against that commit
# and never re-mapped.
PINNED_RE = re.compile(r" at `(?P<commit>[0-9a-f]{7,40})`")
# A document holding this comment is a record of the code at one commit (a
# diagnosis of a frozen release, say): every citation in it without its own
# "at `<commit>`" is pinned to that commit.
DOC_PINNED_RE = re.compile(r"<!-- citations pinned at (?P<commit>[0-9a-f]{7,40}) -->")
# A code span naming a repo directory, such as `internal/machines/`.
DIR_SPAN_RE = re.compile(r"`(?P<dir>[a-z][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)+)/?`")
DATED_REPORT_RE = re.compile(r"^docs/reports/(?:.*/)?[^/]*-\d{4}-\d{2}-\d{2}\.md$")
# The M5 lab runbooks are historical records since the M5 lab track closed
# on 2026-12-06: their pinned text is not edited, like a dated report's.
HISTORICAL_RE = re.compile(r"^docs/runbooks/m5-[^/]*\.md$")
CODE_SPAN_RE = re.compile(r"`([^`\n]+)`")
QUOTE_RE = re.compile(r"[\"“]([^\"”\n]{6,})[\"”]")
WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
FILE_NAME_RE = re.compile(r"\.(?:" + _EXT + r")$")
# Fuzzy re-mapping compares lines up to this long, this far from where the
# unchanged lines around them predict.
FUZZY_MAX = 300
FUZZY_WINDOW = 1500
# Lines either side of a cited range that still count as "near" it.
NEAR = 4
STOP = {
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "then",
    "true", "false", "nil", "none", "null", "func", "return", "only", "each",
    "every", "line", "lines", "file", "files", "test", "tests", "here", "there",
    "which", "where", "while", "also", "both", "once", "still", "after", "before",
    "error", "errors", "string", "struct", "type", "context", "internal",
}


@dataclass
class Citation:
    doc: str           # repo-relative path of the citing document
    line: int          # 1-based line of the citation in doc
    start: int         # offset of the code span in doc's text
    end: int
    cited: str         # path as written (for a continuation: the file it continues)
    specs: str         # "12", "12-30", "4,9-11"
    continuation: bool = False
    pinned: str = ""             # commit the citation is pinned to, if any
    alts: List[str] = field(default_factory=list)  # continuation: files cited before it in its block
    path: Optional[str] = None   # resolved repo-relative path
    names: List[str] = field(default_factory=list)


@dataclass
class Result:
    citation: Citation
    problem: str = ""            # structural problem (missing file, past end, blank)
    content: str = "unchecked"   # ok | stale | absent | unchecked
    base: str = "unchecked"      # content verdict at the blamed commit
    candidates: List[int] = field(default_factory=list)
    history: str = "unknown"     # same | moved | relocated | changed | unknown
    mapped: str = ""             # new specs when history is moved or relocated
    origin: str = ""             # commit that first wrote the citation, when history follows it
    fixed: str = ""              # specs written by --fix


def parse_range(spec: str) -> Tuple[int, int]:
    parts = re.split(r"[-–]", spec)
    return int(parts[0]), int(parts[-1])


def split_specs(specs: str) -> List[Tuple[int, int]]:
    return [parse_range(s) for s in specs.split(",")]


def format_specs(ranges: Sequence[Tuple[int, int]], like: str) -> str:
    dash = "–" if "–" in like else "-"
    return ",".join(str(a) if a == b else "%d%s%d" % (a, dash, b) for a, b in ranges)


def range_problem(lines: Sequence[str], specs: str) -> str:
    """Why specs is not a usable citation into lines, or ""."""
    for a, b in split_specs(specs):
        if a < 1 or b < a:
            return "invalid line range"
        if b > len(lines):
            return "past the end of the file (%d lines)" % len(lines)
        if not lines[a - 1].strip():
            return "line %d is blank" % a
        if not lines[b - 1].strip():
            return "line %d is blank" % b
    return ""


def is_scanned_doc(rel: str) -> bool:
    if rel in ("README.md", "SECURITY.md"):
        return True
    if not rel.startswith("docs/") or not rel.endswith(".md"):
        return False
    if "/private/" in "/" + rel:
        return False
    return not DATED_REPORT_RE.match(rel) and not HISTORICAL_RE.match(rel)


def scanned_docs(root: str) -> List[str]:
    docs = [p for p in ("README.md", "SECURITY.md") if os.path.isfile(os.path.join(root, p))]
    for d, dirs, files in os.walk(os.path.join(root, "docs")):
        dirs[:] = sorted(x for x in dirs if x != "private")
        for f in sorted(files):
            rel = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
            if is_scanned_doc(rel):
                docs.append(rel)
    return docs


def _block_start(text: str, pos: int) -> int:
    """Start of the paragraph or table row holding pos."""
    line_start = text.rfind("\n", 0, pos) + 1
    if text[line_start:pos].lstrip().startswith("|"):
        return line_start
    para = text.rfind("\n\n", 0, pos)
    return 0 if para < 0 else para + 2


def _norm(s: str) -> str:
    return s.lower().replace("_", "")


def names_before(text: str, start: int, floor: int) -> List[str]:
    """Identifiers and quoted phrases named in the clause before a citation,
    nearest first."""
    window = text[max(floor, start - 240):start]
    # Cut at the last sentence end or table cell bar outside code spans.
    outside = CODE_SPAN_RE.sub(lambda m: "x" * len(m.group(0)), window)
    cut = 0
    for m in re.finditer(r"[.!?;]\s|\|", outside):
        cut = m.end()
    window = window[cut:]
    names: List[Tuple[int, str]] = []
    for m in CODE_SPAN_RE.finditer(window):
        inner = m.group(1).strip()
        span = "`" + inner + "`"
        if (CITATION_RE.fullmatch(span) or CONTINUATION_RE.fullmatch(span) or FILE_NAME_RE.search(inner)
                or re.fullmatch(r"[0-9a-f]{7,40}", inner)):
            continue
        names.append((m.start(), inner))
    prose = CODE_SPAN_RE.sub(lambda m: " " * len(m.group(0)), window)
    for m in QUOTE_RE.finditer(prose):
        names.append((m.start(), m.group(1).strip(" .…")))
    for m in WORD_RE.finditer(prose):
        w = m.group(0)
        if FILE_NAME_RE.search(w):
            continue
        if "_" in w or "." in w or re.search(r"[a-z][A-Z]|^[A-Z][a-z]+[A-Z]", w):
            names.append((m.start(), w))
    names.sort(reverse=True)
    out: List[str] = []
    for _, n in names:
        if n not in out and len(n) >= 3 and n.lower() not in STOP:
            out.append(n)
    return out


def needles(name: str) -> List[str]:
    """Normalised strings to look for in the cited lines for one name."""
    out = [_norm(name)]
    for part in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", name):
        if len(part) >= 4 and part.lower() not in STOP and part != name:
            out.append(_norm(part))
    return out


def extract(doc: str, text: str) -> List[Citation]:
    """Every citation in text, with bare `:N` spans bound to the file cited
    last in the same paragraph or table row."""
    found: List[Tuple[int, int, Optional[str], str]] = []
    for m in CITATION_RE.finditer(text):
        found.append((m.start(), m.end(), m.group("path"), m.group("specs")))
    for m in CONTINUATION_RE.finditer(text):
        found.append((m.start(), m.end(), None, m.group("specs")))
    found.sort()
    doc_pin = DOC_PINNED_RE.search(text)
    out: List[Citation] = []
    block_files: List[Tuple[int, int, str]] = []  # (block, start, cited) of full citations
    for start, end, cited, specs in found:
        block = _block_start(text, start)
        line = 1 + text.count("\n", 0, start)
        if cited is None:
            alts: List[str] = []
            for b, _, f in reversed(block_files):
                if b != block:
                    break
                if f not in alts:
                    alts.append(f)
            if not alts:
                continue
            c = Citation(doc, line, start, end, alts[0], specs, continuation=True)
            c.alts = alts
        else:
            c = Citation(doc, line, start, end, cited, specs)
            block_files.append((block, start, cited))
        c.names = names_before(text, start, block)
        pin = PINNED_RE.match(text, end)
        if pin:
            c.pinned = pin.group("commit")
        elif doc_pin:
            c.pinned = doc_pin.group("commit")
        out.append(c)
    return out


def dir_hints(text: str) -> List[Tuple[int, str]]:
    """(offset, directory) of every full-path citation and directory code
    span in text, in order."""
    hints = []
    for m in CITATION_RE.finditer(text):
        d = os.path.dirname(m.group("path"))
        if d:
            hints.append((m.start(), d))
    for m in DIR_SPAN_RE.finditer(text):
        if not FILE_NAME_RE.search(m.group("dir")):
            hints.append((m.start(), m.group("dir")))
    hints.sort()
    return hints


def nearest_dirs(hints: Sequence[Tuple[int, str]], pos: int) -> List[str]:
    """Hint directories ordered nearest first, those before pos first."""
    i = bisect.bisect_left(hints, (pos, ""))
    before = [d for _, d in reversed(hints[:i])]
    after = [d for _, d in hints[i:]]
    return before + after


class Repo:
    def __init__(self, root: str, run: Optional[Callable[..., str]] = None):
        self.root = os.path.abspath(root)
        self._run = run or self._git
        self._files: Optional[List[str]] = None
        self._by_base: Dict[str, List[str]] = {}
        self._text: Dict[str, Optional[List[str]]] = {}
        self._blame: Dict[str, List[str]] = {}
        self._shown: Dict[Tuple[str, str], Optional[List[str]]] = {}
        self._trees: Dict[str, Tuple[set, Dict[str, List[str]]]] = {}
        self._origins: Dict[Tuple[str, str], str] = {}
        self._maps: Dict[Tuple[str, str], Optional[Callable[[int], Optional[int]]]] = {}

    def _git(self, *args: str) -> str:
        return subprocess.run(
            ("git", "-C", self.root) + args, check=True, capture_output=True, text=True,
            errors="replace",
        ).stdout

    def files(self) -> List[str]:
        if self._files is None:
            out = self._run("ls-files", "-z", "--cached", "--others", "--exclude-standard")
            # Never index evidence private/ folders: their contents must not
            # be read.
            self._files = sorted({f for f in out.split("\0")
                                  if f and "/private/" not in "/" + f})
            for f in self._files:
                self._by_base.setdefault(os.path.basename(f), []).append(f)
        return self._files

    def lines(self, rel: str) -> Optional[List[str]]:
        if rel not in self._text:
            try:
                with open(os.path.join(self.root, rel), encoding="utf-8", errors="replace") as f:
                    self._text[rel] = _split(f.read())
            except OSError:
                self._text[rel] = None
        return self._text[rel]

    def tree(self, commit: str) -> Tuple[set, Dict[str, List[str]]]:
        """Files of commit, and the same indexed by base name."""
        if commit not in self._trees:
            try:
                out = self._run("ls-tree", "-r", "-z", "--name-only", commit)
            except subprocess.CalledProcessError:
                out = ""
            files = {f for f in out.split("\0") if f and "/private/" not in "/" + f}
            by_base: Dict[str, List[str]] = {}
            for f in sorted(files):
                by_base.setdefault(os.path.basename(f), []).append(f)
            self._trees[commit] = (files, by_base)
        return self._trees[commit]

    def resolve(self, doc: str, cited: str, hints: Sequence[str] = (), commit: str = "") -> Optional[str]:
        """Repo path for a cited path (see the module doc for the rule), in
        the working tree or, given a commit, in that commit's tree."""
        if commit:
            files, by_base = self.tree(commit)
            exists = files.__contains__
        else:
            self.files()
            by_base = self._by_base
            exists = lambda p: os.path.isfile(os.path.join(self.root, p))  # noqa: E731
        for p in (cited, os.path.join(os.path.dirname(doc), cited),
                  os.path.join("docs", cited), os.path.join("docs/security", cited)):
            p = os.path.normpath(p).replace(os.sep, "/")
            if not p.startswith("../") and exists(p):
                return p
        matches = [f for f in by_base.get(os.path.basename(cited), []) if f.endswith("/" + cited)]
        if len(matches) == 1:
            return matches[0]
        for d in hints:
            p = d.rstrip("/") + "/" + cited
            if p in matches:
                return p
        return None

    def blame(self, doc: str) -> List[str]:
        """Commit that last wrote each line of doc, by line index; "" for a
        line not committed yet (run on a committed tree to get history for
        every citation)."""
        if doc not in self._blame:
            try:
                out = self._run("blame", "--porcelain", "--", doc)
            except subprocess.CalledProcessError:
                out = ""
            commits: List[str] = []
            for ln in out.split("\n"):
                m = re.match(r"^([0-9a-f]{40}) \d+ (\d+)", ln)
                if m:
                    final = int(m.group(2))
                    commits.extend([""] * (final - len(commits)))
                    commits[final - 1] = "" if set(m.group(1)) == {"0"} else m.group(1)
            self._blame[doc] = commits
        return self._blame[doc]

    def origin(self, doc: str, span: str) -> str:
        """The first commit whose doc contains span, or ""."""
        key = (doc, span)
        if key not in self._origins:
            try:
                out = self._run("log", "--format=%H", "--reverse", "-S" + span, "--", doc)
            except subprocess.CalledProcessError:
                out = ""
            self._origins[key] = out.split("\n")[0].strip()
        return self._origins[key]

    def show(self, commit: str, path: str) -> Optional[List[str]]:
        key = (commit, path)
        if key not in self._shown:
            try:
                self._shown[key] = _split(self._run("show", "%s:%s" % (commit, path)))
            except subprocess.CalledProcessError:
                self._shown[key] = None
        return self._shown[key]

    def line_map(self, commit: str, path: str) -> Optional[Callable[[int], Optional[int]]]:
        """Maps a line number of path at commit to the working tree, or None
        where the line was edited or deleted since."""
        key = (commit, path)
        if key in self._maps:
            return self._maps[key]
        fn = None
        if commit and set(commit) != {"0"} and self.show(commit, path) is not None:
            try:
                diff = self._run("diff", "--no-ext-diff", "--no-color", "--no-renames", "-U0",
                                 commit, "--", path)
            except subprocess.CalledProcessError:
                diff = None
            if diff is not None:
                fn = hunk_mapper(diff)
        self._maps[key] = fn
        return fn


def _split(text: str) -> List[str]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _hunks(diff: str) -> List[Tuple[int, int, int, int]]:
    """(old start, old count, new start, new count) of each -U0 diff hunk."""
    hunks = []
    for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", diff, re.M):
        hunks.append((int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1)))
    return hunks


def hunk_mapper(diff: str) -> Callable[[int], Optional[int]]:
    """Line mapper for a `git diff -U0` of one file."""
    hunks = _hunks(diff)

    def fn(n: int) -> Optional[int]:
        shift = 0
        for a, b, c, d in hunks:
            # A pure insertion (b == 0) goes after old line a; a pure
            # deletion (d == 0) after new line c.
            old = a if b else a + 1
            new = c if d else c + 1
            if old <= n < old + b:
                return None
            if n < old:
                break
            shift = new + d - (old + b)
        return n + shift

    # Current lines that no old line maps to: the only places an edited
    # line can have gone.
    fn.added = {k for _, _, c, d in hunks for k in range(c, c + d)}  # type: ignore[attr-defined]
    return fn


def _hit(lines: Sequence[str], ranges: Sequence[Tuple[int, int]], names: Sequence[str]) -> bool:
    body = _norm("\n".join("\n".join(lines[a - 1:b]) for a, b in ranges if a <= len(lines)))
    return any(n in body for name in names for n in needles(name))


def content_verdict(lines: Sequence[str], specs: str, names: Sequence[str]) -> Tuple[str, List[int]]:
    if not names:
        return "unchecked", []
    ranges = split_specs(specs)
    if _hit(lines, ranges, names):
        return "ok", []
    if _hit(lines, [(max(1, a - NEAR), b + NEAR) for a, b in ranges], names):
        return "near", []
    for group in ([names[0]], names):
        ns = [n for name in group for n in needles(name)]
        cands = [i + 1 for i, ln in enumerate(lines) if any(n in _norm(ln) for n in ns)]
        if cands:
            return "stale", cands
    return "absent", []


ANCHOR_RE = re.compile(r'<a name="[^"]+"></a>')


def _anchor_line(old: str, lines: Sequence[str]) -> Optional[int]:
    """The one current line holding the same HTML anchor as old (a register
    row's `<a name="sec-04"></a>`), however much the rest of it was edited."""
    m = ANCHOR_RE.search(old)
    if not m:
        return None
    hits = [i + 1 for i, ln in enumerate(lines) if m.group(0) in ln]
    return hits[0] if len(hits) == 1 else None


def _unique_line(old: str, lines: Sequence[str]) -> Optional[int]:
    s = old.strip()
    if len(s) < 8:
        return None
    hits = [i + 1 for i, ln in enumerate(lines) if ln.strip() == s]
    return hits[0] if len(hits) == 1 else None


def _similar_line(old: str, lines: Sequence[str], predicted: int, added: Set[int]) -> Optional[int]:
    """The added current line most like old (difflib ratio >= 0.8), nearest
    to predicted on a tie."""
    s = old.strip()
    # Long lines (Markdown table rows) are too costly to compare and too
    # rarely edited in place to be worth it.
    if len(s) < 8 or len(s) > FUZZY_MAX:
        return None
    best: Optional[Tuple[float, int, int]] = None
    for k in sorted(added):
        if abs(k - predicted) > FUZZY_WINDOW or k > len(lines):
            continue
        i, t = k - 1, lines[k - 1].strip()
        if not t or len(t) > FUZZY_MAX:
            continue
        m = difflib.SequenceMatcher(None, s, t, autojunk=False)
        if m.real_quick_ratio() < 0.8 or m.quick_ratio() < 0.8:
            continue
        key = (-m.ratio(), abs(i + 1 - predicted), i + 1)
        if key[0] <= -0.8 and (best is None or key < best):
            best = key
    return None if best is None else best[2]


def _predict(fn: Callable[[int], Optional[int]], n: int) -> int:
    for k in range(n - 1, 0, -1):
        m = fn(k)
        if m is not None:
            return m + (n - k)
    return n


def remap(repo: Repo, commit: str, path: str, specs: str) -> Tuple[str, str, Optional[List[str]]]:
    """(history, mapped specs, cited file at commit) for one citation."""
    if not commit:
        return "unknown", "", None
    fn = repo.line_map(commit, path)
    old = repo.show(commit, path)
    if fn is None or old is None:
        return "unknown", "", old
    now = repo.lines(path) or []
    ranges = split_specs(specs)
    mapped: List[Tuple[int, int]] = []
    relocated = ""
    for a, b in ranges:
        if b > len(old) or a < 1:
            return "changed", "", old
        ok = all(fn(k) is not None for k in range(a, b + 1))
        na, nb = fn(a), fn(b)
        if ok and na is not None and nb is not None and nb - na == b - a:
            mapped.append((na, nb))
            continue
        ua, ub = _anchor_line(old[a - 1], now), _anchor_line(old[b - 1], now)
        if a == b and ua is not None:
            mapped.append((ua, ua))
            relocated = relocated or "relocated"
            continue
        ua, ub = _unique_line(old[a - 1], now), _unique_line(old[b - 1], now)
        if ua is not None and ub is not None and ub - ua == b - a:
            mapped.append((ua, ub))
            relocated = relocated or "relocated"
            continue
        fa = na if na is not None else _similar_line(old[a - 1], now, _predict(fn, a), fn.added)
        fb = nb if nb is not None else _similar_line(old[b - 1], now, _predict(fn, b), fn.added)
        if fa is not None and fb is not None and fa <= fb <= fa + 2 * (b - a) + 5:
            mapped.append((fa, fb))
            relocated = "fuzzy"
            continue
        return "changed", "", old
    if mapped == ranges:
        return ("same" if not relocated else "fuzzy-same"), "", old
    return (relocated or "moved"), format_specs(mapped, specs), old


def check(repo: Repo, citations: List[Citation], texts: Dict[str, str]) -> List[Result]:
    hints = {doc: dir_hints(text) for doc, text in texts.items()}
    results: List[Result] = []
    for c in citations:
        r = Result(c)
        results.append(r)
        near = nearest_dirs(hints.get(c.doc, []), c.start)
        blame = repo.blame(c.doc)
        commit = blame[c.line - 1] if c.line - 1 < len(blame) else ""
        if c.continuation:
            # Prose does not say which earlier file a bare `:N` continues:
            # take the nearest one where the lines exist and are not blank
            # (when the citation was written, or now), else the nearest.
            for alt in c.alts:
                p = repo.resolve(c.doc, alt, near, c.pinned)
                if p is None:
                    continue
                then = repo.show(c.pinned or commit, p) if (c.pinned or commit) else None
                if not range_problem(then if then is not None else (repo.lines(p) or []), c.specs):
                    c.cited = alt
                    break
        c.path = repo.resolve(c.doc, c.cited, near, c.pinned)
        if c.path is None:
            r.problem = "file does not exist" if "/" in c.cited else "file does not exist or is ambiguous"
            continue
        if c.pinned:
            then = repo.show(c.pinned, c.path)
            r.history = "pinned"
            if then is None:
                r.problem = "file does not exist at %s" % c.pinned
            else:
                r.problem = range_problem(then, c.specs)
                r.content, r.candidates = content_verdict(then, c.specs, c.names)
                r.candidates = r.candidates[:8]
            continue
        lines = repo.lines(c.path) or []
        r.problem = range_problem(lines, c.specs)
        r.content, r.candidates = content_verdict(lines, c.specs, c.names)
        r.candidates = r.candidates[:8]
        r.history, r.mapped, old = remap(repo, commit, c.path, c.specs)
        if old is not None and not range_problem(old, c.specs):
            r.base = content_verdict(old, c.specs, c.names)[0]
        if r.base in ("stale", "absent") and not c.continuation:
            # The blamed commit may have edited the line for another reason,
            # long after this citation was written. Follow it from the
            # commit that first wrote this exact citation instead, if the
            # named text was on the cited lines there.
            first = repo.origin(c.doc, texts[c.doc][c.start:c.end])
            if first and first != commit:
                h, m, then = remap(repo, first, c.path, c.specs)
                if then is not None and not range_problem(then, c.specs) \
                        and content_verdict(then, c.specs, c.names)[0] == "ok":
                    r.history, r.mapped, r.base, r.origin = h, m, "ok", first[:8]
    return results


def fixable(repo: Repo, r: Result, fuzzy: bool = False) -> bool:
    kinds = ("moved", "relocated", "fuzzy") if fuzzy else ("moved", "relocated")
    if r.history not in kinds or r.citation.path is None:
        return False
    return not range_problem(repo.lines(r.citation.path) or [], r.mapped)


def apply_fixes(repo: Repo, results: List[Result], fuzzy: bool = False) -> int:
    by_doc: Dict[str, List[Result]] = {}
    for r in results:
        if fixable(repo, r, fuzzy):
            by_doc.setdefault(r.citation.doc, []).append(r)
    n = 0
    for doc, rs in by_doc.items():
        p = os.path.join(repo.root, doc)
        with open(p, encoding="utf-8") as f:
            text = f.read()
        for r in sorted(rs, key=lambda r: -r.citation.start):
            c = r.citation
            old = text[c.start:c.end]
            new = old[: old.rindex(":") + 1] + r.mapped + "`"
            text = text[:c.start] + new + text[c.end:]
            r.fixed = r.mapped
            n += 1
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
    return n


def needs_attention(r: Result) -> bool:
    return (bool(r.problem) or r.content in ("stale", "absent")
            or r.history in ("moved", "relocated", "fuzzy", "changed"))


def describe(r: Result) -> str:
    c = r.citation
    bits = [r.problem or "-", "content=" + r.content, "base=" + r.base, "history=" + r.history]
    if r.mapped:
        bits.append(("fixed=" if r.fixed else "mapped=") + r.mapped)
    if r.origin:
        bits.append("origin=" + r.origin)
    if c.continuation:
        bits.append("continuation(uncertain)")
    if r.candidates:
        bits.append("candidates=" + ",".join(map(str, r.candidates)))
    if c.names:
        bits.append("names=" + "|".join(c.names[:3]))
    return "%s:%d\t%s:%s\t%s" % (c.doc, c.line, c.path or c.cited, c.specs, "\t".join(bits))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--fix", action="store_true", help="rewrite moved and relocated citations")
    ap.add_argument("--fix-fuzzy", action="store_true",
                    help="with --fix, also rewrite fuzzy re-maps (review the diff)")
    ap.add_argument("--all", action="store_true", help="report every citation, not only suspect ones")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("docs", nargs="*", help="repo-relative docs (default: every scanned doc)")
    args = ap.parse_args(argv)
    repo = Repo(args.root)
    docs = args.docs or scanned_docs(repo.root)
    citations: List[Citation] = []
    texts: Dict[str, str] = {}
    for doc in docs:
        lines = repo.lines(doc)
        if lines is None:
            print("cannot read %s" % doc, file=sys.stderr)
            return 2
        texts[doc] = "\n".join(lines) + "\n"
        citations.extend(extract(doc, texts[doc]))
    results = check(repo, citations, texts)
    fixed = apply_fixes(repo, results, args.fix_fuzzy) if args.fix else 0
    shown = [r for r in results if args.all or needs_attention(r)]
    if args.json:
        json.dump([dict(asdict(r), citation=asdict(r.citation)) for r in shown], sys.stdout, indent=1)
        print()
    else:
        for r in shown:
            print(describe(r))
    broken = sum(1 for r in results if r.problem and not r.fixed and not r.citation.continuation)
    print("%d citations in %d docs; %d fixed; %d shown; %d structurally broken"
          % (len(results), len(docs), fixed, len(shown), broken), file=sys.stderr)
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())

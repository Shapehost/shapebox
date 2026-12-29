#!/usr/bin/env python3
"""Check relative links in tracked Markdown files.

The checker deliberately works from Git's tracked file set so retained local
builds, evidence copies and other ignored material do not change the result.
External URLs and absolute site paths are outside the repository and are
ignored. Local Markdown fragments are checked against GitHub-style heading
anchors and explicit HTML ``name``/``id`` anchors.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence
from urllib.parse import unquote


# A link target may contain spaces when it is enclosed in angle brackets. The
# body is parsed separately so optional Markdown titles do not become part of
# the destination.
_INLINE_RE = re.compile(r"(?P<image>!)?\[[^\]\n]*\]\((?P<body>[^)\n]*)\)")
_REFERENCE_RE = re.compile(
    r"^[ \t]{0,3}\[[^\]\n]+\]:[ \t]*(?P<body><[^>\n]*>|[^ \t\n]+)(?:[ \t]+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?[ \t]*$"
)
_FENCE_RE = re.compile(r"^[ \t]{0,3}(?P<mark>`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^[ \t]{0,3}(?P<hash>#{1,6})[ \t]+(?P<body>.*?)[ \t]*#*[ \t]*$")
_HTML_ANCHOR_RE = re.compile(r"<(?:a|[^>]+)[ \t]+(?:name|id)=[\"']([^\"']+)[\"']", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_LINE_FRAGMENT_RE = re.compile(r"^l\d+(?:-l?\d+)?$", re.IGNORECASE)


@dataclass(frozen=True)
class Link:
    source: str
    line: int
    destination: str


def tracked_markdown(root: str | os.PathLike[str]) -> list[str]:
    """Return tracked Markdown paths relative to *root*, in Git order."""
    root = os.fspath(root)
    proc = subprocess.run(
        ["git", "-C", root, "-c", "core.excludesFile=/dev/null", "ls-files", "-z", "--", "*.md"],
        check=True,
        capture_output=True,
    )
    return [p.decode("utf-8") for p in proc.stdout.split(b"\0") if p]


def _fence_transition(line: str, fence: tuple[str, int] | None) -> tuple[str, int] | None:
    match = _FENCE_RE.match(line)
    if fence is None:
        if match:
            mark = match.group("mark")
            return mark[0], len(mark)
        return None
    if match and match.group("mark")[0] == fence[0] and len(match.group("mark")) >= fence[1]:
        return None
    return fence


def _split_destination(body: str) -> str:
    body = body.strip()
    if not body:
        return ""
    if body.startswith("<"):
        end = body.find(">", 1)
        if end < 0:
            return body
        return body[1:end]
    # Markdown titles are separated by whitespace. Repository destinations in
    # this tree contain no unescaped spaces, so the first token is sufficient.
    return body.split()[0]


def iter_links(source: str, text: str) -> Iterator[Link]:
    """Yield inline, image and reference-definition links outside code fences."""
    fence: tuple[str, int] | None = None
    for number, line in enumerate(text.splitlines(), 1):
        if fence is not None:
            fence = _fence_transition(line, fence)
            continue
        if _FENCE_RE.match(line):
            fence = _fence_transition(line, fence)
            continue
        for match in _INLINE_RE.finditer(line):
            destination = _split_destination(match.group("body"))
            if destination:
                yield Link(source, number, destination)
        match = _REFERENCE_RE.match(line)
        if match:
            destination = _split_destination(match.group("body"))
            if destination:
                yield Link(source, number, destination)


def _is_external(destination: str) -> bool:
    return destination.startswith("//") or bool(_SCHEME_RE.match(destination))


def _local_parts(destination: str) -> tuple[str, str]:
    """Return path and fragment, dropping query text from a local target."""
    # Split on the literal URL delimiters before decoding. A percent-encoded
    # ``%23`` belongs to the path and must not become a fragment separator.
    if "#" in destination:
        path_part, fragment = destination.split("#", 1)
    else:
        path_part, fragment = destination, ""
    if "?" in path_part:
        path_part = path_part.split("?", 1)[0]
    return unquote(path_part), unquote(fragment)


def resolve_target(root: str | os.PathLike[str], source: str, destination: str) -> tuple[Path | None, str]:
    """Resolve a local Markdown destination, returning target and fragment.

    ``None`` means the destination is external or an absolute site path and is
    intentionally outside this repository check. A local path that escapes the
    repository returns a path outside *root* so callers can report it clearly.
    """
    if _is_external(destination) or destination.startswith("/"):
        return None, ""
    path_part, fragment = _local_parts(destination)
    base = Path(root).resolve()
    target = (base / Path(source).parent / path_part).resolve() if path_part else (base / source).resolve()
    return target, fragment


def _slug(heading: str) -> str:
    heading = heading.replace("`", "")
    out: list[str] = []
    for char in heading.lower():
        if ("a" <= char <= "z") or ("0" <= char <= "9") or char in "-_":
            out.append(char)
        elif char == " ":
            out.append("-")
    return "".join(out)


def markdown_anchors(text: str) -> dict[str, int]:
    """Return GitHub-style heading and explicit HTML anchor target counts."""
    anchors: dict[str, int] = {}
    fence: tuple[str, int] | None = None
    headings: dict[str, int] = {}
    for line in text.splitlines():
        if fence is not None:
            fence = _fence_transition(line, fence)
            continue
        if _FENCE_RE.match(line):
            fence = _fence_transition(line, fence)
            continue
        for match in _HTML_ANCHOR_RE.finditer(line):
            name = match.group(1)
            anchors[name] = anchors.get(name, 0) + 1
        match = _HEADING_RE.match(line)
        if not match:
            continue
        slug = _slug(match.group("body"))
        index = headings.get(slug, 0)
        headings[slug] = index + 1
        if index:
            slug = f"{slug}-{index}"
        anchors[slug] = anchors.get(slug, 0) + 1
    return anchors


def check_links(root: str | os.PathLike[str]) -> list[str]:
    """Return one diagnostic for each broken tracked-Markdown link."""
    root_path = Path(root).resolve()
    problems: list[str] = []
    cache: dict[Path, str] = {}
    anchors: dict[Path, dict[str, int]] = {}
    try:
        documents = tracked_markdown(root_path)
    except (OSError, subprocess.CalledProcessError) as exc:
        return [f"cannot enumerate tracked Markdown files: {exc}"]

    def read(path: Path) -> str:
        if path not in cache:
            cache[path] = path.read_text(encoding="utf-8")
        return cache[path]

    for source in documents:
        source_path = root_path / source
        try:
            links = iter_links(source, read(source_path))
        except (OSError, UnicodeError) as exc:
            problems.append(f"{source}: cannot read Markdown: {exc}")
            continue
        for link in links:
            if _is_external(link.destination) or link.destination.startswith("/"):
                continue
            target, fragment = resolve_target(root_path, source, link.destination)
            if target is None:
                continue
            try:
                target.relative_to(root_path)
            except ValueError:
                problems.append(f"{link.source}:{link.line}: link {link.destination!r} escapes the repository")
                continue
            if not target.exists():
                problems.append(f"{link.source}:{link.line}: link {link.destination!r} target does not exist")
                continue
            # GitHub source-view line anchors (for example #L46 or
            # #L790-L793) are meaningful when a Markdown link is rendered
            # from a repository source view, but they are not Markdown
            # heading anchors. Path validation still applies to these links.
            if fragment and _LINE_FRAGMENT_RE.fullmatch(fragment):
                continue
            if fragment and target.is_file() and target.suffix.lower() == ".md":
                try:
                    if target not in anchors:
                        anchors[target] = markdown_anchors(read(target))
                except (OSError, UnicodeError) as exc:
                    problems.append(f"{link.source}:{link.line}: cannot read fragment target {link.destination!r}: {exc}")
                    continue
                count = anchors[target].get(fragment, 0)
                if count == 0:
                    problems.append(f"{link.source}:{link.line}: link {link.destination!r} has no matching Markdown fragment")
                # A document may intentionally retain an explicit HTML
                # anchor beside its heading anchor. Fragment integrity only
                # requires at least one target, and duplicate targets remain
                # valid browser destinations.
    return sorted(problems)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=os.getcwd(), help="repository root")
    args = parser.parse_args(argv)
    problems = check_links(args.root)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"relative Markdown links OK ({len(tracked_markdown(args.root))} tracked files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

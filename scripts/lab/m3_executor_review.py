"""Compare the M3 browser executor with its reviewed source and published pins.

Use a clean checkout with local Git history. Check the source before running
the selected stager, then check the fresh package before validation or configuration.
Neither invocation runs the executor or creates files.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
EXECUTOR = 'scripts/lab/m3_browser_executor/'
SOURCES = tuple(EXECUTOR + name for name in (
    'stage.py', 'executor.py', 'guardian.py', 'entry.mjs', 'validate.py', 'README.md',
)) + ('scripts/lab/persistent_workflow_browser.mjs', 'scripts/lab/snapshot_recovery_browser.mjs',
     EXECUTOR + 'memory_probe.py', EXECUTOR + 'memory_probe_fake.mjs')
GENERATED = ('config.template.json', 'staging-manifest.json')
STAGED = tuple(Path(name).name for name in SOURCES[1:8]) + GENERATED

COLD_SOURCES = tuple(EXECUTOR + name for name in (
    'stage_cold_navigation.py', 'entry.mjs', 'executor.py', 'guardian.py', 'validate.py',
)) + ('scripts/lab/persistent_workflow_browser.mjs', 'scripts/lab/snapshot_recovery_browser.mjs',
     'scripts/lab/m3_fm_cold_navigation.mjs')
COLD_STAGED = tuple(Path(name).name for name in COLD_SOURCES[1:]) + GENERATED


def require(condition):
    if not condition:
        raise ValueError('M3 executor review failed')


def current_section(text, heading, merge):
    lines = text.splitlines()
    require(lines.count(heading) == 1 and re.fullmatch('[0-9a-f]{40}', merge))
    body = []
    for line in lines[lines.index(heading) + 1:]:
        if line.startswith('#'):
            break
        body.append(line)
    prose = ' '.join(line.lstrip(' >\t') for line in body)
    require(not re.search(r'publication\s+hold', prose, re.IGNORECASE))
    # A historical citation outside this section cannot authorize staging.
    references = re.findall(r'(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])', '\n'.join(body))
    require(references == [merge] * (2 if heading == '### Current executor pins' else 1))
    return body


def published(text, merge):
    body = current_section(text, '### Current executor pins', merge)
    require(any(line.startswith("`" + merge + "`. ") for line in body))
    require([line for line in body if line.strip().startswith('merge=')] == ['merge=' + merge])
    rows = [line for line in body if line.lstrip().startswith('|')]
    pins = {}
    for header, names in [('File', SOURCES), ('Generated file', GENERATED)]:
        require(rows[:2] == ['| ' + header + ' | SHA-256 |', '| --- | --- |'])
        rows = rows[2:]
        for name in names:
            require(rows)
            match = re.fullmatch(r'\| `' + re.escape(name) + r'` \| `([0-9a-f]{64})` \|', rows.pop(0))
            require(match)
            pins[name] = match[1]
    require(not rows)
    return pins


def cold_published(text, merge):
    body = current_section(text, '## Reviewed cold package', merge)
    citations = [line for line in body if line.startswith('Use PR ')]
    require(len(citations) == 1 and re.fullmatch(
        r'Use PR #[1-9][0-9]* merge `' + merge + r'`\.', citations[0]))
    rows = [line for line in body if line.lstrip().startswith('|')]
    require(rows[:2] == ['| File | Source SHA-256 | Staged SHA-256 |', '| --- | --- | --- |'])
    require(len(rows) == 2 + len(COLD_SOURCES) + len(GENERATED))
    source, staged = {}, {}
    for path, row in zip(COLD_SOURCES + GENERATED, rows[2:]):
        name = Path(path).name
        cells = row.split(' | ')
        require(len(cells) == 3 and cells[0] == '| `' + name + '`' and cells[2].endswith(' |'))
        for key, cell, pins, expected in (
                (path, cells[1], source, COLD_SOURCES),
                (name, cells[2][:-2], staged, COLD_STAGED)):
            if key in expected:
                require(re.fullmatch(r'`[0-9a-f]{64}`', cell))
                pins[key] = cell[1:-1]
            else:
                require(cell == '—')
    # Only the entry point, executor and validator are rewritten.
    for path in COLD_SOURCES[1:]:
        name = Path(path).name
        if name not in ('entry.mjs', 'executor.py', 'validate.py'):
            require(source[path] == staged[name])
    return source, staged


def digest(path, mode=None):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 262144)
    if mode is not None:
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_stage(stage_dir, pins, *, cold=False):
    inventory = COLD_STAGED if cold else STAGED
    require(stage_dir == stage_dir.resolve(strict=True))
    info = stage_dir.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700)
    require(set(pins) == set(inventory) == {path.name for path in stage_dir.iterdir()})
    for name in inventory:
        require(digest(stage_dir / name, 0o700 if name == 'executor.py' else 0o600) == pins[name])


def check_source(merge, *, cold=False):
    if cold:
        text = (ROOT / 'docs/runbooks/m3-cold-navigation.md').read_text(encoding='utf-8')
        pins, staged = cold_published(text, merge)
        sources = COLD_SOURCES
    else:
        text = (ROOT / 'docs/runbooks/m3-loopback-origin.md').read_text(encoding='utf-8')
        pins = published(text, merge)
        staged = {Path(name).name: pin for name, pin in pins.items() if Path(name).name in STAGED}
        sources = SOURCES

    # A partial clone may fetch even for cat-file. Deny transports as
    # well, including on Git versions without GIT_NO_LAZY_FETCH.
    env = dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='')
    for key in ('GIT_DIR', 'GIT_COMMON_DIR', 'GIT_WORK_TREE', 'GIT_OBJECT_DIRECTORY',
                'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_SHALLOW_FILE', 'GIT_GRAFT_FILE'):
        env.pop(key, None)

    def git(*args):
        return subprocess.check_output(['git', '--no-replace-objects', *args], cwd=ROOT,
                                       stderr=subprocess.DEVNULL, timeout=15, env=env)

    git('merge-base', '--is-ancestor', merge, 'HEAD')
    # Read raw headers without invoking a configured signature verifier.
    header, separator, _ = git('cat-file', 'commit', merge).partition(b'\n\n')
    parents = [line for line in header.split(b'\n') if line.startswith(b'parent ')]
    require(separator and len(parents) == 2 and
            all(re.fullmatch(rb'parent [0-9a-f]{40}', line) for line in parents))
    for name in sources:
        require(digest(ROOT / name) == pins[name])
        require(hashlib.sha256(git('cat-file', 'blob', merge + ':' + name)).hexdigest() == pins[name])
    return staged


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--merge', required=True)
    parser.add_argument('--stage', type=Path)
    parser.add_argument('--cold', action='store_true', help='review the separate BRW-27 package')
    args = parser.parse_args()
    try:
        pins = check_source(args.merge, cold=args.cold)
        if args.stage is not None:
            check_stage(args.stage, pins, cold=args.cold)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        sys.exit('M3 executor review failed. Check source history, pins and fresh package.')
    print('M3 source and fresh package match.' if args.stage else 'M3 source matches.')


if __name__ == '__main__':
    main()

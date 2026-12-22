"""Compare the M3 browser executor with its reviewed source and published pins.

Use a clean checkout with local Git history. Check the source before running
stage.py, then check the fresh package before validation or configuration.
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


def require(condition):
    if not condition:
        raise ValueError('M3 executor review failed')


def published(text, merge):
    heading = '### Current executor pins'
    lines = text.splitlines()
    require(lines.count(heading) == 1 and re.fullmatch('[0-9a-f]{40}', merge))
    body = []
    for line in lines[lines.index(heading) + 1:]:
        if line.startswith('#'):
            break
        body.append(line)
    require(any(line.startswith('`' + merge + '`. ') for line in body))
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


def digest(path, mode=None):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 262144)
    if mode is not None:
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_stage(stage_dir, pins):
    require(stage_dir == stage_dir.resolve(strict=True))
    info = stage_dir.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700)
    require(set(pins) == set(STAGED) == {path.name for path in stage_dir.iterdir()})
    for name in STAGED:
        require(digest(stage_dir / name, 0o700 if name == 'executor.py' else 0o600) == pins[name])


def check_source(merge):
    pins = published((ROOT / 'docs/runbooks/m3-loopback-origin.md').read_text(encoding='utf-8'), merge)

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
    for name in SOURCES:
        require(digest(ROOT / name) == pins[name])
        require(hashlib.sha256(git('cat-file', 'blob', merge + ':' + name)).hexdigest() == pins[name])
    return {Path(name).name: pin for name, pin in pins.items() if Path(name).name in STAGED}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--merge', required=True)
    parser.add_argument('--stage', type=Path)
    args = parser.parse_args()
    try:
        pins = check_source(args.merge)
        if args.stage is not None:
            check_stage(args.stage, pins)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        sys.exit('M3 executor review failed. Check source history, pins and fresh package.')
    print('M3 source and fresh package match.' if args.stage else 'M3 source matches.')


if __name__ == '__main__':
    main()

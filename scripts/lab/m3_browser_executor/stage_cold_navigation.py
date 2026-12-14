#!/usr/bin/env python3
"""Build a separate offline BRW-27 package. Never modify W1 or create live config."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat

HERE = Path(__file__).resolve().parent
COLD = 'm3_fm_cold_navigation.mjs'
BASE = 'persistent_workflow_browser.mjs'
SNAPSHOT = 'snapshot_recovery_browser.mjs'
MODULES = (BASE, SNAPSHOT, COLD)
# Build inputs only. Installed runs require a separate post-merge pin review.
SOURCES = {
    'entry.mjs': '4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9',
    'executor.py': '88d9aa3e6bb465fef1f1d05905a42dcc12e1d556a351819d578dcb52088bcdf3',
    'guardian.py': '77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27',
    'validate.py': 'bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a',
    BASE: '5704e972a6fc96500f4c4270e6a2cdb88a6b5cf553bb4901b6e20ec12a3dca7b',
    SNAPSHOT: 'f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab',
    COLD: '270c806af179557e5d0c7f7c0634d4ce934158d3aaf580836d5fe734791f7e1a',
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def package():
    files = {}
    for name, pin in SOURCES.items():
        path = (HERE.parent if name in MODULES else HERE) / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 262144:
            raise ValueError('regular source required')
        raw = path.read_bytes()
        if digest(raw) != pin:
            raise ValueError('source changed: ' + name)
        files[name] = raw

    # Extend the exact pin set and read-only mounts, including the validator's
    # fixture copies and reported pins. The guardian has no module list.
    for name, count in [('executor.py', 2), ('validate.py', 3)]:
        needle = repr(SNAPSHOT).encode()
        if files[name].count(needle) != count:
            raise ValueError('unexpected module lists')
        files[name] = files[name].replace(needle, needle + b',' + repr(COLD).encode())
    entry = files['entry.mjs']
    needle = b'const adapter=new BrowserAdapter();'
    if entry.count(needle) != 1:
        raise ValueError('unexpected adapter construction')
    files['entry.mjs'] = entry.replace(needle, (
        f"const {{ColdNavigationAdapter}}=await import(pathToFileURL('/executor/{COLD}'));\n"
        " const adapter=new ColdNavigationAdapter();"
    ).encode())
    return files


def stage(output):
    if not output.is_absolute() or output != output.resolve() or os.path.lexists(output):
        raise ValueError('new canonical absolute directory required')
    parent = output.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
        raise ValueError('protected owner-only parent required')
    files = package()
    pins = {name: digest(raw) for name, raw in files.items()}
    template = dict(version=1, origin='https://127.0.0.1:18443', port=18443,
                    ca_file='/ABS/PRIVATE/ca/server-ca.pem',
                    profiles=['/ABS/PRIVATE/operator-profile', '/ABS/PRIVATE/viewer-profile', '/ABS/PRIVATE/foreign-profile'],
                    work_dir='/ABS/PRIVATE/new-cold-navigation-run',
                    pins={name: pins[name] for name in ('entry.mjs', 'guardian.py', *MODULES)})
    files['config.template.json'] = (json.dumps(template, indent=2) + '\n').encode()
    manifest = dict(version=1, case='BRW-27', sources=SOURCES, files=pins,
                    template_sha256=digest(files['config.template.json']), live_config_created=False)
    files['staging-manifest.json'] = (json.dumps(manifest, indent=2) + '\n').encode()
    output.mkdir(mode=0o700)
    for name, raw in files.items():
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700 if name == 'executor.py' else 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    return digest(files['staging-manifest.json'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(dict(manifest_sha256=stage(args.output), live_config_created=False)))

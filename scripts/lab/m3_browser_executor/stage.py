#!/usr/bin/env python3
"""Stage the Mac UID501/Colima executor; never create a live configuration."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat

HERE = Path(__file__).resolve().parent
ADAPTER_PINS = {
    'persistent_workflow_browser.mjs': 'e6c1c60da590ebf7fdac3f4e4d6fdbfe4a759d8fc077669fe6cca48241a428ac',
    'snapshot_recovery_browser.mjs': '3d51bd4905bc5d7e17cc0806ed2fdd8d959f5f4a02d513f55adb1b90df828441',
}
FILES = ('executor.py', 'guardian.py', 'entry.mjs', 'validate.py', 'README.md')

def read_source(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 262144:
        raise ValueError('source file rejected')
    return path.read_bytes()

def stage(output):
    if not output.is_absolute() or output != output.resolve() or os.path.lexists(output):
        raise ValueError('new canonical absolute output directory required')
    parent = output.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
        raise ValueError('protected owner-only parent required')
    values = {name: read_source(HERE / name) for name in FILES}
    for name, pin in ADAPTER_PINS.items():
        raw = read_source(HERE.parent / name)
        if hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError('reviewed adapter source changed; review and update pins explicitly')
        values[name] = raw
    # Validate every source before creating any output. No config.json is emitted.
    output.mkdir(mode=0o700)
    for name, raw in values.items():
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700 if name == 'executor.py' else 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    pins = {name: hashlib.sha256(raw).hexdigest() for name, raw in values.items()}
    template = dict(version=1, origin='https://127.0.0.1:18443', port=18443,
                    ca_file='/ABS/PRIVATE/ca/server-ca.pem',
                    profiles=['/ABS/PRIVATE/operator-profile', '/ABS/PRIVATE/viewer-profile', '/ABS/PRIVATE/foreign-profile'],
                    work_dir='/ABS/PRIVATE/new-workflow-run',
                    pins={name: pins[name] for name in ('entry.mjs', 'guardian.py', *ADAPTER_PINS)})
    # Provenance is the files' SHA256 values, which the runbook pins together with
    # the merge commit. A source commit written into this file can never name the
    # commit that contains it, so none is recorded here.
    for name, value in [('config.template.json', template), ('staging-manifest.json', dict(version=1, files=pins, live_config_created=False))]:
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, indent=2)
            stream.write('\n')
    return pins

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    pins = stage(args.output)
    print(json.dumps(dict(staged=True, live_config_created=False, executor_sha256=pins['executor.py'])))

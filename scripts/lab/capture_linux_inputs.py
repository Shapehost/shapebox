#!/usr/bin/env python3
"""Emit a deterministic view of one verified Linux candidate's build-inputs.sha256."""
import argparse
import json
from pathlib import Path
import re
import sys

# Use the trusted checkout's parser even with python -I. Never import from the candidate.
if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_desktop as desktop


def capture(root, sums_sha256):
    desktop.require(root.resolve(strict=True) == root.absolute() and root.is_dir(),
                    'expected a real candidate directory')
    desktop.require(re.fullmatch(desktop.HEX, sums_sha256), 'expected lowercase SHA-256')
    desktop.verify(root / 'SHA256SUMS', sums_sha256)
    checks = desktop.sums(root / 'SHA256SUMS')
    desktop.require('build-inputs.sha256' in checks, 'missing build-inputs checksum')
    desktop.verify(root / 'build-inputs.sha256', checks['build-inputs.sha256'])
    inputs = desktop.sums(root / 'build-inputs.sha256')
    # Both builders record these inputs. Keep any additional rows (cache,
    # network or preview inputs) in their original positions as data.
    desktop.require(desktop.LOCAL | {desktop.MK, desktop.CA} <= inputs.keys()
                    and desktop.KEYRINGS.intersection(inputs), 'incomplete build inputs')
    desktop.require(all(checks.get(name) == inputs[name] for name in desktop.LOCAL - {'mke2fs.conf'})
                    and all(inputs[name] == checks[name] for name in inputs.keys() & checks.keys()),
                    'inconsistent build inputs')
    for name in sorted(desktop.FORMATTER):
        desktop.verify(root / name, inputs[name])
    # Each tuple contains the exact text before and after the trailing
    # address, including indentation and line ending. Never rewrite a digest
    # in the raw checksum list or represent this view as a checksum file.
    layout = desktop.libraries(root)
    return {
        'version': 1,
        'build_inputs': [[name, {'loader_layout': layout} if name == 'mke2fs-ldd.txt' else digest]
                         for name, digest in inputs.items()],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--sums-sha256', required=True, help='independently retained SHA256SUMS digest')
    args = parser.parse_args()
    try:
        record = capture(args.candidate, args.sums_sha256)
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError) as error:
        parser.error(str(error))
    print(json.dumps(record, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()

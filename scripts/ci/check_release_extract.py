#!/usr/bin/env python3
"""Check the CI tree and both receipts after the companion verifies and extracts."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lab'))
import release_source_buildinfo  # noqa: E402
from release_n_extract import Refused, build, check_tree, require  # noqa: E402


def compare_source(raw, tree, go, module_cache, archive):
    # Both authenticated receipts already matched these exact bytes.
    return release_source_buildinfo.compare(
        raw, hashlib.sha256(raw).hexdigest(), tree, go,
        module_cache=module_cache, archive=archive)


def check(args):
    raw = args.manifest.read_bytes()
    manifest = json.loads(raw.decode('utf-8'))
    # Format 4 carries ASCII values and uses compact JSON with one final LF.
    # Re-encoding also rejects duplicate fields before using any path.
    require(raw == (json.dumps(manifest, separators=(',', ':'), allow_nan=False) + '\n').encode(),
            'unexpected manifest encoding')
    require(isinstance(manifest, dict) and type(manifest.get('format')) is int
            and manifest['format'] == build.MANIFEST_FORMAT and manifest.get('product') == build.PRODUCT
            and manifest.get('version') == args.version and build.REV_RE.fullmatch(args.commit)
            and manifest.get('source_commit') == args.commit
            and (manifest.get('os'), manifest.get('arch')) == ('linux', 'amd64'),
            'unexpected CI release identity')
    # The CI builder omits compat.json. Both CLI receipts must embed exactly
    # the signed manifest bytes, excluding its standalone terminating LF.
    for operation, path in (('verify', args.verify), ('extract', args.extract)):
        expected = b'{"operation":"' + operation.encode() + b'","manifest":' + raw[:-1] + b'}\n'
        require(path.read_bytes() == expected, operation + ' receipt mismatch')
    files = manifest.get('files')
    require(isinstance(files, list) and len(files) == 17, 'unexpected CI file count')
    for item in files:
        require(isinstance(item, dict) and type(item.get('size')) is int and item['size'] > 0
                and item.get('mode') == (0o755 if item.get('path') in build.BINARIES else 0o644),
                'unexpected CI file size or mode')
    check_tree(args.tree, manifest)
    comparison = compare_source(raw, args.tree, args.go, args.module_cache, args.archive)
    return {'verified_files': len(files), 'verified_receipts': ['verify', 'extract'],
            'source_comparison': comparison}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('manifest', 'verify', 'extract', 'tree', 'go', 'module-cache', 'archive'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--commit', required=True)
    try:
        result = check(parser.parse_args(argv))
    except Refused as exc:
        print('CI extraction check failed:', exc, file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError, RecursionError):
        print('CI extraction check failed during input or source verification', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

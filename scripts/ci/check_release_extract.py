#!/usr/bin/env python3
"""Check the CI tree and the archive, extraction and metadata receipts."""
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
    # The companion receipts already matched this manifest.
    return release_source_buildinfo.compare(
        raw, hashlib.sha256(raw).hexdigest(), tree, go,
        module_cache=module_cache, archive=archive, browser=True, packaging=True)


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
    # Reconstruct the expected CI record independently of the archive and
    # receipts. The digest includes the standalone record's final LF.
    record = dict(version=2, release='v0.0.0-ci', source_commit=args.commit,
                  cp_min_schema_version=110, node_rollback_floor='v0.0.0-ci',
                  security_epoch=0, helper_start_writes_state=True,
                  preflight_digest_version=2, snapshot_format='ci-fixture', transition_from=[])
    require(args.version == record['release'], 'unexpected CI declaration version')
    data = (json.dumps(record, separators=(',', ':')) + '\n').encode()
    compat = dict(sha256=hashlib.sha256(data).hexdigest(), record=record)
    for operation, path in (('verify', args.verify), ('extract', args.extract)):
        receipt = dict(operation=operation, manifest=manifest, compat=compat)
        expected = (json.dumps(receipt, separators=(',', ':')) + '\n').encode()
        require(path.read_bytes() == expected, operation + ' receipt mismatch')
    files = manifest.get('files')
    require(isinstance(files, list) and len(files) == 18, 'unexpected CI file count')
    for item in files:
        require(isinstance(item, dict) and type(item.get('size')) is int and item['size'] > 0
                and item.get('mode') == (0o755 if item.get('path') in build.BINARIES else 0o644),
                'unexpected CI file size or mode')
    check_tree(args.tree, manifest, require_compat=True)
    require((args.tree / 'share/shapebox/compat.json').read_bytes() == data,
            'unexpected CI compatibility record')
    signature = args.signature.read_bytes()
    require(len(signature) == 64 and build.SHA_RE.fullmatch(manifest['key_id']),
            'unexpected signature size or key ID')
    # The metadata receipt follows manifest order but must omit executables,
    # service files and all claims about verification of the full archive.
    names = {'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES', 'share/shapebox/compat.json'}
    metadata = [item for item in files if item['path'] in names or item['path'].startswith('sbom/')]
    require(len(metadata) == 9, 'unexpected metadata inventory')
    receipt = dict(operation='verify-metadata', archive_verified=False, format=manifest['format'],
                   product=manifest['product'], version=args.version, os='linux', arch='amd64',
                   source_commit=args.commit, key_id=manifest['key_id'],
                   manifest_sha256=hashlib.sha256(raw).hexdigest(),
                   signature_sha256=hashlib.sha256(signature).hexdigest(),
                   security_epoch=record['security_epoch'], files=metadata)
    expected = (json.dumps(receipt, separators=(',', ':')) + '\n').encode()
    require(args.metadata_receipt.read_bytes() == expected, 'metadata receipt mismatch')
    comparison = compare_source(raw, args.tree, args.go, args.module_cache, args.archive)
    return {'verified_files': len(files), 'verified_receipts': ['verify', 'extract', 'verify-metadata'],
            'source_comparison': comparison}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('manifest', 'signature', 'verify', 'extract', 'metadata-receipt', 'tree',
                 'go', 'module-cache', 'archive'):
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

"""Compare verified format 4 release files with anonymous GitHub downloads.

Run after operator verification and extraction. Supports main ancestry only.
No signing, installation, repository updates or release approval.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_source_buildinfo import check_manifest_programs
from release_source_manifest import check_manifest, git, read_manifest, regular_blob
from release_source_go import check_go_notices
from release_source_notices import PUBLIC_PATHS, _document, check_notices
from release_source_packaging import check_packaging
from release_source_vendor import check_vendor

REPO = 'Shapehost/shapebox'
REF = 'refs/heads/main'
LIMIT = 1024 * 1024


def fetch(host, path):
    # Direct HTTPS only. No cookie, environment proxy, credentials or redirects.
    conn = http.client.HTTPSConnection(host, timeout=30)
    try:
        conn.request('GET', path, headers={'User-Agent': 'shapebox-source-check'})
        with conn.getresponse() as response:
            if response.status != 200:
                raise ValueError('download failed')
            data = response.read(LIMIT + 1)
            if not data or len(data) > LIMIT:
                raise ValueError('invalid download length')
            return data
    finally:
        conn.close()


def compare_public(commit, modules, packaging):
    """Compare the reviewed inputs with anonymous downloads at the same commit."""
    ref = _document(fetch('api.github.com', '/repos/' + REPO + '/git/ref/heads/main'))
    if ref.get('ref') != REF or not isinstance(ref.get('object'), dict):
        raise ValueError('unexpected public reference')
    target = ref['object']
    tip = target.get('sha')
    if target.get('type') != 'commit' or not isinstance(tip, str) or not re.fullmatch('[a-f0-9]{40}', tip):
        raise ValueError('unexpected public commit')
    git('merge-base', '--is-ancestor', commit, tip)
    public = {}
    for path in (*modules, *PUBLIC_PATHS):
        data = fetch('raw.githubusercontent.com', '/' + REPO + '/' + commit + '/' + path)
        expected = modules[path] if path in modules else regular_blob(commit, path, LIMIT)
        if data != expected:
            raise ValueError('public source differs')
        if path not in modules:
            public[path] = data
    for path, digest in packaging.items():
        data = fetch('raw.githubusercontent.com', '/' + REPO + '/' + commit + '/' + path)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('public packaging differs from release')
    return tip, public


def compare(manifest, pin, extracted):
    commit, files = check_manifest(manifest, pin, extracted)
    entries = check_manifest_programs(manifest, files)
    packaging = check_packaging(commit, entries)
    modules = {path: regular_blob(commit, path, LIMIT) for path in ('go.mod', 'go.sum')}
    go_checks = check_go_notices(commit, files, modules['go.sum'])
    tip, public = compare_public(commit, modules, packaging)
    if any(public[name] != files[name] for name in ('LICENSE', 'NOTICE')):
        raise ValueError('release differs from public source')
    checks = check_notices(commit, public, files['THIRD_PARTY_NOTICES'], files['sbom/control-plane.spdx.json'])
    vendor_payloads = check_vendor(commit, public, files['sbom/control-plane.spdx.json'])
    return dict(checked_utc=datetime.now(timezone.utc).isoformat(), public_ref=REF, public_tip=tip,
                source_commit=commit, source_url='https://github.com/' + REPO + '/commit/' + commit,
                manifest_sha256=pin, review_required=True, notice_checks=checks, go_checks=go_checks,
                vendor_payloads=vendor_payloads,
                public_sha256=packaging | {k: hashlib.sha256(v).hexdigest() for k, v in (modules | public).items()})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--manifest-sha256', required=True, help='independently authenticated digest')
    parser.add_argument('--extracted', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        manifest = read_manifest(args.manifest)
        result = compare(manifest, args.manifest_sha256, args.extracted)
    except (ValueError, OSError, http.client.HTTPException, subprocess.SubprocessError, RecursionError):
        print('Source comparison failed. Check verified inputs, local Git history and public availability.',
              file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

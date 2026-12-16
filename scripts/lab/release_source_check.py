"""Compare verified format 4 release files with anonymous GitHub downloads.

Run after operator verification and extraction. Supports main ancestry only.
No signing, installation, repository updates or release approval.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
import stat
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_source_manifest import check_manifest
from release_source_go import check_go_notices
from release_source_notices import PUBLIC_PATHS, check_notices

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


def git(*args):
    return subprocess.run(['git', '--no-replace-objects', *args], check=True,
                          timeout=30, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=dict(os.environ, GIT_NO_LAZY_FETCH='1')).stdout


def compare(manifest, pin, extracted):
    commit, files = check_manifest(manifest, pin, extracted)
    go_checks = check_go_notices(commit, files, git('cat-file', 'blob', commit + ':go.sum'))
    ref = json.loads(fetch('api.github.com', '/repos/' + REPO + '/git/ref/heads/main'))
    if not isinstance(ref, dict) or ref.get('ref') != REF or not isinstance(ref.get('object'), dict):
        raise ValueError('unexpected public reference')
    target = ref['object']
    tip = target.get('sha')
    if target.get('type') != 'commit' or not isinstance(tip, str) or not re.fullmatch('[a-f0-9]{40}', tip):
        raise ValueError('unexpected public commit')
    git('merge-base', '--is-ancestor', commit, tip)
    public = {}
    for path in PUBLIC_PATHS:
        data = fetch('raw.githubusercontent.com', '/' + REPO + '/' + commit + '/' + path)
        if data != git('cat-file', 'blob', commit + ':' + path):
            raise ValueError('public source differs')
        public[path] = data
    if any(public[name] != files[name] for name in ('LICENSE', 'NOTICE')):
        raise ValueError('release differs from public source')
    checks = check_notices(commit, public, files['THIRD_PARTY_NOTICES'], files['sbom/control-plane.spdx.json'])
    return dict(checked_utc=datetime.now(timezone.utc).isoformat(), public_ref=REF, public_tip=tip,
                source_commit=commit, source_url='https://github.com/' + REPO + '/commit/' + commit,
                manifest_sha256=pin, review_required=True, notice_checks=checks, go_checks=go_checks,
                public_sha256={k: hashlib.sha256(v).hexdigest() for k, v in public.items()})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--manifest-sha256', required=True, help='independently authenticated digest')
    parser.add_argument('--extracted', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        fd = os.open(args.manifest, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError('expected manifest file')
            manifest = f.read((64 << 10) + 1)
        result = compare(manifest, args.manifest_sha256, args.extracted)
    except (ValueError, OSError, http.client.HTTPException, subprocess.SubprocessError, RecursionError):
        print('Source comparison failed. Check verified inputs, local Git history and public availability.',
              file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

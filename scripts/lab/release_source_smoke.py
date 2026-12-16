"""Unsigned local test helper for TestOfflineBinarySettings. No release authentication."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_source_buildinfo import modules
from release_source_go import check_go_notices
from release_source_licences import check_texts
from release_source_manifest import BINARIES, git
from release_source_notices import PUBLIC_PATHS, _document, _index, check_notices


def compare(commit, stage, binaries):
    if git('rev-parse', 'HEAD').decode().strip() != commit:
        raise ValueError('source changed')
    source = {path: git('cat-file', 'blob', commit + ':' + path) for path in PUBLIC_PATHS}
    for path in ('LICENSE', 'NOTICE'):
        if (stage / path).read_bytes() != source[path]:
            raise ValueError('project file differs from source')
    notices = (stage / 'THIRD_PARTY_NOTICES').read_bytes()
    files = {'THIRD_PARTY_NOTICES': notices}
    embedded = {}

    def go(*args):
        return subprocess.run(['go', *args], check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=30).stdout

    for binary in BINARIES:
        name = 'sbom/' + binary + '.spdx.json'
        files[name] = (stage / name).read_bytes()
        doc = _document(files[name])
        root = _index(doc.get('packages'), 'name').get('bin/' + binary, {})
        program = binaries / binary
        digest = hashlib.sha256(program.read_bytes()).hexdigest()
        if (root.get('checksums') != [{'algorithm': 'SHA256', 'checksumValue': digest}]
                or root.get('versionInfo') != 'v0.0.0-offline'
                or root.get('licenseDeclared') != 'Apache-2.0'
                or root.get('licenseConcluded') != 'NOASSERTION'):
            raise ValueError('unexpected program identity or licence')
        embedded[binary] = modules(binary, _document(go('version', '-m', '-json', str(program))))

    browser = check_notices(commit, source, notices, files['sbom/control-plane.spdx.json'])
    checks = check_go_notices(commit, files, git('cat-file', 'blob', commit + ':go.sum'), embedded=embedded)
    paths = _document(go('env', '-json', 'GOMODCACHE', 'GOROOT'))
    texts = check_texts(notices, embedded, Path(paths['GOMODCACHE']), Path(paths['GOROOT']) / 'bin/go')
    return dict(unsigned=True, source_commit=commit, browser_licences=browser['browser_licences'],
                go_checks=checks, notice_text=texts)


if __name__ == '__main__':
    print(json.dumps(compare(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])), sort_keys=True))

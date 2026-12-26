"""Offline cross-check of embedded Go build information against verified release metadata."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_source_archive import inspect_archive
from release_source_go import check_go_notices
from release_source_licences import check_texts
from release_source_manifest import BINARIES, _read, check_manifest, git, read_manifest
from release_source_notices import MODULE, TOOLCHAIN, _document, _index
from release_source_packaging import check_packaging
from release_source_vendor import check_local_browser


def modules(binary, info):
    main = info.get('Main')
    deps = info.get('Deps')
    if (info.get('GoVersion') != TOOLCHAIN or info.get('Path') != MODULE + '/cmd/' + binary
            or not isinstance(main, dict) or main.get('Path') != MODULE or 'Replace' in main
            or not isinstance(deps, list)):
        raise ValueError('unexpected build identity')
    settings = _index(info.get('Settings'), 'Key')
    if any(key == 'vcs' or key.startswith('vcs.') for key in settings):
        raise ValueError('unexpected version control stamp')
    for key, value in {'GOOS': 'linux', 'GOARCH': 'amd64', 'CGO_ENABLED': '0', '-trimpath': 'true'}.items():
        if settings.get(key, {}).get('Value') != value:
            raise ValueError('unexpected build setting')
    result = {}
    for dep in deps:
        if not isinstance(dep, dict):
            raise ValueError('invalid embedded dependency')
        # Match the effective module of a versioned replacement, like the builder.
        effective = dep.get('Replace', dep)
        if not isinstance(effective, dict) or 'Replace' in effective:
            raise ValueError('invalid module replacement')
        path, version, digest = (effective.get(key) for key in ('Path', 'Version', 'Sum'))
        if (not all(isinstance(s, str) and s for s in (path, version, digest))
                or (path, version) in result):
            raise ValueError('missing or duplicate embedded module')
        result[path, version] = digest
    return result


def check_program(binary, raw, version, size, digest):
    """Match the producer's binary package to independently supplied file metadata."""
    root = _index(_document(raw).get('packages'), 'name').get('bin/' + binary, {})
    comment = (f"Shipped binary, {size} bytes. The project's own source is licensed Apache-2.0 "
               "(LICENSE and NOTICE at the archive root); the components below keep their own licences.")
    if (root.get('checksums') != [{'algorithm': 'SHA256', 'checksumValue': digest}]
            or root.get('versionInfo') != version
            or root.get('downloadLocation') != 'NOASSERTION'
            or root.get('copyrightText') != 'NOASSERTION'
            or root.get('filesAnalyzed') is not False
            or 'externalRefs' in root
            or root.get('licenseDeclared') != 'Apache-2.0'
            or root.get('licenseConcluded') != 'NOASSERTION'
            or root.get('comment') != comment):
        raise ValueError('unexpected program identity, size or licence')


@contextmanager
def _go_inspector(extracted, go):
    if not go.is_absolute() or go.name != 'go' or extracted.resolve() in go.resolve().parents:
        raise ValueError('supply a trusted absolute Go path outside the extraction')
    env = dict(GOTOOLCHAIN='local', GOENV='off', GOWORK='off', GOPROXY='off', GOSUMDB='off')
    with tempfile.TemporaryDirectory() as work:
        def version(*args):
            return subprocess.run([str(go), 'version', *args], cwd=work, env=env, timeout=30,
                                  check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout

        if not version().startswith(b'go version go1.27.3 '):
            raise ValueError('wrong Go toolchain')

        def inspect(binary, path):
            return modules(binary, _document(version('-m', '-json', str(path))))

        yield work, inspect


def inspect_binaries(extracted, entries, go):
    with _go_inspector(extracted, go) as (work, inspect):
        flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
        root = os.open(extracted, flags)
        try:
            directory = os.open('bin', flags, dir_fd=root)
        finally:
            os.close(root)
        result = {}
        try:
            for binary in BINARIES:
                entry = entries['bin/' + binary]
                if entry['mode'] != 0o755 or entry['size'] < 1:
                    raise ValueError('invalid binary manifest entry')
                # Give the trusted tool exactly the bytes checked against the
                # authenticated manifest, one private non-executable copy at a time.
                with tempfile.NamedTemporaryFile(dir=work) as copy:
                    copy.write(_read(directory, binary, entry, mode=0o755))
                    copy.flush()
                    result[binary] = inspect(binary, copy.name)
        finally:
            os.close(directory)
        return result


def check_manifest_programs(manifest, files):
    """Match the five SPDX programs to a manifest already checked against a trusted digest."""
    record = json.loads(manifest)
    entries = {row['path']: row for row in record['files']}
    for binary in BINARIES:
        entry = entries['bin/' + binary]
        if entry['mode'] != 0o755 or entry['size'] < 1:
            raise ValueError('invalid binary manifest entry')
        check_program(binary, files['sbom/' + binary + '.spdx.json'], record['version'],
                      entry['size'], entry['sha256'])
    return entries


def compare(manifest, pin, extracted, go, module_cache=None, archive=None, *, browser=False, packaging=False):
    commit, files = check_manifest(manifest, pin, extracted)
    entries = check_manifest_programs(manifest, files)
    if archive is None:
        embedded = inspect_binaries(extracted, entries, go)
        binary_input = dict(mode="extracted")
    else:
        record = json.loads(manifest)
        with _go_inspector(extracted, go) as (_, inspect):
            embedded = inspect_archive(archive, record, inspect)
        binary_input = dict(mode="archive", sha256=record['archive']['sha256'],
                            size=record['archive']['size'], entries=len(record['files']))
    sums = git('cat-file', 'blob', commit + ':go.sum')
    checks = check_go_notices(commit, files, sums, embedded=embedded)
    if module_cache is not None:
        checks['notice_text'] = check_texts(files['THIRD_PARTY_NOTICES'], embedded, module_cache, go)
    result = dict(source_commit=commit, manifest_sha256=pin, go_checks=checks, binary_input=binary_input,
                  embedded_dependencies={name: len(deps) for name, deps in embedded.items()})
    if browser:
        result['browser_checks'] = check_local_browser(commit, files)
    if packaging:
        result["packaging_sha256"] = check_packaging(commit, entries)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--manifest-sha256', required=True, help='independently authenticated digest')
    parser.add_argument('--extracted', required=True, type=Path, help='verified metadata directory')
    parser.add_argument('--packaging', action='store_true', help='compare packaged units and account configuration with local Git')
    parser.add_argument('--browser', action='store_true', help='also compare browser licences and payloads with local Git')
    parser.add_argument('--archive', type=Path, help='read binary bytes from this release archive instead of bin/')
    parser.add_argument('--go', required=True, type=Path, help='trusted local Go 1.27.3 executable')
    parser.add_argument('--module-cache', type=Path, help='absolute GOMODCACHE for offline licence text checks')
    args = parser.parse_args(argv)
    try:
        manifest = read_manifest(args.manifest)
        result = compare(manifest, args.manifest_sha256, args.extracted, args.go, args.module_cache, args.archive,
                         browser=args.browser, packaging=args.packaging)
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError):
        print('Offline release source comparison failed.', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

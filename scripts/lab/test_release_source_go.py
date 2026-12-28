"""Offline cross-document checks for shipped Go components."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_source_go import check_go_notices  # noqa: E402

REV = 'a' * 40
H1 = 'h1:' + 'A' * 43 + '='
SUMS = f'example.org/dep v1.2.3 {H1}\nexample.org/dep v1.2.3/go.mod {H1}\n'.encode()
BINS = ['control-plane', 'control-plane-recovery', 'guest-agent', 'node-agent', 'shapebox']
RULE = b'=' * 78 + b'\n'
NOTICE = (RULE + b'COMPONENTS\n' + RULE
          + b'example.org/dep v1.2.3 [go-module] license: BSD-3-Clause; used by: node-agent, shapebox\n'
          + b'go go1.27.3 [go-stdlib] license: BSD-3-Clause; used by: ' + ', '.join(BINS).encode()
          + b'\n\n' + RULE + b'Applies to:\n  example.org/dep v1.2.3 (LICENSE)\n'
          + b'  go go1.27.3 (LICENSE)\nRecognized as: BSD-3-Clause\n' + RULE + b'shared text\n')


def creation(commit):
    return {'created': '1970-01-01T00:00:00Z', 'creators': ['Tool: shapebox-release-build'],
            'comment': ('Generated from the Go build info embedded in the binary and from vendored-library '
                        f'provenance files in the clean source checkout at {commit}. '
                        'The timestamp is a fixed epoch for reproducibility, not the build time. '
                        'Licenses are not legal conclusions.')}


def invalid_dependency_metadata(package):
    for field, values in [('filesAnalyzed', (None, True, 0, 'false')), ('copyrightText', (None, '', 'other'))]:
        yield field, 'absent', {k: v for k, v in package.items() if k != field}
        for value in values:
            yield field, value, dict(package, **{field: value})
    for value in (None, [], [dict(algorithm='SHA256', checksumValue='a' * 64)]):
        yield 'checksums', value, dict(package, checksums=value)


def purl(locator):
    return dict(referenceCategory='PACKAGE-MANAGER', referenceType='purl', referenceLocator=locator)


def inventory(name, *, with_dep=False):
    digest = 'c' * 64
    packages = [dict(name='bin/' + name, SPDXID='root', versionInfo='v1.0.0',
                     downloadLocation='NOASSERTION', copyrightText='NOASSERTION', filesAnalyzed=False,
                     checksums=[dict(algorithm='SHA256', checksumValue=digest)],
                     sourceInfo=f'Go main module github.com/shapehost/shapebox built from source commit {REV} with go1.27.3 (CGO disabled, trimpath).'),
                dict(name='go', versionInfo='go1.27.3', SPDXID='stdlib', downloadLocation='https://go.dev/dl/',
                     externalRefs=[purl('pkg:golang/stdlib@go1.27.3')])]
    if with_dep or name in ('node-agent', 'shapebox'):
        packages.append(dict(name='example.org/dep', versionInfo='v1.2.3', SPDXID='dep',
                             downloadLocation='NOASSERTION',
                             externalRefs=[purl('pkg:golang/example.org/dep@v1.2.3')],
                             sourceInfo=f'Go module hash {H1} (go.sum h1, verified against the module cache).'))
    for package in packages[1:]:
        package.update(copyrightText='NOASSERTION', filesAnalyzed=False,
                       licenseDeclared='NOASSERTION', licenseConcluded='NOASSERTION',
                       comment='License file(s) recognized by heuristic text match, not legal review: BSD-3-Clause.')
    edges = [dict(relationshipType='DESCRIBES', spdxElementId='SPDXRef-DOCUMENT', relatedSpdxElement='root')]
    edges.extend(dict(relationshipType='STATIC_LINK', spdxElementId='root', relatedSpdxElement=p['SPDXID'])
                 for p in packages[1:])
    return dict(creationInfo=creation(REV), dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT', spdxVersion='SPDX-2.3',
                name=f'shapebox-v1.0.0-linux-amd64-{name}',
                documentNamespace=f'https://spdx.invalid/shapebox/v1.0.0/{name}/{digest}',
                packages=packages, relationships=edges)


def program_documents():
    """Distinct synthetic manifest entries with matching producer-style SPDX packages."""
    entries, files = [], {}
    for number, binary in enumerate(BINS, 1):
        digest = str(number) * 64
        entries.append(dict(path='bin/' + binary, size=number, sha256=digest, mode=0o755))
        doc = inventory(binary)
        doc['documentNamespace'] = f'https://spdx.invalid/shapebox/v1.0.0/{binary}/{digest}'
        doc['packages'][0].update(
            checksums=[dict(algorithm='SHA256', checksumValue=digest)],
            licenseDeclared='Apache-2.0', licenseConcluded='NOASSERTION',
            comment=(f"Shipped binary, {number} bytes. The project's own source is licensed Apache-2.0 "
                     "(LICENSE and NOTICE at the archive root); the components below keep their own licences."))
        files['sbom/' + binary + '.spdx.json'] = json.dumps(doc).encode()
    return entries, files


class GoNotices(unittest.TestCase):
    def check(self, sums=SUMS, notices=NOTICE, **overrides):
        files = {'THIRD_PARTY_NOTICES': notices}
        for binary in BINS:
            name = 'sbom/' + binary + '.spdx.json'
            files[name] = json.dumps(overrides.get(binary, inventory(binary))).encode()
        return check_go_notices(REV, files, sums)

    def test_shared_licence_and_unused_sum(self):
        sums = SUMS + f'example.org/testonly v1.0.0 {H1}\n'.encode()
        self.assertEqual(self.check(sums=sums), {'binaries': 5, 'go_modules': 1})

    def test_spdx_producer_metadata(self):
        creator = 'Tool: shapebox-release-build'
        for binary in BINS:
            for field, invalid in [('dataLicense', (None, 'MIT')),
                                   ('created', (None, '2026-01-01T00:00:00Z', 0)),
                                   ('creators', (None, creator, [], ['Tool: other'], [creator, creator]))]:
                doc = inventory(binary)
                target = doc if field == 'dataLicense' else doc['creationInfo']
                del target[field]
                with self.subTest(binary=binary, field=field, case='absent'):
                    with self.assertRaisesRegex(ValueError, 'SPDX producer metadata'):
                        self.check(**{binary: doc})
                for value in invalid:
                    target[field] = value
                    with self.subTest(binary=binary, field=field, value=value):
                        with self.assertRaisesRegex(ValueError, 'SPDX producer metadata'):
                            self.check(**{binary: doc})

    def test_go_dependency_metadata(self):
        for binary in BINS:
            doc = inventory(binary)
            for i, package in enumerate(doc['packages'][1:], 1):
                for field, value, bad in invalid_dependency_metadata(package):
                    doc['packages'][i] = bad
                    with self.subTest(binary=binary, module=package['name'], field=field, value=value):
                        with self.assertRaisesRegex(ValueError, 'SPDX dependency metadata'):
                            self.check(**{binary: doc})
                doc['packages'][i] = package

    def test_go_download_location(self):
        for binary in BINS:
            doc = inventory(binary)
            for package in doc['packages'][1:]:
                original = package.pop('downloadLocation')
                with self.subTest(binary=binary, package=package['name'], case='absent'):
                    with self.assertRaisesRegex(ValueError, 'download location'):
                        self.check(**{binary: doc})
                package['downloadLocation'] = ('NOASSERTION' if package['name'] == 'go' else 'https://go.dev/dl/')
                with self.subTest(binary=binary, package=package['name'], case='swapped'):
                    with self.assertRaisesRegex(ValueError, 'download location'):
                        self.check(**{binary: doc})
                package['downloadLocation'] = original

    def test_exact_go_package_references(self):
        for binary in BINS:
            doc = inventory(binary)
            for package in doc['packages'][1:]:
                ref, = package.pop('externalRefs')
                with self.subTest(binary=binary, package=package['name'], case='missing'):
                    with self.assertRaisesRegex(ValueError, 'purl'):
                        self.check(**{binary: doc})
                other = ('pkg:golang/example.org/dep@v1.2.3' if package['name'] == 'go'
                         else 'pkg:golang/stdlib@go1.27.3')
                for bad in (None, [], [None], ref, [ref, ref], [ref, purl(other)], [purl(other)],
                            [dict(ref, referenceCategory='OTHER')], [dict(ref, referenceType='cpe23Type')],
                            [dict(ref, referenceComment='unexpected')], [purl(ref['referenceLocator'] + '0')]):
                    package['externalRefs'] = bad
                    with self.subTest(binary=binary, package=package['name'], refs=bad):
                        with self.assertRaisesRegex(ValueError, 'purl'):
                            self.check(**{binary: doc})
                package['externalRefs'] = [ref]

    def test_module_purl_lowercases_path_and_escapes_version(self):
        docs = {binary: inventory(binary, with_dep=True) for binary in BINS}
        locator = 'pkg:golang/example.org/mixed/dep@v2.0.0%2Bincompatible'
        for doc in docs.values():
            doc['packages'][2].update(name='example.org/Mixed/Dep', versionInfo='v2.0.0+incompatible',
                                      externalRefs=[purl(locator)])
        source = b'example.org/Mixed/Dep v2.0.0+incompatible'
        sums = SUMS.replace(b'example.org/dep v1.2.3', source)
        notices = NOTICE.replace(b'example.org/dep v1.2.3', source).replace(
            b'used by: node-agent, shapebox', b'used by: ' + ', '.join(BINS).encode())
        self.assertEqual(self.check(sums, notices, **docs), {'binaries': 5, 'go_modules': 1})
        for binary, doc in docs.items():
            for bad in (locator.replace('mixed/dep', 'Mixed/Dep'), locator.replace('%2B', '+'),
                        locator.replace('%2B', '%2b'), locator.replace('v2.0.0', 'v2.0.1')):
                doc['packages'][2]['externalRefs'] = [purl(bad)]
                with self.subTest(binary=binary, locator=bad), self.assertRaisesRegex(ValueError, 'purl'):
                    self.check(sums, notices, **docs)
            doc['packages'][2]['externalRefs'] = [purl(locator)]

    def test_source_sum_must_be_unambiguous_and_cover_module_bytes(self):
        for bad in (SUMS.splitlines()[1], SUMS + SUMS, SUMS.replace(b'h1:A', b'h1:B'),
                    SUMS.replace(b'v1.2.3', b'v2.0.0'), b'bad'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.check(sums=bad)

    def test_all_binary_sources_and_toolchains(self):
        for binary in BINS:
            for index, field, value in [(0, 'sourceInfo', 'another commit'), (0, 'name', 'bin/other'),
                                        (1, 'versionInfo', 'go1.2'), (1, 'SPDXID', 'root'),
                                        (1, 'comment', 'MIT'), (1, 'licenseDeclared', 'MIT')]:
                doc = inventory(binary)
                doc['packages'][index][field] = value
                with self.subTest(binary=binary, field=field), self.assertRaises(ValueError):
                    self.check(**{binary: doc})

    def test_contradictory_source_revisions(self):
        for binary in BINS:
            for field in ('missing', 'wrong checkout', 'second checkout', 'second source', 'wrong module'):
                doc = inventory(binary)
                if field == 'missing':
                    del doc['creationInfo']
                elif field == 'wrong checkout':
                    doc['creationInfo'] = creation('b' * 40)
                elif field == 'second checkout':
                    doc['creationInfo']['comment'] += creation('b' * 40)['comment']
                else:
                    root = doc['packages'][0]
                    source = root['sourceInfo']
                    if field == 'second source':
                        root['sourceInfo'] += ' ' + source.replace(REV, 'b' * 40)
                    else:
                        root['sourceInfo'] = source.replace('shapebox', 'other')
                with self.subTest(binary=binary, field=field), self.assertRaisesRegex(ValueError, 'SPDX source'):
                    self.check(**{binary: doc})

    def test_spdx_document_identity_matches_its_binary(self):
        for binary in BINS:
            doc = inventory(binary)
            ns = doc['documentNamespace']
            for field, value in [('name', doc['name'].replace('linux', 'other')),
                                 ('documentNamespace', None),
                                 ('documentNamespace', ns.replace('c' * 64, 'd' * 64)),
                                 ('documentNamespace', ns.replace('v1.0.0', 'v1.0.1')),
                                 ('documentNamespace', ns.replace('/' + binary + '/', '/other/'))]:
                with self.subTest(binary=binary, value=value), self.assertRaisesRegex(ValueError, 'SPDX document'):
                    self.check(**{binary: dict(doc, **{field: value})})
            root = doc['packages'][0]
            checksum, = root['checksums']
            for bad in (None, [], [None], [checksum, checksum], [dict(checksum, algorithm='SHA1')]):
                root['checksums'] = bad
                with self.subTest(binary=binary, bad=bad), self.assertRaises(ValueError):
                    self.check(**{binary: doc})

    def test_document_must_describe_only_its_binary(self):
        for binary in BINS:
            doc = inventory(binary)
            forward, *links = doc['relationships']
            inverse = dict(relationshipType='DESCRIBED_BY', spdxElementId='root',
                           relatedSpdxElement=doc['SPDXID'])
            with self.subTest(binary=binary, case='matching descriptions'):
                matching = dict(doc, documentDescribes=['root'], relationships=[*links, inverse, forward],
                                files=[dict(SPDXID='file')], snippets=[dict(SPDXID='snippet')])
                self.assertEqual(self.check(**{binary: matching}), {'binaries': 5, 'go_modules': 1})
            for case, edges in (
                    ('missing', []), ('inverse only', [inverse]), ('duplicate', [forward, forward]),
                    ('wrong source', [dict(forward, spdxElementId='stdlib')]),
                    ('empty target', [dict(forward, relatedSpdxElement='')]),
                    ('malformed target', [dict(forward, relatedSpdxElement=['root'])]),
                    ('wrong target', [dict(forward, relatedSpdxElement='stdlib')]),
                    ('second subject', [forward, dict(forward, relatedSpdxElement='stdlib')]),
                    ('wrong inverse', [forward, dict(inverse, spdxElementId='stdlib')]),
                    ('malformed inverse', [forward, dict(inverse, spdxElementId=None)])):
                with self.subTest(binary=binary, case=case), self.assertRaises(ValueError):
                    self.check(**{binary: dict(doc, relationships=[*edges, *links])})
            with self.subTest(binary=binary, case='wrong document ID'), self.assertRaises(ValueError):
                other = dict(forward, spdxElementId='other')
                self.check(**{binary: dict(doc, SPDXID='other', relationships=[other, *links])})
            for subjects in (None, [], 'root', [None], ['stdlib'], ['root', 'root'], ['root', 'stdlib']):
                with self.subTest(binary=binary, subjects=subjects), self.assertRaises(ValueError):
                    self.check(**{binary: dict(doc, documentDescribes=subjects)})

    def test_files_and_snippets_cannot_reuse_document_or_package_ids(self):
        for binary in BINS:
            doc = inventory(binary)
            for field in ('files', 'snippets'):
                for element in [doc, *doc['packages']]:
                    identity = element['SPDXID']
                    with self.subTest(binary=binary, field=field, identity=identity), self.assertRaises(ValueError):
                        self.check(**{binary: dict(doc, **{field: [dict(SPDXID=identity)]})})

    def test_stdlib_has_no_module_source_claim(self):
        for binary in BINS:
            for claim in (None, False, '', 'Go module hash ' + H1 + ' (go.sum h1, verified against the module cache).'):
                doc = inventory(binary)
                doc['packages'][1]['sourceInfo'] = claim
                with self.subTest(binary=binary, claim=claim), self.assertRaises(ValueError):
                    self.check(**{binary: doc})

    def test_extra_relationships_cannot_contradict_static_links(self):
        for binary in BINS:
            doc = inventory(binary)
            # Keep every real edge so a missing required link cannot explain refusal.
            for link in doc['relationships'][1:]:
                target = link['relatedSpdxElement']
                for relation, source, dest in (
                        ('DYNAMIC_LINK', 'root', target),
                        ('UNKNOWN', 'root', target),
                        ('CONTAINS', 'missing', target),
                        ('CONTAINS', target, 'missing')):
                    extra = dict(relationshipType=relation, spdxElementId=source, relatedSpdxElement=dest)
                    with self.subTest(binary=binary, edge=extra), self.assertRaises(ValueError):
                        self.check(**{binary: dict(doc, relationships=[*doc['relationships'], extra])})
                if binary != 'control-plane':
                    extra = dict(link, relationshipType='CONTAINS')
                    with self.subTest(binary=binary, edge=extra), self.assertRaises(ValueError):
                        self.check(**{binary: dict(doc, relationships=[*doc['relationships'], extra])})

    def test_missing_duplicate_or_wrong_static_link(self):
        doc = inventory('shapebox')
        forward, std, dep = doc['relationships']
        for links in ([std], [std, dep, dep], [std, dict(dep, spdxElementId='stdlib')],
                      [std, dict(dep, relatedSpdxElement='other')], [std, None]):
            with self.subTest(links=links), self.assertRaises(ValueError):
                self.check(shapebox=dict(doc, relationships=[forward, *links]))

    def test_notice_mapping_and_recognized_groups(self):
        row = NOTICE.splitlines(keepends=True)[3]
        for bad in (NOTICE.replace(row, b''), NOTICE.replace(row, row * 2),
                    NOTICE.replace(b'node-agent, shapebox', b'node-agent', 1),
                    NOTICE.replace(b'[go-module]', b'[go-stdlib]'),
                    NOTICE.replace(b'  example.org/dep v1.2.3 (LICENSE)\n', b''),
                    NOTICE.replace(b'Recognized as: BSD-3-Clause', b'Recognized as: MIT'),
                    NOTICE.replace(b'BSD-3-Clause', b'MIT'),
                    NOTICE.replace(b'  go go1.27.3 (LICENSE)\n', b'  go go1.27.3 (LICENSE)\n' * 2),
                    NOTICE.replace(b'shared text', b'')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.check(notices=bad)


if __name__ == '__main__':
    unittest.main()

"""Offline publication checks using the repository's browser sources."""
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
sys.path.insert(0, str(LAB))
import release_source_vendor as vendor  # noqa: E402
import release_source_notices as check  # noqa: E402
from test_release_source_go import creation, invalid_dependency_metadata  # noqa: E402

COMMIT = 'abcde12345' * 4
LINK = f'https://github.com/Shapehost/shapebox/blob/{COMMIT}/internal/httpapi/vendor/novnc/core/rfb.js'
RULE = b'=' * 78 + b'\n'


def encoded(data):
    return json.dumps(data).encode()


class SourceNotices(unittest.TestCase):
    def setUp(self):
        self.public = {path: (ROOT / path).read_bytes() for path in check.PUBLIC_PATHS}
        self.provenance = json.loads(self.public[check.PROVENANCE])
        preamble = f"""THIRD-PARTY NOTICES for shapebox v1.0.0 (source commit {COMMIT})

This archive's binaries link the Go standard library and the third-party Go
modules below, and the control-plane embeds the vendored browser libraries
below. The component list is derived from the Go build info embedded in each
shipped binary and from the vendored-library provenance files; license files
are copied verbatim from the verified module cache, the Go toolchain and the
vendored sources. License identifiers are heuristic text matches, not legal
conclusions. The sbom/*.spdx.json files carry the same inventory per binary.
The shapebox project itself is licensed under Apache-2.0: see LICENSE and NOTICE
at the root of this archive.

Source for the locally modified noVNC core/rfb.js (MPL-2.0) in this release
{LINK}

""".encode()
        blocks = b""
        inventory = RULE + b'COMPONENTS\n' + RULE
        relationships = []
        root = 'SPDXRef-Root'
        owners = {}
        packages = [{'name': 'bin/control-plane', 'SPDXID': root, 'versionInfo': 'v1.0.0',
                     'sourceInfo': f'Go main module github.com/shapehost/shapebox built from source commit {COMMIT} with go1.27.3 (CGO disabled, trimpath).'}]
        files = []
        locations = {
            'noVNC': 'https://github.com/novnc/noVNC/releases/tag/v1.7.0',
            'pako': 'https://github.com/nodeca/pako',
            '@xterm/addon-fit': 'https://www.npmjs.com/package/@xterm/addon-fit/v/0.11.0',
            '@xterm/xterm': 'https://www.npmjs.com/package/@xterm/xterm/v/6.0.0',
        }
        for path, name, version, licence, purl in (
            ('novnc/LICENSE.txt', 'noVNC', '1.7.0', 'MPL-2.0', 'pkg:github/novnc/novnc@1.7.0'),
            ('novnc/vendor/pako/LICENSE', 'pako', '1.0.3', 'MIT', 'pkg:npm/pako@1.0.3'),
            ('addon-fit-LICENSE', '@xterm/addon-fit', '0.11.0', 'MIT', 'pkg:npm/%40xterm/addon-fit@0.11.0'),
            ('xterm-LICENSE', '@xterm/xterm', '6.0.0', 'MIT', 'pkg:npm/%40xterm/xterm@6.0.0'),
        ):
            inventory += f'{name} {version} [vendored-js] license: {licence}; used by: control-plane\n'.encode()
            owners[name] = 'SPDXRef-Package-' + str(len(packages))
            packages.append({'name': name, 'versionInfo': version, 'SPDXID': owners[name],
                             'downloadLocation': locations[name],
                             'filesAnalyzed': False, 'copyrightText': 'NOASSERTION',
                             'externalRefs': [{'referenceCategory': 'PACKAGE-MANAGER',
                                               'referenceType': 'purl', 'referenceLocator': purl}],
                             'licenseDeclared': licence if name == 'noVNC' else 'NOASSERTION',
                             'licenseConcluded': 'NOASSERTION'})
            packages[-1]['comment'] = 'License file(s) recognized by heuristic text match, not legal review: MIT.'
            if name == 'pako':
                packages[-1]['comment'] += ' ES6-module translation bundled inside noVNC at vendor/pako.'
            elif name == 'noVNC':
                packages[-1]['comment'] = (
                    'License file(s) recognized by heuristic text match, not legal review: MPL-2.0. '
                    f"Upstream release archive SHA-256 {self.provenance['archive_sha256']}. "
                    f"Local patch to core/rfb.js: {self.provenance['local_patches'][0]['description']}")
            relationships.append(dict(spdxElementId=root, relationshipType='CONTAINS',
                                      relatedSpdxElement=owners[name]))
            text = self.public[check.VENDOR + path]
            blocks += (b'\n' + RULE + b'Applies to:\n'
                             + f'  {name} {version} ({path.removeprefix("novnc/")})\n'.encode()
                             + f'Recognized as: {licence}\n'.encode() + RULE + text.removesuffix(b'\n') + b'\n')
        self.notices = preamble + inventory + blocks
        paths = {check.NOVNC + path: 'pako' if path.startswith('vendor/pako/') else 'noVNC'
                 for path in self.provenance['files']}
        paths.update({check.VENDOR + path: row['package']
                      for path, row in json.loads(self.public[check.XTERM_MANIFEST]).items()})
        for path, owner in paths.items():
            digest = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
            file_id = 'SPDXRef-File-' + str(len(files))
            files.append({'fileName': './' + path, 'SPDXID': file_id,
                          'licenseConcluded': 'NOASSERTION', 'copyrightText': 'NOASSERTION',
                          'checksums': [{'algorithm': 'SHA256', 'checksumValue': digest}]})
            relationships.append(dict(spdxElementId=owners[owner], relationshipType='CONTAINS',
                                      relatedSpdxElement=file_id))
        relationships.append(dict(spdxElementId='SPDXRef-DOCUMENT', relationshipType='DESCRIBES',
                                  relatedSpdxElement=root))
        self.spdx = {'creationInfo': creation(COMMIT), 'spdxVersion': 'SPDX-2.3', 'SPDXID': 'SPDXRef-DOCUMENT',
                     'dataLicense': 'CC0-1.0', 'packages': packages, 'files': files, 'relationships': relationships}

    def verify(self, **changes):
        args = dict(commit=COMMIT, public=self.public, notices=self.notices, spdx=encoded(self.spdx))
        return check.check_notices(**{**args, **changes})

    def test_local_browser_uses_only_manifest_revision(self):
        files = {path: self.public[path] for path in ('LICENSE', 'NOTICE')}
        files.update({'THIRD_PARTY_NOTICES': self.notices, 'sbom/control-plane.spdx.json': encoded(self.spdx)})

        def read(*args):
            self.assertEqual(args[:2], ('cat-file', 'blob'))
            revision, path = args[2].split(':', 1)
            self.assertEqual(revision, COMMIT)
            return self.public[path]

        with patch.object(vendor, 'git', side_effect=read) as git, patch.object(vendor, 'check_vendor', return_value=63) as tree:
            with self.assertRaises(ValueError):
                vendor.check_local_browser('HEAD', files)
            git.assert_not_called()
            self.assertEqual(vendor.check_local_browser(COMMIT, files), {'browser_licences': 4, 'vendor_payloads': 63})
            tree.assert_called_once_with(COMMIT, self.public, files['sbom/control-plane.spdx.json'])
            tree.reset_mock()
            for name in files:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    vendor.check_local_browser(COMMIT, {**files, name: b'changed'})
            tree.assert_not_called()
            tree.side_effect = ValueError('vendor drift')
            with self.assertRaisesRegex(ValueError, 'vendor drift'):
                vendor.check_local_browser(COMMIT, files)

    def test_summary(self):
        self.assertEqual(self.verify(), {
            'source_url': LINK, 'browser_licences': 4,
            'rfb_sha256': self.provenance['files']['core/rfb.js']})

    def test_browser_producer_metadata(self):
        for field, value in [('created', '2026-01-01T00:00:00Z'), ('creators', ['Tool: other'])]:
            creation_info = dict(self.spdx['creationInfo'], **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'SPDX producer metadata'):
                self.verify(spdx=encoded(dict(self.spdx, creationInfo=creation_info)))
        with self.assertRaisesRegex(ValueError, 'SPDX producer metadata'):
            self.verify(spdx=encoded(dict(self.spdx, dataLicense='MIT')))

    def test_browser_dependency_metadata(self):
        for i, package in enumerate(self.spdx['packages'][1:], 1):
            for field, value, bad in invalid_dependency_metadata(package):
                self.spdx['packages'][i] = bad
                with self.subTest(component=package['name'], field=field, value=value):
                    with self.assertRaisesRegex(ValueError, 'SPDX dependency metadata'):
                        self.verify()
            self.spdx['packages'][i] = package

    def test_exact_input_set(self):
        for path in check.PUBLIC_PATHS:
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify(public={k: v for k, v in self.public.items() if k != path})
        with self.assertRaises(ValueError):
            self.verify(public={**self.public, 'unexpected': b'bytes'})

    def test_source_reference(self):
        for commit in (COMMIT.upper(), COMMIT[:7], COMMIT + '\n', '0' * 40):
            with self.subTest(commit=commit), self.assertRaises(ValueError):
                self.verify(commit=commit)
        for link in ('', LINK + '?raw=yes', LINK.replace(COMMIT, 'main'), LINK + '\n' + LINK):
            with self.subTest(link=link), self.assertRaises(ValueError):
                self.verify(notices=self.notices.replace(LINK.encode(), link.encode()))
        with self.assertRaises(ValueError):
            self.verify(notices=self.notices.replace(COMMIT.encode(), b'0' * 40, 1))
        self.public['NOTICE'] = b'no public repository'
        with self.assertRaises(ValueError):
            self.verify()

    def test_project_and_modified_source_disclosures(self):
        for phrase in (b'Apache-2.0', b'MPL-2.0', b'locally modified noVNC'):
            for replacement in (b'', b'MIT', phrase + b'\n' + phrase):
                with self.subTest(phrase=phrase, replacement=replacement), \
                        self.assertRaisesRegex(ValueError, 'source disclosure'):
                    self.verify(notices=self.notices.replace(phrase, replacement, 1))

    def test_duplicate_release_heading(self):
        heading, _, body = self.notices.partition(b'\n')
        for extra in (heading, b'  ' + heading.replace(b'v1.0.0', b'v2.0.0')):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, 'release heading'):
                self.verify(notices=b'\n'.join((heading, extra, body)))

    def test_notice_release_heading(self):
        for replacement in (b'other v1.0.0', b'shapebox v1.0.1', b'shapebox v1.0.0 extra', b''):
            with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, 'release heading'):
                self.verify(notices=self.notices.replace(b'shapebox v1.0.0', replacement, 1))
        binary = self.spdx['packages'][0]
        binary.pop('versionInfo')
        with self.assertRaisesRegex(ValueError, 'release heading'):
            self.verify()
        # A matching malformed version still cannot identify a release.
        binary['versionInfo'] = 'v01.0.0'
        with self.assertRaisesRegex(ValueError, 'release heading'):
            self.verify(notices=self.notices.replace(b'v1.0.0', b'v01.0.0', 1))
        binary['versionInfo'] = 'v0.0.0-offline'
        self.verify(notices=self.notices.replace(b'v1.0.0', b'v0.0.0-offline', 1))

    def test_patch_scope_and_hashes(self):
        patch, = self.provenance['local_patches']
        for patches in ([], [patch, patch], [None], [{**patch, 'file': 'other.js'}],
                        [{**patch, 'upstream_sha256': 'a' * 64}], [{**patch, 'patched_sha256': 'a' * 64}]):
            self.public[check.PROVENANCE] = encoded({**self.provenance, 'local_patches': patches})
            with self.subTest(patches=patches), self.assertRaises(ValueError):
                self.verify()
        for path in ('core/rfb.js', 'LICENSE.txt', 'vendor/pako/LICENSE', 'vendor/pako/README.md'):
            files = {**self.provenance['files'], path: 'a' * 64}
            self.public[check.PROVENANCE] = encoded({**self.provenance, 'files': files})
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify()

    def test_archive_must_identify_the_reviewed_release(self):
        missing = dict(self.provenance)
        url = missing.pop('archive_url')
        for record in (missing, dict(missing, archive_url=url.replace('1.7.0', '1.6.0')),
                       dict(missing, archive_url=self.provenance['source'])):
            with self.subTest(url=record.get('archive_url')), self.assertRaisesRegex(ValueError, 'archive URL'):
                self.verify(public={**self.public, check.PROVENANCE: encoded(record)})

    def test_novnc_archive_and_patch_comment(self):
        def changed(**fields):
            return {**self.public, check.PROVENANCE: encoded(dict(self.provenance, **fields))}

        for digest in (None, 'a' * 63, 'A' * 64, '0' * 64 + '\n'):
            with self.subTest(digest=digest), self.assertRaisesRegex(ValueError, 'archive digest'):
                self.verify(public=changed(archive_sha256=digest))
        patch, = self.provenance['local_patches']
        with self.assertRaisesRegex(ValueError, 'patch description'):
            self.verify(public=changed(local_patches=[dict(patch, description=None)]))
        for public in (changed(archive_sha256='0' * 64),
                       changed(local_patches=[dict(patch, description='different patch')])):
            with self.assertRaisesRegex(ValueError, 'noVNC SPDX comment'):
                self.verify(public=public)
        novnc = self.spdx['packages'][1]
        comment = novnc.pop('comment')
        with self.assertRaisesRegex(ValueError, 'noVNC SPDX comment'):
            self.verify()
        for bad in (comment.replace(self.provenance['archive_sha256'], '0' * 64),
                    comment.replace('core/rfb.js', 'other.js'), comment + ' Another claim.'):
            novnc['comment'] = bad
            with self.assertRaisesRegex(ValueError, 'noVNC SPDX comment'):
                self.verify()

    def test_browser_mit_comments(self):
        for package in self.spdx['packages'][2:]:
            name = package['name']
            comment = package.pop('comment')
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'SPDX comment'):
                self.verify()
            for bad in (None, comment.replace('MIT.', 'Apache-2.0.'), comment + ' Another claim.'):
                package['comment'] = bad
                with self.subTest(name=name, comment=bad), self.assertRaisesRegex(ValueError, 'SPDX comment'):
                    self.verify()
            package['comment'] = comment
        pako = self.spdx['packages'][2]
        pako['comment'] = pako['comment'].split(' ES6-module')[0]
        with self.assertRaisesRegex(ValueError, 'pako SPDX comment'):
            self.verify()

    def test_browser_download_locations(self):
        for package in self.spdx['packages'][1:]:
            location = package.pop('downloadLocation')
            with self.subTest(name=package['name']), self.assertRaisesRegex(ValueError, 'download location'):
                self.verify()
            package['downloadLocation'] = location + '/other'
            with self.subTest(name=package['name']), self.assertRaisesRegex(ValueError, 'download location'):
                self.verify()
            package['downloadLocation'] = location
        # A matching SPDX substitution cannot change the reviewed release URL.
        source = self.provenance['source'].replace('v1.7.0', 'v1.7.1')
        self.spdx['packages'][1]['downloadLocation'] = source
        with self.assertRaisesRegex(ValueError, 'noVNC release source'):
            self.verify(public={**self.public, check.PROVENANCE: encoded(dict(self.provenance, source=source))})

    def test_public_bytes(self):
        for path in (check.RFB, *check.LICENCES):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify(public={**self.public, path: self.public[path] + b'x'})

    def test_spdx_bindings(self):
        files = self.spdx['files']
        for row in files:
            checks = row['checksums']
            for replacement in ([], checks * 2, [{**checks[0], 'checksumValue': '0' * 64}]):
                row['checksums'] = replacement
                with self.subTest(path=row['fileName']), self.assertRaises(ValueError):
                    self.verify()
            row['checksums'] = checks
        for rows in (None, files[1:], files + files, [None]):
            with self.assertRaises(ValueError):
                self.verify(spdx=encoded({**self.spdx, 'files': rows}))
        with self.assertRaises(ValueError):
            self.verify(spdx=encoded(self.spdx).replace(COMMIT.encode(), b'0' * 40))

    def test_vendored_file_declarations(self):
        for row in self.spdx['files']:
            for field, conflict in [('licenseConcluded', 'MIT'), ('copyrightText', 'Copyright Example')]:
                original = row.pop(field)
                for case in ('missing', None, '', conflict):
                    if case != 'missing':
                        row[field] = case
                    with self.subTest(path=row['fileName'], field=field, case=case):
                        with self.assertRaisesRegex(ValueError, 'SPDX file declaration'):
                            self.verify()
                row[field] = original

    def test_vendored_elements_have_no_source_info(self):
        # The producer reserves sourceInfo for the binary and Go modules.
        # Keep all browser URLs, hashes and attribution rows unchanged.
        for row in self.spdx['packages'][1:] + self.spdx['files']:
            self.assertNotIn('sourceInfo', row)
            for claim in (None, '', 'Built from another revision'):
                row['sourceInfo'] = claim
                with self.subTest(element=row['SPDXID'], claim=claim), self.assertRaises(ValueError):
                    self.verify()
            del row['sourceInfo']

    def test_conflicting_browser_relationships(self):
        doc = self.spdx['SPDXID']
        root, browser = (row['SPDXID'] for row in self.spdx['packages'][:2])
        file_id = self.spdx['files'][0]['SPDXID']
        for source, relation, target in (
                (browser, 'DESCRIBES', file_id),
                (root, 'DESCRIBED_BY', browser),
                (doc, 'DESCRIBES', 'SPDXRef-Unknown'),
                (root, 'STATIC_LINK', 'SPDXRef-Unknown'),
                (root, 'STATIC_LINK', browser),
                (browser, 'DEPENDS_ON', file_id)):
            extra = dict(spdxElementId=source, relationshipType=relation, relatedSpdxElement=target)
            changed = dict(self.spdx, relationships=[*self.spdx['relationships'], extra])
            with self.subTest(edge=extra), self.assertRaises(ValueError):
                self.verify(spdx=encoded(changed))

    def test_document_must_describe_control_plane(self):
        edges = self.spdx['relationships']
        for target in (self.spdx['files'][0], self.spdx['packages'][1]):
            changed = edges[:-1] + [dict(edges[-1], relatedSpdxElement=target['SPDXID'])]
            with self.assertRaisesRegex(ValueError, 'SPDX binary subject'):
                self.verify(spdx=encoded(dict(self.spdx, relationships=changed)))

    def test_another_package_cannot_claim_a_binary(self):
        packages = self.spdx['packages'] + [dict(name='bin/shapebox', SPDXID='SPDXRef-Other')]
        with self.assertRaisesRegex(ValueError, 'conflicting SPDX binary package'):
            self.verify(spdx=encoded(dict(self.spdx, packages=packages)))

    def test_spdx_file_and_package_ownership(self):
        edges = self.spdx['relationships']
        for index in (0, 3, 4, len(edges) - 2):
            wrong = {**edges[index], 'spdxElementId': edges[index]['relatedSpdxElement']}
            for replacement in ([], [wrong], [edges[index], edges[index]],
                                [edges[index], {**wrong, 'relationshipType': 'CONTAINED_BY'}]):
                changed = edges[:index] + replacement + edges[index + 1:]
                with self.subTest(edge=index, replacement=replacement), self.assertRaises(ValueError):
                    self.verify(spdx=encoded({**self.spdx, 'relationships': changed}))
        # Swap two real owners without changing any file hash or package count.
        pako = edges[1]['relatedSpdxElement']
        novnc = edges[0]['relatedSpdxElement']
        for edge in edges:
            if edge['spdxElementId'] in (novnc, pako):
                edge['spdxElementId'] = novnc if edge['spdxElementId'] == pako else pako
        with self.assertRaises(ValueError):
            self.verify()

    def test_browser_purl_must_match_package(self):
        packages = self.spdx['packages']
        for i, package in enumerate(packages[1:], 1):
            missing = {k: v for k, v in package.items() if k != 'externalRefs'}
            other = packages[1 if i != 1 else 2]['externalRefs']
            for case, changed in [('missing', missing), ('substituted', dict(package, externalRefs=other))]:
                rows = packages[:i] + [changed] + packages[i + 1:]
                with self.subTest(component=package['name'], case=case), self.assertRaisesRegex(ValueError, 'purl'):
                    self.verify(spdx=encoded(dict(self.spdx, packages=rows)))

    def test_spdx_ambiguous_owner_and_licence(self):
        for package in self.spdx['packages'][1:]:
            for field, value in [('licenseDeclared', 'MIT'), ('licenseConcluded', 'MIT'),
                                 ('SPDXID', self.spdx['files'][0]['SPDXID'])]:
                changed = [{**row, field: value} if row is package else row for row in self.spdx['packages']]
                with self.subTest(component=package['name'], field=field), self.assertRaises(ValueError):
                    self.verify(spdx=encoded({**self.spdx, 'packages': changed}))

    def test_component_inventory_must_match_attribution(self):
        for row in self.notices.splitlines(keepends=True):
            if b'[vendored-js]' not in row:
                continue
            for replacement in (b'', row * 2, row.replace(b'control-plane', b'node-agent'),
                                row.replace(b'license: ', b'license: other-')):
                with self.subTest(row=row), self.assertRaises(ValueError):
                    self.verify(notices=self.notices.replace(row, replacement))

    def test_matching_notice_and_spdx_cannot_override_source_version(self):
        for package in self.spdx['packages'][1:]:
            name = package['name']
            wrong = {**package, 'versionInfo': '99.99.99'}
            packages = [wrong if row is package else row for row in self.spdx['packages']]
            heading = f"  {name} {package['versionInfo']} (".encode()
            notices = self.notices.replace(heading, f'  {name} 99.99.99 ('.encode())
            self.assertNotEqual(notices, self.notices)
            with self.subTest(component=name), self.assertRaises(ValueError):
                self.verify(spdx=encoded({**self.spdx, 'packages': packages}), notices=notices)

    def test_xterm_sources(self):
        manifest = json.loads(self.public[check.XTERM_MANIFEST])
        for name in manifest:
            for field, value in [('version', '2.0.0'), ('version', None), ('package', 'other'),
                                 ('sha256', '0' * 64)]:
                bad = {**manifest, name: {**manifest[name], field: value}}
                with self.subTest(name=name, field=field), self.assertRaises(ValueError):
                    self.verify(public={**self.public, check.XTERM_MANIFEST: encoded(bad)})
        for bad in (b'{}', encoded({**manifest, 'extra.js': {}}),
                    b'{"xterm.js":{},' + encoded(manifest)[1:], encoded(manifest) + b' ' * 65536):
            with self.assertRaises(ValueError):
                self.verify(public={**self.public, check.XTERM_MANIFEST: bad})

    def test_pako_source_must_identify_one_version(self):
        original = self.public[check.PAKO_README]
        for bad in (original * 2, original.replace(b'1.0.3.', b'1.0.3-rc.'),
                    original.replace(b'1.0.3.', b'1.0.4.'), original + b' ' * 65536):
            digest = hashlib.sha256(bad).hexdigest()
            files = {**self.provenance['files'], 'vendor/pako/README.md': digest}
            public = {**self.public, check.PAKO_README: bad,
                      check.PROVENANCE: encoded({**self.provenance, 'files': files})}
            spdx = encoded(self.spdx).replace(hashlib.sha256(original).hexdigest().encode(),
                                              digest.encode())
            with self.assertRaises(ValueError):
                self.verify(public=public, spdx=spdx)

    def test_licence_text_and_attribution(self):
        for path in check.LICENCES:
            text = self.public[path]
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify(notices=self.notices.replace(text, text + b'extra'))
        with self.assertRaises(ValueError):
            self.verify(notices=self.notices.replace(b'  noVNC ', b'  other '))

    def test_conflicting_attribution_before_or_after_valid_block(self):
        intro, first, rest = self.notices.partition(RULE + b'Applies to:\n')
        for path, (component, licence) in check.LICENCES.items():
            name = path.removeprefix(check.NOVNC) if path.startswith(check.NOVNC) else path.removeprefix(check.VENDOR)
            heading = f'  {component} 99.99.99 ({name})\nRecognized as: {licence}\n'.encode()
            extra = RULE + b'Applies to:\n' + heading + RULE + self.public[path].removesuffix(b'\n') + b'\n'
            for position, notices in [('first', intro + extra + b'\n' + first + rest),
                                      ('last', self.notices + b'\n' + extra)]:
                with self.subTest(component=component, position=position), self.assertRaises(ValueError):
                    self.verify(notices=notices)

    def test_conflicting_attribution_in_shared_licence_group(self):
        group = (RULE + b'Applies to:\n  example 1.0.0 (LICENSE)\n'
                 b'  pako 99.99.99 (vendor/pako/LICENSE)\nRecognized as: MIT\n'
                 + RULE + b'Group licence text mentioning pako\n')
        with self.assertRaises(ValueError):
            self.verify(notices=self.notices + b'\n' + group)
        # A distinct package whose name starts with pako is unrelated.
        self.verify(notices=self.notices + b'\n' + group.replace(b'  pako ', b'  pako-helper '))

    def test_ambiguous_documents(self):
        for bad in (b'[]', b'\xff', b'{"a":NaN}', b'{"a":1,"a":2}'):
            with self.assertRaises(ValueError):
                self.verify(spdx=bad)
        with self.assertRaises(ValueError):
            self.verify(spdx=b'{"files":[],' + encoded(self.spdx)[1:])
        self.public[check.PROVENANCE] = b'{"local_patches":[],' + encoded(self.provenance)[1:]
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()

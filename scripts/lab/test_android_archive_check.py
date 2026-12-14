#!/usr/bin/env python3
"""Synthetic one-layer Docker archives, no Docker or lab access."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_archive_check as tool  # noqa: E402

SIZE = (1 << 20) + 512
BODY = b'L' * SIZE
LEGACY = 'f' * 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixture(platform='amd64', diffs=None, tag=tool.TAG, link=None, wrong_manifest=False):
    layer = sha(BODY) + '.tar'
    config = dict(os='linux', architecture=platform, config={}, rootfs=dict(
        type='layers', diff_ids=['sha256:' + sha(BODY)] if diffs is None else diffs))
    raw = json.dumps(config).encode()
    name = sha(raw) + '.json'
    output = io.BytesIO()

    def add(path, data, target=None):
        info = tarfile.TarInfo(path)
        if target is not None:
            info.type, info.linkname = tarfile.SYMTYPE, target
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        info.size = len(data)
        output.write(info.tobuf(format=tarfile.USTAR_FORMAT))
        output.write(data + bytes(-len(data) % 512))

    add(layer, BODY)
    add(name, raw)
    add(LEGACY + '/layer.tar', b'', link if link is not None else '../' + layer)
    add(LEGACY + '/VERSION', b'1.0')
    add(LEGACY + '/json', dict(id=LEGACY, os='linux', architecture=platform, config={}))
    add('manifest.json', [dict(Config=name, RepoTags=[tool.REPO + ':' + tag],
                               Layers=['other.tar' if wrong_manifest else layer])])
    add('repositories', {tool.REPO: {tool.TAG: LEGACY}})
    return output.getvalue() + bytes(1024), 'sha256:' + sha(raw)


class Bounded(io.BytesIO):
    def read(self, n=-1):
        if not 0 <= n <= 1 << 20:
            raise AssertionError('unbounded read')
        return super().read(n)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        size = patch.object(tool, 'LAYER_BYTES', SIZE)
        size.start()
        self.addCleanup(size.stop)
        self.data, self.image = fixture()

    def inspect(self, data, image=None, pin=None):
        return tool.inspect(Bounded(data), pin or sha(data), image or self.image)

    def test_pinned_input_and_layer(self):
        result = self.inspect(self.data)
        self.assertEqual(result['layers'], [{'bytes': SIZE, 'diff_id': 'sha256:' + sha(BODY)}])
        self.assertEqual(result['config_digest'], self.image)
        with self.assertRaisesRegex(ValueError, 'digest differs from M0'):
            self.inspect(self.data, pin='0' * 64)

    def test_recomputed_outer_pin_does_not_hide_changed_members(self):
        with self.assertRaisesRegex(ValueError, 'filename digest'):
            self.inspect(self.data[:512] + b'X' + self.data[513:])
        with self.assertRaisesRegex(ValueError, 'configuration digest'):
            self.inspect(self.data.replace(b'amd64', b'arm64', 1))

    def test_inconsistent_embedded_metadata(self):
        for options in (dict(platform='arm64'), dict(diffs=[]), dict(diffs=['sha256:' + '0' * 64]),
                        dict(tag='different'), dict(wrong_manifest=True), dict(link='../../other'),
                        dict(link='/layer.tar')):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.inspect(*fixture(**options))

    def test_rejects_noncanonical_archive(self):
        for raw in (self.data[:100], self.data[:-1], self.data + b'\0', self.data + self.data,
                    self.data[:-1] + b'x', self.data.replace(b'1.0\0', b'1.0x')):
            with self.assertRaises(ValueError):
                self.inspect(raw)

    def test_rejects_unexpected_or_oversized_headers_before_body(self):
        offset = 512 + SIZE
        for kind, size in ((tarfile.REGTYPE, tool.META_LIMIT + 1), (tarfile.SYMTYPE, 0),
                           (tarfile.XHDTYPE, 1000000000), (tarfile.GNUTYPE_SPARSE, 1)):
            header = tarfile.TarInfo(self.image[7:] + '.json')
            header.type = kind
            header.size = size
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'regular file|metadata size'):
                self.inspect(self.data[:offset] + header.tobuf(format=tarfile.USTAR_FORMAT))

    def test_duplicate_json_field(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            json.loads('{"Layers":[],"Layers":[]}', object_pairs_hook=tool.unique)

    def test_cli_rejects_wrong_size_and_symlink_without_disclosing_paths(self):
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / 'private'
            archive.write_bytes(self.data)
            link = Path(td) / 'alias'
            link.symlink_to(archive)
            for path in (archive, link, Path(td)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(tool.main(['--archive', str(path)]), 1)
                self.assertEqual(json.loads(out.getvalue()), {'verified': False})


if __name__ == '__main__':
    unittest.main()

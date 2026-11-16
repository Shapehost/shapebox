import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('cache', Path(__file__).with_name('verified_package_cache.py'))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.source = self.root / 'source'; self.source.mkdir(mode=0o700)
        self.data = b'controlled package bytes'
        self.row = dict(file='pkg_1%3a2_amd64.deb', package='pkg', version='1:2', architecture='amd64', bytes=len(self.data), sha256=hashlib.sha256(self.data).hexdigest())
        (self.source/self.row['file']).write_bytes(self.data)
        (self.source/self.row['file']).chmod(0o600)
        self.manifest()

    def manifest(self):
        p=self.source/'manifest.json'; p.write_text(json.dumps(dict(version=1,packages=[self.row])));p.chmod(0o600)

    def metadata(self, **changes):
        d=dict(Package='pkg',Version='1:2',Architecture='amd64',SHA256=self.row['sha256'],Size=str(self.row['bytes']));d.update(changes)
        return '\n'.join(k+': '+v for k,v in d.items())+'\n'

    def test_signed_metadata_exact_match(self):
        m.authenticated(self.row,self.metadata())

    def test_bad_signed_hash(self):
        with self.assertRaises(ValueError):m.authenticated(self.row,self.metadata(SHA256='0'*64))

    def test_wrong_version(self):
        with self.assertRaises(ValueError):m.authenticated(self.row,self.metadata(Version='2'))

    def test_unknown_metadata(self):
        with self.assertRaises(ValueError):m.authenticated(self.row,'')

    def test_wrong_architecture_and_size(self):
        for changes in [dict(Architecture='arm64'),dict(Size='1')]:
            with self.assertRaises(ValueError):m.authenticated(self.row,self.metadata(**changes))

    def test_symlink_never_opened(self):
        p=self.source/'link';p.symlink_to(self.source/self.row['file'])
        with self.assertRaises(OSError):m.read(p,100)

    def test_symlink_directory_rejected(self):
        p=self.root/'link';p.symlink_to(self.source,target_is_directory=True)
        with self.assertRaises(ValueError):m.directory(p,True)

    def test_duplicate_manifest(self):
        with self.assertRaises(ValueError):json.loads('{"version":1,"version":1}',object_pairs_hook=m.unique)

    def test_bad_bytes_no_destination_created(self):
        # Admission from protected paths is separately enforced by read/directory;
        # inject bytes here to exercise the copy's independent digest boundary.
        dest=self.root/'dest'
        with patch.object(m,'inventory',return_value=(b'{}',[self.row])),patch.object(m,'directory'),patch.object(m,'read',return_value=b'wrong'):
            with self.assertRaises(ValueError):m.copy_cache(self.source,dest)
        self.assertFalse(dest.exists())

    def test_changed_bytes_before_publish_refused(self):
        dest=self.root/'dest'
        with patch.object(m,'inventory',return_value=(b'{}',[self.row])),patch.object(m,'directory'),patch.object(m,'read',side_effect=[self.data,b'wrong']):
            with self.assertRaises(ValueError):m.copy_cache(self.source,dest)
        self.assertFalse((dest/self.row['file']).exists())

    def test_metadata_failure_before_publish(self):
        from types import SimpleNamespace
        dest=self.root/'dest'
        controls=b'Package: pkg\nVersion: 1:2\nArchitecture: amd64\n'
        with patch.object(m,'inventory',return_value=(b'{}',[self.row])),patch.object(m,'directory'),patch.object(m,'read',return_value=self.data),patch.object(m.subprocess,'run',side_effect=[SimpleNamespace(stdout=controls),SimpleNamespace(stdout=self.metadata(Version='9').encode())]):
            with self.assertRaises(ValueError):m.copy_cache(self.source,dest,self.root)
        self.assertFalse(dest.exists())


if __name__=='__main__':unittest.main()

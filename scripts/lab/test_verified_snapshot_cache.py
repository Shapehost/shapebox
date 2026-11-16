import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).parent))
import verified_snapshot_cache as m


class SnapshotTests(unittest.TestCase):
    def release(self, **changes):
        d=dict(Suite='noble',Codename='noble',Origin='Ubuntu',Label='Ubuntu',Architectures='amd64',Components='main universe',SHA256='\n '+'a'*64+' 123 main/binary-amd64/Packages')
        d.update(changes)
        return ('\n'.join(k+': '+v for k,v in d.items())+'\n').encode()

    def test_valid_release(self):
        self.assertEqual(m.release_hashes(self.release(),'noble')['main/binary-amd64/Packages']['bytes'],123)

    def test_foreign_identity(self):
        for changes in [dict(Suite='noble-updates'),dict(Codename='jammy'),dict(Origin='other'),dict(Architectures='arm64'),dict(Components='main')]:
            with self.assertRaises(ValueError):m.release_hashes(self.release(**changes),'noble')

    def test_duplicate_fields(self):
        with self.assertRaises(ValueError):m.release_fields(self.release()+b'Suite: noble\n')

    def test_duplicate_hash_path(self):
        with self.assertRaises(ValueError):m.release_hashes(self.release(SHA256='\n '+'a'*64+' 123 x\n '+'b'*64+' 123 x'),'noble')

    def test_unsafe_path(self):
        for name in ['../Packages','/Packages']:
            with self.assertRaises(ValueError):m.release_hashes(self.release(SHA256='\n '+'a'*64+' 123 '+name),'noble')

    def test_tamper_refused_before_gpg_and_publish(self):
        pins=json.loads(Path(m.__file__).with_name('linux_snapshot_pins.json').read_text())
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'source';source.mkdir();dest=Path(tmp)/'dest'
            for name in pins['files']:(source/name).touch()
            (source/'manifest.json').touch()
            with patch.object(m,'directory'),patch.object(m,'keyring'),patch.object(m,'read',side_effect=[json.dumps(pins).encode(),b'wrong']),patch.object(m,'verify_signature') as signature:
                with self.assertRaises(ValueError):m.prepare(source,dest,'/keyring')
                signature.assert_not_called()
            self.assertFalse(dest.exists())

    def test_wrong_manifest_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(m,'directory'),patch.object(m,'read',return_value=b'{}'),patch.object(m,'keyring') as key:
                with self.assertRaises(ValueError):m.prepare(Path(tmp),Path(tmp)/'dest','/keyring')
                key.assert_not_called()

    def test_symlink_source_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'link';source.symlink_to(tmp,target_is_directory=True)
            with self.assertRaises(ValueError):m.prepare(source,Path(tmp)/'out','/keyring')


if __name__=='__main__':unittest.main()

import copy
import tempfile
import unittest
from pathlib import Path
from paired_snapshot_fixture import validate_manifest, prepare_initrd


class SnapshotEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.value={'manifest':{'consistency':'offline','durability':'local_ready',
            'command':{'source_machine_id':'a'*32,'initrd_sha256':'b'*64},
            'root':{'bytes':2147483648,'sha256':'c'*64},
            'data':{'bytes':1073741824,'sha256':'d'*64}}}

    def test_exact_pair(self):
        self.assertEqual(validate_manifest(self.value,'a'*32,'b'*64),self.value['manifest'])

    def test_rejects_wrong_role_size_and_hash(self):
        for role,field,value in [('root','bytes',1073741824),('data','sha256','z'*64)]:
            bad=copy.deepcopy(self.value);bad['manifest'][role][field]=value
            with self.assertRaises(RuntimeError):validate_manifest(bad,'a'*32,'b'*64)

    def test_rejects_wrong_authority(self):
        for source,initrd in [('e'*32,'b'*64),('a'*32,'e'*64)]:
            with self.assertRaises(RuntimeError):validate_manifest(self.value,source,initrd)

    def test_rejects_remote_durability_claim(self):
        self.value['manifest']['durability']='durable'
        with self.assertRaises(RuntimeError):validate_manifest(self.value,'a'*32,'b'*64)

    def test_initrd_rejects_relative_and_symlink(self):
        with self.assertRaises(RuntimeError):prepare_initrd(None,'relative')
        with tempfile.TemporaryDirectory() as directory:
            link=Path(directory)/'link';link.symlink_to('/bin/sh')
            with self.assertRaises(RuntimeError):prepare_initrd(None,str(link))


if __name__=='__main__':unittest.main()

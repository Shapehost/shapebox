import json
import types
import unittest
from unittest.mock import patch
import prepare_local_object_store as fixture

class MountIdentityTests(unittest.TestCase):
    def call(self, backing, options='rw,nodev,nosuid,noexec', uuid='owned'):
        replies=[json.dumps({'filesystems':[{'source':'/dev/loop9','fstype':'ext4','options':options,'uuid':uuid}]}),json.dumps({'loopdevices':[{'name':'/dev/loop9','back-file':backing}]})]
        with patch.object(fixture,'run',side_effect=replies),patch.object(fixture.os,'statvfs',return_value=types.SimpleNamespace(f_blocks=100,f_frsize=4096)):
            fixture.verify_mount('owned')
    def test_exact_backing(self):self.call(str(fixture.IMAGE))
    def test_foreign_loop_denied(self):
        with self.assertRaises(RuntimeError):self.call('/var/lib/foreign.ext4')
    def test_missing_noexec_denied(self):
        with self.assertRaises(RuntimeError):self.call(str(fixture.IMAGE),'rw,nodev,nosuid')
    def test_wrong_uuid_denied(self):
        with self.assertRaises(RuntimeError):self.call(str(fixture.IMAGE),uuid='foreign')

if __name__=='__main__':unittest.main()

"""Controlled Docker CLI outcomes; complements actual container validation."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

class GuardianTests(unittest.TestCase):
    def run_case(self, failure):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tool = root / 'docker-fixture'
            tool.write_text('#!' + sys.executable + '\n' + '''import json,sys
from pathlib import Path
root=Path(__file__).parent
failure=(root/'failure').read_text()
if sys.argv[1]=='create':sys.exit(0)
if failure=='file_error':sys.stderr.write('No such file or directory');sys.exit(1)
if failure=='foreign_missing':sys.stderr.write('Error response from daemon: No such container: foreign');sys.exit(1)
if failure=='extra_output':print('unexpected output');sys.stderr.write('Error response from daemon: No such container: owned');sys.exit(1)

if sys.argv[1]=='rm':
 (root/'rm-called').touch()
 if failure=='progress':
  (root/'progress').write_text('0');sys.stderr.write('Error response from daemon: removal of container '+'a'*64+' is already in progress');sys.exit(1)
 if failure=='progress_name':
  (root/'progress').write_text('0');sys.stderr.write('Error response from daemon: removal of container owned is already in progress');sys.exit(1)
 if failure=='progress_foreign_name':
  sys.stderr.write('Error response from daemon: removal of container foreign is already in progress');sys.exit(1)
 if failure=='not_found':
  (root/'gone').touch();sys.stderr.write('Error response from daemon: No such container: owned');sys.exit(1)
 sys.stderr.write('permission denied');sys.exit(1)
if (root/'progress').exists():
 count=int((root/'progress').read_text())+1;(root/'progress').write_text(str(count))
 if count>=2:(root/'gone').touch()
if (root/'gone').exists():sys.stderr.write('Error response from daemon: No such container: owned');sys.exit(1)
print(json.dumps([{'Id':'a'*64,'Name':'/owned','Config':{'Labels':{'agents-cloud.m3.executor':'foreign' if failure=='foreign' else 'token'}}}]))
''')
            tool.chmod(0o700)
            (root / 'failure').write_text(failure)
            config = root / 'launch.json'
            config.write_text(json.dumps(dict(argv=[str(tool), 'create'], ready=str(root / 'ready'))))
            readfd, writefd = os.pipe()
            os.close(writefd)
            try:
                completed = subprocess.run([sys.executable, str(Path(__file__).with_name('guardian.py')), str(readfd), 'owned', 'token', str(root / 'receipt'), str(tool), str(config)], pass_fds=(readfd,), capture_output=True, timeout=10)
            finally:
                os.close(readfd)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            return json.loads((root / 'receipt').read_text()), (root / 'rm-called').exists()
    def test_auto_remove_race_still_checks_absence(self):
        result, removed = self.run_case('not_found')
        self.assertTrue(removed)
        self.assertTrue(result['container_absent'])
        self.assertFalse(result['error'])
    def test_pending_auto_removal_waits_for_verified_absence(self):
        result, removed = self.run_case('progress')
        self.assertTrue(removed)
        self.assertTrue(result['container_absent'])
        self.assertFalse(result['error'])
    def test_pending_auto_removal_by_owned_name_waits_for_verified_absence(self):
        # Docker 29.x names the container instead of its ID in this diagnostic.
        result, removed = self.run_case('progress_name')
        self.assertTrue(removed)
        self.assertTrue(result['container_absent'])
        self.assertFalse(result['error'])
    def test_pending_removal_of_another_name_refuses(self):
        result, removed = self.run_case('progress_foreign_name')
        self.assertTrue(removed)
        self.assertFalse(result['container_absent'])
        self.assertTrue(result['error'])
        self.assertEqual(result['error_stage'], 'remove')
    def test_non_container_and_foreign_absence_diagnostics_refuse(self):
        for mode in ('file_error', 'foreign_missing', 'extra_output'):
            with self.subTest(mode=mode):
                result, removed = self.run_case(mode)
                self.assertFalse(removed)
                self.assertFalse(result['container_absent'])
                self.assertTrue(result['error'])
    def test_unrelated_removal_error_refuses(self):
        result, _ = self.run_case('denied')
        self.assertTrue(result['error'])
        self.assertFalse(result['container_absent'])
    def test_foreign_label_prevents_removal(self):
        result, removed = self.run_case('foreign')
        self.assertFalse(removed)
        self.assertTrue(result['error'])

if __name__ == '__main__':
    unittest.main()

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
 (root/'rm-called').write_text(json.dumps(sys.argv[1:]))
 if failure in ('removed', 'name_reused'):
  (root/'gone').touch();print('a'*64);sys.exit(0)
 if failure=='wrong_id_success':
  (root/'gone').touch();print('b'*64);sys.exit(0)
 if failure=='progress':
  (root/'progress').write_text('0');sys.stderr.write('Error response from daemon: removal of container '+'a'*64+' is already in progress');sys.exit(1)
 if failure=='progress_name':
  (root/'progress').write_text('0');sys.stderr.write('Error response from daemon: removal of container owned is already in progress');sys.exit(1)
 if failure.startswith('progress_subject:'):
  sys.stderr.write('Error response from daemon: removal of container '+failure.split(':',1)[1]+' is already in progress');sys.exit(1)
 if failure=='progress_renamed':
  (root/'name-gone').touch();sys.stderr.write('Error response from daemon: removal of container owned is already in progress');sys.exit(1)
 if failure.startswith('not_found'):
  (root/'gone').touch()
  target='owned' if 'by_name' in failure else 'a'*64
  sys.stderr.write('Error response from daemon: No such container: '+target+'\\n')
  sys.exit(0 if failure.endswith('exit0') else 1)
 sys.stderr.write('permission denied');sys.exit(1)
subject=sys.argv[-1]
if failure=='name_reused' and subject=='owned' and (root/'gone').exists():
 print(json.dumps([{'Id':'b'*64,'Name':'/owned','Config':{'Labels':{'agents-cloud.m3.executor':'foreign'}}}]))
 sys.exit(0)
if subject=='owned' and (root/'name-gone').exists():print('[]');sys.stderr.write('Error response from daemon: No such container: owned');sys.exit(1)
if (root/'progress').exists():
 count=int((root/'progress').read_text())+1;(root/'progress').write_text(str(count))
 if count>=2:(root/'gone').touch()
if (root/'gone').exists() or (failure=='id_absent_early' and subject=='a'*64):print('[]');sys.stderr.write('Error response from daemon: No such container: '+subject);sys.exit(1)
print(json.dumps([{'Id':'a'*64,'Name':'/renamed' if (root/'name-gone').exists() else '/owned','Config':{'Labels':{'agents-cloud.m3.executor':'foreign' if failure=='foreign' else 'token'}}}]))
if subject not in ('owned','a'*64):sys.exit(3)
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
            if (root / 'rm-called').exists():
                self.assertEqual(json.loads((root / 'rm-called').read_text()), ['rm', '-f', 'a' * 64])
            return json.loads((root / 'receipt').read_text()), (root / 'rm-called').exists()
    def test_removal_targets_only_the_inspected_id(self):
        result, called = self.run_case('removed')
        self.assertTrue(called and result['removed'] and result['container_absent'])
        self.assertFalse(result['error'])
    def test_reused_name_never_confirms_absence(self):
        result, called = self.run_case('name_reused')
        self.assertTrue(called and result['removed'])
        self.assertFalse(result['container_absent'])
        self.assertTrue(result['error'])
        self.assertEqual(result['error_stage'], 'verify_absence')
    def test_remove_reply_must_identify_the_inspected_container(self):
        for mode in ('not_found_by_name', 'not_found_by_name_exit0', 'wrong_id_success'):
            with self.subTest(mode=mode):
                result, called = self.run_case(mode)
                self.assertTrue(called and result['error'])
                self.assertFalse(result['removed'])
                self.assertFalse(result['container_absent'])
                self.assertEqual(result['error_stage'], 'remove')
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
    def test_pending_removal_of_another_subject_refuses(self):
        # Exact match only: no prefix, suffix, slash form, other ID or extra text.
        for subject in ('foreign', 'owne', 'owned2', '/owned', 'b' * 64, 'a' * 12, 'owned (forced)'):
            with self.subTest(subject=subject):
                result, removed = self.run_case('progress_subject:' + subject)
                self.assertTrue(removed)
                self.assertFalse(result['removed'])
                self.assertFalse(result['container_absent'])
                self.assertTrue(result['error'])
                self.assertEqual(result['error_stage'], 'remove')
    def test_name_absence_requires_inspected_id_absence(self):
        # Name gone while the inspected ID still exists under another name refuses.
        result, removed = self.run_case('progress_renamed')
        self.assertTrue(removed)
        self.assertFalse(result['container_absent'])
        self.assertTrue(result['error'])
        self.assertEqual(result['error_stage'], 'verify_absence')
    def test_docker29_forced_remove_of_missing_container_is_not_reported_removed(self):
        result, removed = self.run_case('not_found_exit0')
        self.assertTrue(removed)
        self.assertFalse(result['removed'])
        self.assertTrue(result['container_absent'])
        self.assertFalse(result['error'])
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

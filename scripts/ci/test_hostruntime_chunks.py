"""Offline checks for the Linux hostruntime partition and group runner."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name('hostruntime-chunks.sh').resolve()
MATRICES = ('TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary\n'
            'TestHostruntimeTransferProcessDeathAtEveryDurableOperation\n')


class Chunks(unittest.TestCase):
    def invoke(self, *args, data='', **settings):
        with tempfile.TemporaryDirectory() as root:
            go = Path(root) / 'go'
            go.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            go.chmod(0o700)
            env = dict(PATH=root + os.pathsep + os.environ['PATH'], **settings)
            return subprocess.run(['bash', str(SCRIPT), *args], env=env, input=data,
                                  text=True, capture_output=True, timeout=10)

    def test_partition_includes_fuzz_targets_and_split_matrices_once(self):
        result = self.invoke('check-list', data=MATRICES + 'FuzzExample\nTestCheckpointExample\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r'total\s+4\n')
        self.assertRegex(result.stdout, r'rest\s+1 top-level')

    def test_missing_matrix_and_duplicate_names_fail(self):
        for data in ('', MATRICES.splitlines()[0], MATRICES + 'TestX\nTestX\n'):
            with self.subTest(data=data):
                self.assertNotEqual(self.invoke('check-list', data=data).returncode, 0)

    def test_full_groups_refuse_sampling(self):
        for group in ('io-rest', 'death-b', 'transfer'):
            for var in ('SHAPEBOX_HJ_SEQUENCES', 'SHAPEBOX_HJ_STRIDE'):
                result = self.invoke('run', group, **{var: '3'})
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')

    def test_selection_cannot_be_overwritten(self):
        for arg in ('-skip', '--run=.', '-test.skip=.', '--test.list=.', '-args', '-fuzz=FuzzX'):
            self.assertEqual(self.invoke('run', 'rest', arg).returncode, 2)

    def test_all_groups_forward_exact_flags(self):
        groups = self.invoke('groups').stdout.splitlines()
        self.assertIn('io-rest', groups)
        for group in groups:
            with self.subTest(group=group):
                flags = self.invoke('args', group).stdout.splitlines()
                self.assertEqual(flags[0], '-run')
                result = self.invoke('run', group, '-count=1', '-timeout', '60m', SHAPEBOX_HJ_STRIDE='1')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(),
                                 ['test', *flags, '-count=1', '-timeout', '60m', './internal/hostruntime/'])


if __name__ == '__main__':
    unittest.main()

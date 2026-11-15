import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from checkpoint_io_reliability_fixture import (
    CheckpointIOCycles, MAX_RECORDS, RECORD_BYTES, WRITER_SCRIPT,
    continuity, expected_digest, observation, record,
)


class IOProofTests(unittest.TestCase):
    def sample(self, ack=3):
        digest = hashlib.sha256(b''.join(record(n) for n in range(1, ack + 1))).hexdigest()
        return '\n'.join(['72', '1234', 'abcdef01-1234-5678-9abc-def012345678', str(ack), digest, digest, '1800000000'])

    def test_exact_two_disk_prefix_and_live_identity(self):
        before = observation(self.sample())
        after = observation(self.sample(4))
        continuity(before, after)
        self.assertEqual(before['acknowledged_bytes_per_disk'], 3 * RECORD_BYTES)
        self.assertEqual(len(record(1)), RECORD_BYTES)

    def test_corrupt_missing_or_mixed_disk_prefix_refused(self):
        valid = self.sample().splitlines()
        for position in (4, 5):
            damaged = valid.copy()
            damaged[position] = expected_digest(2)
            with self.assertRaisesRegex(RuntimeError, 'disk prefix'):
                observation('\n'.join(damaged))
        for value in ('0', str(MAX_RECORDS), '-1', '3.0'):
            damaged = valid.copy(); damaged[3] = value
            with self.assertRaises(RuntimeError):
                observation('\n'.join(damaged))

    def test_restart_and_nonadvancement_refused(self):
        before = observation(self.sample())
        for field, value in [('pid', 73), ('start_ticks', 1235), ('boot_id', 'different'), ('ack', 3), ('unix_time', 1799999999)]:
            after = observation(self.sample(4)); after[field] = value
            with self.assertRaises(RuntimeError):
                continuity(before, after)

    def test_failed_sync_never_acknowledges_either_disk_prefix(self):
        # Exercise the real writer shell with only sync replaced. Failure of
        # either filesystem flush must terminate before publishing the ack.
        for failing_call in (1, 2):
            with self.subTest(failing_call=failing_call), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); tools = root / 'bin'; tools.mkdir()
                sync = tools / 'sync'
                sync.write_text('#!/bin/sh\nn=0; test ! -f "$TEST_SYNC_COUNT" || n=$(cat "$TEST_SYNC_COUNT"); n=$((n+1)); echo "$n" > "$TEST_SYNC_COUNT"; test "$n" -ne "$TEST_SYNC_FAIL"\n')
                sync.chmod(0o700)
                env = dict(os.environ, PATH=str(tools) + ':' + os.environ['PATH'],
                           AC_IO_ROOT_LOG=str(root/'root.log'), AC_IO_DATA_LOG=str(root/'data.log'),
                           AC_IO_CONTROL=str(root/'control'), AC_IO_MAX_RECORDS='2',
                           TEST_SYNC_COUNT=str(root/'sync-count'), TEST_SYNC_FAIL=str(failing_call))
                result = subprocess.run(['/bin/sh', '-c', WRITER_SCRIPT], env=env, capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root/'control.ack').exists())
                self.assertEqual((root/'root.log').read_bytes(), record(1))
                self.assertEqual((root/'data.log').exists(), failing_call == 2)

    def test_cycle_counter_cannot_silently_truncate_requested_run(self):
        progress = {}
        strategy = CheckpointIOCycles(cycles=100, execute=lambda *a: '', progress=progress)
        strategy.before = observation(self.sample())
        with patch.object(strategy, 'observe', return_value=observation(self.sample(4))):
            strategy.after_resume(0, {'generation': 2})
        self.assertFalse(progress['completed'])
        self.assertEqual(progress['verified_cycles'], 1)
        with self.assertRaisesRegex(RuntimeError, 'skipped or repeated'):
            strategy.suspend(2, None, {})
        self.assertFalse(progress['network_activity'])


if __name__ == '__main__':
    unittest.main()

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from checkpoint_io_reliability_fixture import (
    CheckpointIOCycles, MAX_RECORDS, RECORD_BYTES, WRITER_SCRIPT, WRITER_SCRIPT_SHA256,
    PROBE_SCRIPT, NETWORK_PROBE_SCRIPT,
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

    def network_sample(self, ack, limit=7):
        return self.sample(ack) + '\n' + '\n'.join([str(limit), WRITER_SCRIPT_SHA256, '1234'])

    def test_limit_is_an_exact_one_time_integer_before_launch(self):
        execute = Mock(side_effect=['1\n2', RuntimeError('lost launch reply')])
        strategy = CheckpointIOCycles(cycles=2, execute=execute, progress={})
        for bad in (None, True, 2.0, '10', -1, 0, 1, MAX_RECORDS + 1):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                strategy.configure_network_limit(bad)
        execute.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, 'lost launch reply'):
            strategy.suspend(0, None, {})
        with self.assertRaisesRegex(RuntimeError, 'already fixed'):
            strategy.configure_network_limit(4)
        for limit in (2, MAX_RECORDS):
            strategy = CheckpointIOCycles(cycles=2, execute=None, progress={})
            strategy.configure_network_limit(limit)
            self.assertEqual(strategy.progress['max_records'], limit)
            with self.assertRaisesRegex(RuntimeError, 'already fixed'):
                strategy.configure_network_limit(limit)

    def test_network_devices_bound_before_writer_start(self):
        execute = Mock(return_value='2\n1')
        strategy = CheckpointIOCycles(cycles=2, execute=execute, progress={})
        for bad in ({}, {'root': 1}, {'root': 1, 'data': 1}, {'root': 1, 'data': 0},
                    {'root': True, 'data': 2}, {'root': '1', 'data': 2}, {'root': 1, 'data': 2, 'extra': 3}):
            with self.subTest(bad=bad), self.assertRaisesRegex(RuntimeError, 'Invalid network I/O devices'):
                strategy.configure_network_limit(7, filesystem_devices=bad)
        devices = {'root': 1, 'data': 2}
        strategy.configure_network_limit(7, filesystem_devices=devices)
        devices.update(root=2, data=1)
        with self.assertRaisesRegex(RuntimeError, 'devices changed'):
            strategy.suspend(0, None, {})
        execute.assert_called_once_with(['/usr/bin/stat', '-c', '%d', '/var/lib', '/data'])

    def test_network_limit_changes_only_transient_environment_and_probe(self):
        scripts = []
        for network in (False, True):
            sample = self.network_sample if network else self.sample
            execute = Mock(side_effect=['1\n2', '', sample(3), '', sample(4), sample(6)])
            strategy = CheckpointIOCycles(cycles=2, execute=execute, progress={})
            if network:
                strategy.configure_network_limit(7, filesystem_devices={'root': 1, 'data': 2})
            cli = Mock(return_value={'checkpoint': {'id': 'same'}})
            with patch('checkpoint_io_reliability_fixture.time.time', return_value=1800000000):
                strategy.suspend(0, cli, {})
                strategy.after_resume(0, {'generation': 2})
            commands = [c.args[0] for c in execute.call_args_list]
            self.assertEqual(len(commands), 6)
            scripts.append(commands[1][-1])
            writer = scripts[-1].split("<<'IO_WRITER'\n")[1].split("IO_WRITER\n")[0]
            self.assertEqual(hashlib.sha256(writer.encode()).hexdigest(), WRITER_SCRIPT_SHA256)
            for index in (2, 4, 5):
                self.assertEqual(commands[index][-1], NETWORK_PROBE_SCRIPT if network else PROBE_SCRIPT)
            progress = strategy.progress
            self.assertEqual(progress['max_records'], 7 if network else MAX_RECORDS)
            self.assertEqual(progress['max_bytes_per_disk'], progress['max_records'] * RECORD_BYTES)
            for key in ('before', 'after'):
                row = progress['cycles'][0][key]
                self.assertEqual(row.get('max_records'), 7 if network else None)
                self.assertEqual(row.get('writer_script_sha256'), WRITER_SCRIPT_SHA256 if network else None)
        self.assertNotIn('--setenv', scripts[0])
        self.assertEqual(scripts[1], scripts[0].replace('systemd-run --quiet', 'systemd-run --quiet --setenv=AC_IO_MAX_RECORDS=7'))

    def test_network_probe_rejects_exhausted_or_changed_writer(self):
        for ack in (7, 8):
            with self.assertRaisesRegex(RuntimeError, 'budget exhausted'):
                observation(self.network_sample(ack), network_limit=7)
        for bad in (self.sample(), self.network_sample(3, 8), self.network_sample(3, '07'),
                    self.network_sample(3).replace(WRITER_SCRIPT_SHA256, '0' * 64),
                    self.network_sample(3) + '5', self.network_sample(3) + '\n1'):
            with self.assertRaisesRegex(RuntimeError, 'writer limit'):
                observation(bad, network_limit=7)

    def test_small_writer_cap_preserves_records_and_stops_at_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sync = root / 'sync'
            sync.write_text('#!/bin/sh\nexit 0\n')
            sync.chmod(0o700)
            env = dict(os.environ, PATH=tmp + ':' + os.environ['PATH'],
                       AC_IO_ROOT_LOG=str(root/'root.log'), AC_IO_DATA_LOG=str(root/'data.log'),
                       AC_IO_CONTROL=str(root/'control'), AC_IO_MAX_RECORDS='2')
            result = subprocess.run(['/bin/sh', '-c', WRITER_SCRIPT], env=env, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertEqual((root/'control.ack').read_text(), '2\n')
            for filename in ('root.log', 'data.log'):
                self.assertEqual((root/filename).read_bytes(), record(1) + record(2))


if __name__ == '__main__':
    unittest.main()

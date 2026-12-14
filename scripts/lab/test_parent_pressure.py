"""No host probes. All parent tools and procfs reads use synthetic data."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

import parent_pressure as command
from test_parent_capacity_coordinator import records
from test_parent_capacity_recheck import CI, GIB, ParentFixture, SAMPLE

MACHINE = 'a' * 32
BOOT = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
PRESSURE = (b'some avg10=2.34 avg60=56.78 avg300=100.00 total=123456\n'
            b'full avg10=0.01 avg60=0.11 avg300=0.00 total=10\n')


class PressureReadings(unittest.TestCase):
    def test_default_command_only_prints_plan(self):
        path = Path(command.__file__).resolve()
        result = subprocess.run([sys.executable, '-I', '-B', str(path)], timeout=15, check=True,
                                capture_output=True)
        self.assertEqual(json.loads(result.stdout), dict(mode='plan', scope=command.KIND,
                                                       units=['memory', 'io'], sources=command.sources()))
        self.assertFalse(result.stderr)
        with patch.object(command, 'execute', side_effect=AssertionError), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(command.main(['--run', 'private-input', 'private-pin']), 1)
            self.assertNotIn('private', err.getvalue())

    def test_reject_unsupported_pressure(self):
        for bad in (PRESSURE.replace(b'2.34', b'100.01'), PRESSURE.replace(b'2.34', b'NaN'),
                    PRESSURE.replace(b'full', b'some'), PRESSURE.splitlines()[0], PRESSURE * 2,
                    PRESSURE.replace(b'123456', str(1 << 64).encode())):
            with patch.object(command, 'read', return_value=bad):
                with self.assertRaises(command.recheck.StopWork):
                    command.pressure('memory')


class Measurement(ParentFixture):
    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.directory = self.parent.tmp
        self.approval = self.directory / 'approval.json'
        self.journal = self.directory / 'queue.jsonl'
        self.plan = dict(scope=command.KIND, sources=command.sources(), directory=str(self.directory),
                         machine_id=MACHINE, boot_id=BOOT, ci_uuid=CI, memory_floor_bytes=32*GIB,
                         not_before=now-10, expires_at=now+1200, max_gap_seconds=120, cleanup_seconds=60)
        self.pin = self.write_plan()
        self.inputs = {'/etc/machine-id': (MACHINE+'\n').encode(),
                       '/proc/sys/kernel/random/boot_id': (BOOT+'\n').encode(),
                       '/proc/pressure/memory': PRESSURE, '/proc/pressure/io': PRESSURE}
        self.probes = []
        original = command.read

        def fake_read(path, *args, **kwargs):
            if path == self.approval:
                return original(path, *args, **kwargs)
            self.probes.append(path)
            return self.inputs[path]

        mock = patch.object(command, 'read', side_effect=fake_read)
        mock.start()
        self.addCleanup(mock.stop)

    def write_plan(self):
        data = (json.dumps(self.plan)+'\n').encode()
        self.approval.write_bytes(data)
        self.approval.chmod(0o600)
        return hashlib.sha256(data).hexdigest()

    def test_end_to_end_and_replay(self):
        # Actual coordinator + M5 program running with fake virsh/df/qemu-img.
        result = command.execute(self.directory, self.pin)
        self.assertEqual(result['pressure']['memory']['some'],
                         dict(avg10_bp=234, avg60_bp=5678, avg300_bp=10000, total_us=123456))
        self.assertEqual(result['pressure']['io']['full']['avg10_bp'], 1)
        self.assertNotIn(MACHINE, json.dumps(result))
        self.assertNotIn(BOOT, json.dumps(result))
        self.assertNotIn(CI, json.dumps(result))
        rows = records(self.journal)
        self.assertEqual([x['event'] for x in rows], ['plan', 'intent', 'completed', 'intent',
                                                     'completed', 'settled', 'cleanup_handoff'])
        self.assertEqual(rows[-1]['completed'], ['memory', 'io'])
        with self.assertRaises(FileExistsError):
            command.execute(self.directory, self.pin)
        self.assertEqual(self.probes.count('/proc/pressure/io'), 1)

    def test_window_scope_pin_and_host(self):
        with patch.object(command.recheck, 'read_sample', side_effect=AssertionError):
            for change in (dict(scope='other'), dict(directory='/other'), dict(sources={}),
                           dict(boot_id=CI), dict(machine_id='f'*32), dict(unknown=1),
                           dict(not_before=int(time.time())+20), dict(expires_at=int(time.time())-1),
                           dict(expires_at=int(time.time())+48*3600), dict(memory_floor_bytes=0)):
                with patch.dict(self.plan, change), self.assertRaises(command.recheck.StopWork):
                    command.execute(self.directory, self.write_plan())
            self.write_plan()
            with self.assertRaises(command.recheck.StopWork):
                command.execute(self.directory, '0'*64)
            self.approval.chmod(0o644)
            with self.assertRaises(command.recheck.StopWork):
                command.execute(self.directory, self.pin)
            self.assertFalse(self.journal.exists())

    def test_revocation_between_samples(self):
        def revoke(_):
            self.approval.unlink()
            return SAMPLE

        with patch.object(command.recheck, 'read_sample', side_effect=revoke):
            with self.assertRaises(FileNotFoundError):
                command.execute(self.directory, self.pin)
        self.assertNotIn('/proc/pressure/memory', self.probes)
        self.assertEqual(records(self.journal)[-1]['completed'], [])

    def test_locked_request_stops_before_observation(self):
        fd = os.open(self.directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(command.recheck, 'read_sample', side_effect=AssertionError):
                with self.assertRaises(BlockingIOError):
                    command.execute(self.directory, self.pin)
            self.assertFalse(self.journal.exists())
        finally:
            os.close(fd)

    def test_cli_withholds_partial_results_on_source_drift(self):
        pins = command.sources()

        def sample(_):
            pins['observe.py'] = '0'*64
            return SAMPLE

        with patch.object(command, 'sys') as runtime, patch.object(command, 'sources', return_value=pins), \
                patch.object(command.recheck, 'read_sample', side_effect=sample), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            runtime.platform = 'linux'
            runtime.stderr = io.StringIO()
            status = command.main(['--approved-measurement', str(self.directory), self.pin])
        self.assertEqual(status, 1)
        self.assertEqual(runtime.stderr.getvalue(), 'parent measurement refused or incomplete\n')
        self.assertEqual(out.getvalue(), '')
        self.assertNotIn('/proc/pressure/memory', self.probes)
        self.assertEqual(records(self.journal)[-1]['completed'], [])

    def test_decline_stops_next_measurement(self):
        with patch.object(command.recheck, 'read_sample', side_effect=[SAMPLE, SAMPLE._replace(memory=1)]):
            with self.assertRaisesRegex(command.recheck.StopWork, 'available_memory'):
                command.execute(self.directory, self.pin)
        self.assertIn('/proc/pressure/memory', self.probes)
        self.assertNotIn('/proc/pressure/io', self.probes)
        self.assertEqual(records(self.journal)[-1]['completed'], ['memory'])

    def test_missing_pressure_hands_off(self):
        self.inputs['/proc/pressure/memory'] = b'unsupported\n'
        with patch.object(command.recheck, 'read_sample', return_value=SAMPLE):
            with self.assertRaisesRegex(command.recheck.StopWork, 'pressure_rows'):
                command.execute(self.directory, self.pin)
        self.assertEqual(records(self.journal)[-1]['uncertain'], 'memory')
        self.assertNotIn('/proc/pressure/io', self.probes)

    def test_settlement_must_confirm_capacity(self):
        with patch.object(command.recheck, 'read_sample', side_effect=[SAMPLE, SAMPLE, SAMPLE._replace(memory=1)]):
            with self.assertRaisesRegex(command.recheck.StopWork, 'available_memory'):
                command.execute(self.directory, self.pin)
        self.assertNotIn('settled', [r['event'] for r in records(self.journal)])


if __name__ == '__main__':
    unittest.main()

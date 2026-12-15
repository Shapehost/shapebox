"""Generate private controller records using the existing steps with fake IO."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
RUN = 'm1f-20261216-local'
NODE = 'a' * 32


def load(filename):
    spec = importlib.util.spec_from_file_location('fixture', HERE / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


live = load('m1_followon/m1f_live.py')
review = load('m1_revocation_receipts.py').review


class Receipts(unittest.TestCase):
    def records(self, second='2026-12-16T00:00:00.123456Z'):
        first = {'state': 'Revoked', 'sequence': 7, 'last_heartbeat': '2026-12-16T00:00:00.123456Z'}
        times = ['2026-12-16T00:00:01Z', '2026-12-16T00:00:02Z', '2026-12-16T00:02:02Z']
        with tempfile.TemporaryDirectory() as root, contextlib.redirect_stdout(io.StringIO()):
            s = live.Session({'RUN': RUN, 'NODE': NODE, 'LOG_DIR': root})
            s.node = iter([dict(first, state='Ready'), first, dict(first, last_heartbeat=second)]).__next__
            s.machines = lambda: []
            s.plan = lambda: {'machines': [], 'runtime_drained': True, 'retained_disks': 0}
            s.vm = lambda *args: {'node_id': NODE, 'revoked': True, 'reason': 'decommission'}
            with patch.object(live, 'utc_now', side_effect=times), patch.object(live.time, 'sleep') as sleep:
                self.assertEqual(live.step_revoke(s, NODE, NODE, True), 0)
                self.assertEqual(live.step_revoked(s, 120), 0)
                sleep.assert_called_once_with(120)
            return b''.join((Path(s.dir) / name).read_bytes() for name in ('revoke.sent', 'revoke.json', 'revoked.json'))

    def test_command(self):
        raw = self.records()
        for value, passed in [(raw, True), (raw + b'private data', False)]:
            p = subprocess.run([sys.executable, '-I', str(HERE / 'm1_revocation_receipts.py'), RUN, NODE],
                               input=value, capture_output=True, timeout=10)
            self.assertEqual(p.returncode, 0 if passed else 1)
            self.assertEqual(p.stderr, b'')
            self.assertEqual(json.loads(p.stdout), {'scope': 'r4_controller_records', 'passed': passed})

    def test_heartbeat_precision(self):
        # The controller's floating-point comparison reports a match for
        # these two instants. Preserve the original records and refuse them.
        self.assertFalse(review(self.records('2026-12-16T00:00:00.123456001Z'), RUN, NODE))
        self.assertTrue(review(self.records('2026-12-16T00:00:00.123456000+00:00'), RUN, NODE))

    def test_inconsistent_records(self):
        raw = self.records()
        self.assertTrue(review(raw, RUN, NODE))
        self.assertFalse(review(raw, RUN, 'b' * 32))
        self.assertFalse(review(raw, RUN + 'x', NODE))
        for old, new in [
            ('00:00:01Z', '00:00:00Z'), ('00:02:02Z', '00:02:01Z'), ('"wait_s": 120', '"wait_s": 1'),
            ('"pass"', '"uncertain"'), ('"runtime_drained": true', '"runtime_drained": 1'),
            ('"revoked": true', '"revoked": false'), ('"decommission"', '"other"'),
            ('"Revoked"', '"Revoked", "State": "Ready"'), ('"Revoked"', '"Ready"'), ('"heartbeat_valid": true', '"heartbeat_valid": false'),
            ('"wait_s": 120', '"wait_s": 1, "wait_s": 120'), ('"sequence": 7', '"sequence": 8'),
            ('"sequence": 7', '"sequence": true'), ('00:00:00.123456Z', '25:00:00.123456Z'),
            (RUN, RUN+'other'), (NODE, 'b' * 32),
        ]:
            with self.subTest(old=old, new=new):
                left, found, right = raw.rpartition(old.encode())
                self.assertTrue(found)
                self.assertFalse(review(left + new.encode() + right, RUN, NODE))
        for bad in (b'', raw[:-5], raw + raw, raw + b' ' * 65536, b'\xff'):
            self.assertFalse(review(bad, RUN, NODE))


if __name__ == '__main__':
    unittest.main()

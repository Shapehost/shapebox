"""Offline LW7 control-plane observer tests with a relocated lab and fake psql."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lw7_cp_format4 as cp
import test_lw_lab02_payloads as old
import test_lw_lab02_pins as pins


class Observer(unittest.TestCase):
    def setUp(self):
        self.raw = cp.SOURCE.read_bytes()
        self.candidate = cp.derive(self.raw).decode()
        override = patch.object(old, 'text', return_value=self.candidate)
        override.start()
        self.addCleanup(override.stop)
        self.fixture = old.LW7Fixture(self)
        self.db = 'ac_rn_' + 'a' * 12
        old.write(self.fixture.fake / 'dbs.txt', self.db + '\n')

    def observe(self, machines, code, **kwargs):
        result = self.fixture.run(cp.SOURCE.name, dict(MACHINES=','.join(machines), **kwargs))
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stderr, '')
        self.assertNotIn('private-marker', result.stdout)
        return result.stdout if code == 2 else json.loads(result.stdout)

    def test_source_and_query(self):
        book = 'docs/runbooks/lw7-oom-drill.md'
        published = pins.rows((pins.ROOT / book).read_text(), *pins.SECTIONS[book])
        self.assertEqual(published[cp.SOURCE.relative_to(pins.ROOT).as_posix()], cp.PIN)
        report = (pins.ROOT / 'docs/reports/format4-lab-payloads-2026-12-15.md').read_text()
        self.assertIn(hashlib.sha256(self.candidate.encode()).hexdigest(), report)
        with self.assertRaises(ValueError):
            cp.derive(self.raw + b' ')
        subprocess.run([old.BASH, '-n'], input=self.candidate, text=True, check=True)
        for text in (self.raw.decode(), self.candidate):
            self.assertIn('BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;', text)
            self.assertIn("ANY(:'machines'::text[])", text)
            self.assertIn('not lab02 (SMBIOS UUID)', text)
        self.assertEqual(self.raw.decode().split('BEGIN TRANSACTION')[1].split('COMMIT;')[0],
                         self.candidate.split('BEGIN TRANSACTION')[1].split('COMMIT;')[0])
        old.LW7CP.test_refusals(self)

    M1, M2 = old.ID1, old.ID2

    def test_duplicate_input_before_database_access(self):
        self.assertIn('duplicate', self.observe([self.M1, self.M2, self.M1], 2))
        self.assertEqual(self.fixture.calls(), [])

    def test_unordered_exact_match_and_exit_count(self):
        exits = [{'operation_id': f'{i:032x}', 'class': 'exited',
                  'first_recorded_at': '2026-12-15T11:00:00+00:00', 'recorded_at': '2026-12-15T11:00:01.12+00:00'}
                 for i in range(20)]
        rows = [{'id': self.M2, 'vmm_exits': []}, {'id': self.M1, 'vmm_exits': exits}]
        old.write(self.fixture.fake / 'rows.txt', json.dumps({'machines': rows, 'now': '2026-12-15T12:00:00Z'}))
        doc = self.observe([self.M1, self.M2], 0, DB=self.db)
        self.assertEqual(doc['observation'], 'complete')
        machine = doc['machines'][1]
        self.assertEqual((machine['vmm_exits_count'], len(machine['vmm_exits'])), (20, 16))

    def test_unexpected_or_malformed_results_do_not_publish_rows(self):
        a = {'id': self.M1, 'vmm_exits': []}
        b = {'id': self.M2, 'vmm_exits': []}
        extra = {'id': 'private-marker', 'vmm_exits': []}
        cases = [json.dumps({'machines': rows, 'now': '2026-12-15T12:00:00Z'}) for rows in
                 ([a], [a, a], [a, extra], [a, b, extra], [a, None], [a, dict(b, vmm_exits={})])]
        cases += ['private-marker', '{"machines":[],"machines":[]}', '[]']
        for text in cases:
            with self.subTest(text=text):
                old.write(self.fixture.fake / 'rows.txt', text)
                doc = self.observe([self.M1, self.M2], 3)
                self.assertEqual(doc['observation'], 'refused')
                self.assertNotIn('machines', doc)

    def test_invalid_query_time_and_exit_rows(self):
        now = '2026-12-15T12:00:00+00:00'
        valid = {'operation_id': self.M2, 'class': 'exited', 'first_recorded_at': now, 'recorded_at': now}
        for stamp, exits in [(None, []), ('invalid', []), (now, [None]), (now, [{}]),
                             (now, [dict(valid, recorded_at=None)]), (now, [dict(valid, operation_id='')]),
                             (now, [dict(valid, recorded_at='2026-12-15T11:59:59Z')]),
                             (now, [dict(valid, **{'class': 'unexpected'})] + [valid] * 16)]:
            with self.subTest(stamp=stamp, exits=exits):
                row = {'id': self.M1, 'vmm_exits': exits}
                old.write(self.fixture.fake / 'rows.txt', json.dumps({'machines': [row], 'now': stamp}))
                doc = self.observe([self.M1], 3)
                self.assertNotIn('machines', doc)
                self.assertNotIn('now', doc)

    def test_query_and_discovery_errors_are_private(self):
        old.write(self.fixture.bin / 'runuser', old.FAKE_RUNUSER.replace('machine_vmm_exits', 'private-marker'), 0o755)
        doc = self.observe([self.M1], 3)
        self.assertNotIn('psql_tail', doc)
        self.assertEqual(doc['problems'], ['query failed (psql exit 3)'])
        old.write(self.fixture.bin / 'runuser', '#!/bin/sh\necho private-marker >&2\nexit 1\n', 0o755)
        self.assertIn('database list unreadable', self.observe([self.M1], 2))


if __name__ == '__main__':
    unittest.main()

"""CKP-22 format 4 candidate. Run only on a relocated tree with fake commands."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ckp22_format4 as observer
import test_ckp22_lab02_observe as old
import test_ckp22_lab02_pins as pins

DATA = observer.install.DATA
LAB_DATA = observer.install.LAB_DATA
UNITS = ('shapebox-helper.service', 'shapebox-node.service')


def systemctl(load):
    return old.FAKE_SYSTEMCTL.replace('ActiveState=active', 'LoadState=' + load + r'\nActiveState=active')


class Fixture(old.Fixture):
    def cp(self, host_stack, node=True, machines=None, *, present=None):
        super().cp(host_stack, node, machines)
        if node:
            path = self.fake / 'rows.txt'
            rows = path.read_text().splitlines()
            i = next(i for i, line in enumerate(rows) if line.startswith('{'))
            result = json.loads(rows[i])
            result['node']['host_stack_present'] = host_stack is not None if present is None else present
            rows[i] = json.dumps(result)
            old.write(path, '\n'.join(rows) + '\n')


class Format4(unittest.TestCase):
    def setUp(self):
        self.original = observer.SOURCE.read_bytes()
        self.assertEqual(pins.rows(pins.RUNBOOK.read_text())[pins.PINNED[0]], observer.SOURCE_SHA256)

    def test_derivation_rejects_drift(self):
        for source, path in [(self.original + b' ', DATA), (self.original, LAB_DATA + '/'),
                             (self.original, old.STATE_M5), (self.original, '/tmp')]:
            with self.assertRaises(ValueError):
                observer.derive(source, path)

    def test_preserves_read_only_checks_and_stack_vectors(self):
        sql = old.sql_text()
        for data in (DATA, LAB_DATA):
            text = observer.derive(self.original, data).decode('ascii')
            self.assertEqual(subprocess.run([old.BASH, '-n'], input=text, text=True).returncode, 0)
            with self.subTest(data=data), patch.object(old, 'payload_text', return_value=text):
                presence = "   'host_stack_present', (n.capabilities->'host_stack') IS NOT NULL,\n"
                self.assertEqual(old.sql_text().count(presence), 1)
                self.assertEqual(old.sql_text().replace(presence, ''), sql)
                old.Text.test_sql_is_one_read_only_transaction_and_node_is_a_variable(self)
                old.Text.test_shell_part_has_no_mutating_command(self)
                old.Text.test_python_body_writes_nothing_and_opens_no_socket(self)
                self.ns = old.pure()
                self.assertEqual(self.ns['PROFILE'], '/etc/shapebox-services/smoke-profile.json')
                for name, pin in observer.install.RUNTIME_PINS.items():
                    self.assertEqual(self.ns[name.upper() + '_PIN'], pin)
                old.Pure.test_stack_sha256_vectors_shared_with_go(self)
                old.Pure.test_cpu_identity_vector_shared_with_go(self)

    def fixture(self, data):
        state = data + '/service-agent'
        f = Fixture(self, state)
        target = f.root / 'etc/shapebox-services/smoke-profile.json'
        target.parent.mkdir()
        (f.root / 'etc' / (Path(LAB_DATA).name + '-services') / target.name).rename(target)
        old.write(f.bin / 'systemctl', systemctl('loaded'), 0o755)
        return f, {'NODE': old.NODE, 'STATE': f.rel(state), 'DB': old.DB}

    def test_baseline_disappearing_after_stat_and_short_reads(self):
        for data in (DATA, LAB_DATA):
            text = observer.derive(self.original, data).decode('ascii')
            opening = "fd = os.open(bview['path'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)"
            reading = "part = os.read(fd, 4097 - len(raw))"
            self.assertEqual(text.count(opening), 1)
            self.assertEqual(text.count(reading), 1)
            with self.subTest(data=data):
                f, values = self.fixture(data)
                baseline = f.baseline()['stack_sha256']
                f.cp(old.status('sanctioned', baseline, baseline))
                with patch.object(old, 'payload_text', return_value=text.replace(opening, 'raise FileNotFoundError')):
                    doc = f.doc(values)
                    self.assertTrue(doc['baseline']['present'])
                    self.assertEqual(doc['decision']['observer']['state'], 'unverified')
                    self.assertFalse(doc['decision']['agree'])
                short = text.replace(reading, 'part = os.read(fd, min(7, 4097 - len(raw)))')
                with patch.object(old, 'payload_text', return_value=short):
                    self.assertTrue(f.doc(values)['decision']['agree'])

    def test_baseline_requires_a_real_utc_instant(self):
        for data in (DATA, LAB_DATA):
            text = observer.derive(self.original, data).decode('ascii')
            with self.subTest(data=data), patch.object(old, 'payload_text', return_value=text):
                f, values = self.fixture(data)
                baseline = f.baseline(sanctioned_at='2024-02-29T23:59:59.123456789+00:00')['stack_sha256']
                f.cp(old.status('sanctioned', baseline, baseline))
                self.assertTrue(f.doc(values)['decision']['agree'])
                for timestamp in ('2026-02-29T12:00:00Z', '2026-04-31T12:00:00Z', '2026-01-01T24:00:00Z',
                                  '2026-01-01T23:60:00Z', '2026-01-01T23:59:60Z'):
                    with self.subTest(timestamp=timestamp):
                        f.baseline(sanctioned_at=timestamp)
                        decision = f.doc(values)['decision']
                        self.assertFalse(decision['agree'])
                        self.assertEqual(decision['observer']['state'], 'unverified')
                        self.assertEqual(decision['observer']['refusal_reason'], 'host_stack_unverified')
                        self.assertIsNone(decision['observer']['baseline_sha256'])

    def test_explicit_json_null_is_a_reported_invalid_capability(self):
        for data in (DATA, LAB_DATA):
            text = observer.derive(self.original, data).decode('ascii')
            with self.subTest(data=data), patch.object(old, 'payload_text', return_value=text):
                f, values = self.fixture(data)
                absent = f.doc(values)['decision']['cp']
                self.assertIs(absent['reported'], False)
                self.assertNotIn('refusal_reason', absent)
                f.cp(None, present=True)
                cp = f.doc(values)['decision']['cp']
                self.assertIs(cp['reported'], True)
                self.assertIs(cp['valid'], False)
                self.assertEqual(cp['state'], 'unverified')
                self.assertEqual(cp['refusal_reason'], 'host_stack_unverified')
                f.cp(old.status('unbaselined'), present=False)
                self.assertEqual(f.doc(values, code=3)['observation'], 'refused')
                old.Fixture.cp(f, None)
                self.assertEqual(f.doc(values, code=3)['observation'], 'refused')

    def test_only_selected_mount_and_current_units(self):
        for data, other in ((DATA, LAB_DATA), (LAB_DATA, DATA)):
            text = observer.derive(self.original, data).decode('ascii')
            with self.subTest(data=data), patch.object(old, 'payload_text', return_value=text):
                f, values = self.fixture(data)
                for state in (other + '/service-agent', old.STATE_M5):
                    self.assertEqual(f.run(dict(values, STATE=f.rel(state))).returncode, 2)
                self.assertEqual(f.run(values, env={'FAKE_UID': '1000'}).returncode, 2)
                old.write(f.root / 'etc/hostname', 'other-host\n')
                self.assertEqual(f.run(values).returncode, 2)
                old.write(f.root / 'etc/hostname', 'agents-cloud-m0-02\n')
                self.assertFalse(f.calls())
                baseline = f.baseline()['stack_sha256']
                f.cp(old.status('sanctioned', baseline, baseline))
                before = f.tree()
                doc = f.doc(values)
                self.assertEqual(before, f.tree())
                self.assertEqual(doc['decision']['observer']['state'], 'sanctioned')
                self.assertTrue(doc['decision']['agree'])
                self.assertEqual(set(doc['units']), set(UNITS))
                self.assertEqual([cmd.split()[2] for cmd in f.calls() if cmd.startswith('systemctl show ')],
                                 list(UNITS))
                f.uname['release'] += '-changed'
                changed = f.doc(values)['decision']
                self.assertEqual(changed['observer']['changed_fields'], ['kernel'])
                self.assertFalse(changed['agree'])

    def test_mountinfo_uses_only_lf_and_ascii_space(self):
        for data in (DATA, LAB_DATA):
            text = observer.derive(self.original, data).decode('ascii')
            with self.subTest(data=data), patch.object(old, 'payload_text', return_value=text):
                f, values = self.fixture(data)
                table = f.root / 'proc/self/mountinfo'
                baseline = table.read_bytes()
                for space in ('\u2028'.encode(), '\u00a0'.encode(), b'\r', b'\xff'):
                    with self.subTest(space=space):
                        # A separator in a bind root must not hide the real target.
                        # A suffix on another target must not create an exact match.
                        table.write_bytes(baseline + b'90 22 0:5 /lab' + space + b'/fc ' + bytes(f.fc) +
                                          b' ro shared:1 - xfs /dev/vdb rw\n91 22 0:5 / ' + bytes(f.jailer) +
                                          space + b'suffix rw - xfs /dev/vdb rw\n')
                        artifacts = f.doc(values)['inputs']['artifacts']
                        self.assertIs(artifacts['firecracker']['mount_point'], True)
                        self.assertIs(artifacts['jailer']['mount_point'], False)

    def test_unreliable_mountinfo_refuses_without_claiming_absence(self):
        text = observer.derive(self.original, DATA).decode('ascii')
        with patch.object(old, 'payload_text', return_value=text):
            f, values = self.fixture(DATA)
            table = f.root / 'proc/self/mountinfo'
            baseline = table.read_bytes()
            for raw in (b'', baseline[:-1], baseline + b'malformed\n',
                        baseline + b'90 22 0:5 / relative rw - xfs /dev/vdb rw\n',
                        baseline + b'90 22 0:5 / /shift /target rw - xfs /dev/vdb rw\n',
                        baseline + b'90 22 0:5 / /target\x00 rw - xfs /dev/vdb rw\n'):
                with self.subTest(raw=raw):
                    table.write_bytes(raw)
                    doc = f.doc(values, code=3)
                    self.assertEqual(doc['observation'], 'refused')
                    self.assertEqual(doc['problems'], ['mountinfo: ValueError'])
                    for name in ('firecracker', 'jailer'):
                        self.assertIsNone(doc['inputs']['artifacts'][name]['mount_point'])

    def test_missing_unit_and_failed_query_refuse(self):
        text = observer.derive(self.original, DATA).decode('ascii')
        with patch.object(old, 'payload_text', return_value=text):
            f, values = self.fixture(DATA)
            old.write(f.bin / 'systemctl', systemctl('not-found'), 0o755)
            doc = f.doc(values, code=3)
            self.assertEqual(len(doc['problems']), 2)
            old.write(f.bin / 'systemctl', systemctl('loaded'), 0o755)
            (f.fake / 'rows.txt').unlink()
            doc = f.doc(values, code=3)
            self.assertNotIn('psql_tail', doc)
            self.assertNotIn('relation', str(doc))


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Tests for scripts/lab/release_n_migrations.py (LW1 migration-list assertion).

Python 3.9, standard library only. Run from scripts/lab:
  /usr/bin/python3 -I -B test_release_n_migrations.py
Fixture trees are temporary directories; the real tree is only read.
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))   # python3 -I leaves the script directory off sys.path

import release_n_migrations as tool  # noqa: E402

ROOT = LAB.parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixture(root, names, plan=None, embeds=None, version=None, checksums=None, consts=None, newest_bare=False):
    """A minimal source tree: migrations/<names> and a migrate.go naming them, laid out
    as migrations/migrate.go is (//go:embed + var, VersionNSHA256 constants, plan
    entries {N, "name", checksum, sql}). checksums overrides VersionNSHA256 values;
    consts adds or overrides raw constants; newest_bare names the last entry's
    checksum SHA256, as migrate.go does for the newest migration."""
    directory = Path(root) / 'migrations'
    directory.mkdir(parents=True)
    hashes = {}
    for name in names:
        data = ('-- %s\nSELECT 1;\n' % name).encode()
        (directory / name).write_bytes(data)
        hashes.setdefault(int(name[:4]), sha(data))
    if embeds is None:
        embeds = names
    if plan is None:
        plan = [(int(n[:4]), n[5:-4]) for n in names]
    last = max(v for v, *_ in plan) if plan else 0
    entries = []
    for item in plan:
        v, n = item[:2]
        chk = item[2] if len(item) > 2 else ('SHA256' if newest_bare and v == last else 'Version%dSHA256' % v)
        var = item[3] if len(item) > 3 else 'x%04d' % v
        entries.append((v, n, chk, var))
    constants = {('SHA256' if newest_bare and v == last else 'Version%dSHA256' % v): h for v, h in hashes.items()}
    for v, h in (checksums or {}).items():
        constants['Version%dSHA256' % v] = h
    constants.update(consts or {})
    go = ['package migrations', '', 'const Version int64 = %d' % (len(names) if version is None else version)]
    go += ['const %s = "%s"' % (k, h) for k, h in constants.items()]
    go.append('')
    for name in embeds:
        go += ['//go:embed %s' % name, 'var x%s string' % name[:4]]
    go += ['', 'func migrationPlan() []migration {',
           '\treturn []migration{' + ', '.join('{%d, "%s", %s, %s}' % e for e in entries) + '}', '}', '']
    (directory / 'migrate.go').write_text('\n'.join(go))
    return Path(root)


NAMES = ['0001_operations.sql', '0002_auth.sql', '0003_node_ca.sql']


def run_main(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = tool.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


def report(entries, applied=0, prebuild=False, slow=None):
    pending = [{'version': e['version'], 'name': e['name'], 'sha256': e['sha256']} for e in entries[applied:]]
    return {'schema': 'public', 'applied_version': applied, 'embedded_version': len(entries),
            'pending_migrations': pending, 'slow_migrations': [] if slow is None else slow, 'prebuild_recommended': prebuild}


class SourceListTests(unittest.TestCase):
    def test_this_tree_is_contiguous_and_matches_migrate_go(self):
        entries = tool.source_list(ROOT)
        self.assertEqual([e['version'] for e in entries], list(range(1, len(entries) + 1)))
        self.assertEqual(len(entries), len([n for n in os.listdir(ROOT / 'migrations') if n.endswith('.sql')]))
        for e in entries:
            self.assertEqual(e['sha256'], sha((ROOT / 'migrations' / e['file']).read_bytes()))
        # The runbook's table: 0076-0080 are the last five on this base.
        self.assertEqual(entries[75]['name'], 'node_certificate_issuer')

    def test_fixture_list_and_record(self):
        with tempfile.TemporaryDirectory() as d:
            entries = tool.source_list(fixture(d, NAMES))
            out = tool.record(entries)
            self.assertEqual((out['count'], out['first'], out['last'], out['last_name']), (3, 1, 3, 'node_ca'))
            expected = ''.join('%d %s %s\n' % (e['version'], e['name'], e['sha256']) for e in entries)
            self.assertEqual(out['list_sha256'], sha(expected.encode()))

    def test_duplicate_number_stops_and_names_both_files(self):
        with tempfile.TemporaryDirectory() as d:
            names = NAMES + ['0003_release_security_floor.sql']
            fixture(d, names, plan=[(1, 'operations'), (2, 'auth'), (3, 'node_ca')], embeds=NAMES)
            with self.assertRaises(tool.Refused) as caught:
                tool.source_list(d)
            self.assertIn('duplicate migration numbers 0003', str(caught.exception))
            self.assertIn('0003_node_ca.sql', str(caught.exception))
            self.assertIn('0003_release_security_floor.sql', str(caught.exception))

    def test_gap_and_late_start_refuse(self):
        for names in (['0001_a.sql', '0003_c.sql'], ['0002_b.sql', '0003_c.sql']):
            with tempfile.TemporaryDirectory() as d:
                fixture(d, names)
                with self.assertRaisesRegex(tool.Refused, 'not contiguous'):
                    tool.source_list(d)

    def test_unexpected_names_refuse(self):
        for bad in ('81_x.sql', '0004_Upper.sql', '0004-x.sql'):
            with tempfile.TemporaryDirectory() as d:
                fixture(d, NAMES)
                (Path(d) / 'migrations' / bad).write_text('x')
                with self.assertRaisesRegex(tool.Refused, 'unexpected migration file names'):
                    tool.source_list(d)

    def test_migrate_go_must_embed_and_plan_exactly_the_files(self):
        cases = [dict(embeds=NAMES[:2]), dict(embeds=NAMES + [NAMES[0]]),
                 dict(plan=[(1, 'operations'), (2, 'auth')]), dict(plan=[(1, 'operations'), (2, 'auth'), (3, 'other')]),
                 dict(plan=[(1, 'operations'), (2, 'auth'), (2, 'auth'), (3, 'node_ca')])]
        for case in cases:
            with tempfile.TemporaryDirectory() as d:
                fixture(d, NAMES, **case)
                with self.assertRaises(tool.Refused, msg=str(case)):
                    tool.source_list(d)

    def test_const_version_and_checksum_constants_must_match_the_files(self):
        with tempfile.TemporaryDirectory() as d:
            good = sha(('-- %s\nSELECT 1;\n' % NAMES[1]).encode())
            fixture(d, NAMES, checksums={2: good})
            self.assertEqual(len(tool.source_list(d)), 3)
        for case, message in ((dict(version=2), 'const Version 2 differs'), (dict(version=4), 'const Version 4 differs'),
                              (dict(checksums={2: '0' * 64}), 'differs from the file at 0002'),
                              (dict(checksums={9: '0' * 64}), 'differs from the file at 0009')):
            with tempfile.TemporaryDirectory() as d:
                fixture(d, NAMES, **case)
                with self.assertRaisesRegex(tool.Refused, message):
                    tool.source_list(d)

    def test_plan_entries_bind_their_own_checksum_constant_and_sql(self):
        # migrate.go names the newest checksum SHA256, not Version<N>SHA256.
        with tempfile.TemporaryDirectory() as d:
            fixture(d, NAMES, newest_bare=True)
            self.assertEqual(len(tool.source_list(d)), 3)
        for case, message in (
                # the newest entry's bare SHA256 drifted
                (dict(newest_bare=True, consts={'SHA256': '0' * 64}), 'entry 0003 checksum SHA256 differs'),
                # entry 2 points at entry 1's checksum constant
                (dict(plan=[(1, 'operations'), (2, 'auth', 'Version1SHA256'), (3, 'node_ca')]), 'entry 0002 checksum Version1SHA256'),
                # entry 3 points at entry 2's SQL
                (dict(plan=[(1, 'operations'), (2, 'auth'), (3, 'node_ca', 'Version3SHA256', 'x0002')]), 'entry 0003 uses x0002'),
                # a malformed entry the strict pattern would otherwise skip
                (dict(plan=[(1, 'operations'), (2, 'auth'), (3, 'node_ca', 'Version3SHA256', 'x0003, extra')]), 'is not \\{version'),
                # a referenced constant that is not declared
                (dict(plan=[(1, 'operations'), (2, 'auth'), (3, 'node_ca', 'Missing')]), 'entry 0003 checksum Missing')):
            with tempfile.TemporaryDirectory() as d:
                fixture(d, NAMES, **case)
                with self.assertRaisesRegex(tool.Refused, message, msg=str(case)):
                    tool.source_list(d)

    def test_list_writes_a_new_file_only(self):
        with tempfile.TemporaryDirectory() as d:
            fixture(d, NAMES)
            out = Path(d) / 'migrations.json'
            rc, stdout, _ = run_main('list', '--source', d, '--output', str(out))
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.read_text()), json.loads(stdout))
            self.assertEqual(oct(out.stat().st_mode & 0o777), '0o600')
            rc, _, err = run_main('list', '--source', d, '--output', str(out))
            self.assertEqual(rc, 2)
            self.assertIn('refused', err)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.entries = tool.source_list(fixture(Path(self.dir.name) / 'src', NAMES))
        self.list = Path(self.dir.name) / 'list.json'
        self.list.write_text(json.dumps(tool.record(self.entries)))

    def check(self, value, phase):
        path = Path(self.dir.name) / ('report-%s.json' % phase)
        path.write_text(json.dumps(value))
        return run_main('check-report', '--list', str(self.list), '--report', str(path), '--phase', phase)

    def test_fresh_database_before_start_passes(self):
        rc, out, err = self.check(report(self.entries), 'before-start')
        self.assertEqual(rc, 0, err)
        result = json.loads(out)
        self.assertEqual((result['applied_version'], result['pending_versions'], result['applied']), (0, [1, 2, 3], []))

    def test_real_registry_requires_complete_fresh_observations(self):
        entries = tool.identities(tool.source_list(ROOT), 'source')
        slow = dict(version=80, name='operation_scan_indexes', prebuild_recommended=False,
                    doc='docs/operator/upgrade.md#control-plane (migration 0080)',
                    advice='tables are below the threshold; migration 0080 is expected to fit its transaction ceiling',
                    tables=[dict(name=name, estimated_rows=0, row_threshold=n, over_threshold=False)
                            for name, n in [('operations', 2_000_000), ('operation_transitions', 10_000_000)]],
                    indexes=[dict(name=name, state='absent') for name in
                             ('operations_action_status', 'operations_created', 'operation_transitions_created')])
        age = dict(version=101, name='outbox_runtime_age', prebuild_recommended=False,
                   doc='docs/operator/upgrade.md#runtime-event-age-index-0101 (migration 0101)',
                   advice='tables are below the threshold; migration 0101 is expected to fit its transaction ceiling',
                   tables=[dict(name='outbox_events', estimated_rows=0, row_threshold=1_000_000, over_threshold=False)],
                   indexes=[dict(name='outbox_runtime_age', state='absent')])

        def check(items, source=entries[:100]):
            return tool.check_report(source, report(source, slow=items), 'before-start')

        self.assertEqual(check([slow, age], entries)['slow_versions'], [80, 101])
        for items in ([slow], [age, slow], [slow, slow], [slow, age, age],
                      [slow, dict(age, version=101.0)], [slow, dict(age, prebuild_recommended=True)],
                      [slow, dict(age, indexes=[dict(name='outbox_runtime_age', state='prebuilt')])],
                      [slow, dict(age, tables=[dict(age['tables'][0], row_threshold=999_999)])],
                      [slow, dict(age, tables=[dict(age['tables'][0], estimated_rows=1)])],
                      [slow, dict(age, statements=['unexpected'])]):
            with self.subTest(items=items), self.assertRaises(tool.Refused):
                check(items, entries)
        with self.assertRaises(tool.Refused):
            check([slow, age])

        self.assertEqual(check([slow])['slow_versions'], [80])
        tables, indexes = slow['tables'], slow['indexes']
        for items in ([], [slow, slow], [dict(slow, version=80.0)], [dict(slow, name='other')],
                      [dict(slow, advice='pre-build indexes')], [dict(slow, doc='other')],
                      [dict(slow, tables=None)], [dict(slow, indexes=[])], [dict(slow, statements=['unexpected'])],
                      [dict(slow, tables=tables[:1])], [dict(slow, indexes=indexes[:1]*3)],
                      [dict(slow, indexes=[dict(indexes[0], state='valid'), *indexes[1:]])],
                      *([dict(slow, tables=[dict(tables[0], **change), tables[1]])] for change in
                        [dict(estimated_rows=False), dict(row_threshold=1), dict(over_threshold=True), dict(estimated_rows=1)])):
            with self.subTest(items=items), self.assertRaises(tool.Refused):
                check(items)

    def test_after_start_records_the_applied_list(self):
        rc, out, err = self.check(report(self.entries, applied=3), 'after-start')
        self.assertEqual(rc, 0, err)
        result = json.loads(out)
        self.assertEqual([e['version'] for e in result['applied']], [1, 2, 3])
        self.assertEqual(result['applied_list_sha256'], tool.list_sha256(self.entries))

    def test_each_stop_condition_refuses(self):
        e = self.entries
        drift = report(e)
        drift['pending_migrations'][1]['sha256'] = '0' * 64
        dup = report(e)
        dup['pending_migrations'].append(dict(dup['pending_migrations'][0]))
        wrong_count = report(e)
        wrong_count['embedded_version'] = 4
        refused = report(e)
        refused['refused'] = 'x'
        busy = [{'version': 3, 'tables': [{'estimated_rows': 5}], 'indexes': [], 'prebuild_recommended': False}]
        prebuilt = [{'version': 3, 'tables': [], 'indexes': [{'state': 'prebuilt'}], 'prebuild_recommended': False}]
        not_pending = [{'version': 9, 'tables': [], 'indexes': [], 'prebuild_recommended': False}]
        cases = [(report(e, applied=1), 'before-start'), (drift, 'before-start'), (dup, 'before-start'),
                 (wrong_count, 'before-start'), (report(e, prebuild=True), 'before-start'), (refused, 'before-start'),
                 (report(e, slow=busy), 'before-start'), (report(e, slow=prebuilt), 'before-start'),
                 (report(e, slow=not_pending), 'before-start'),
                 (report(e, applied=2), 'after-start'), (report(e), 'after-start'),
                 (dict(report(e, applied=3), slow_migrations=[{'version': 3}]), 'after-start')]
        for value, phase in cases:
            rc, _, err = self.check(value, phase)
            self.assertEqual(rc, 2, (value, phase))
            self.assertIn('refused', err)

    def test_duplicate_keys_and_invalid_numbers_refuse(self):
        path = self.list.with_name('before.json')
        raw = json.dumps(report(self.entries))
        for value in (raw.replace('{"schema"', '{"schema":"other","schema"'),
                      raw.replace('"version": 1', '"version": 2, "version": 1'),
                      raw.replace('"applied_version": 0', '"applied_version": 0.0'),
                      '{"x": Infinity}', '{"x": NaN}', '{"x": 9223372036854775808}', '[' * 2000 + ']' * 2000):
            with self.subTest(value=value[:50]):
                path.write_text(value)
                with self.assertRaises(tool.Refused):
                    tool.load_json(path)

    def test_list_identity_requires_strict_types_and_consistent_metadata(self):
        original = self.list.read_text()
        for value in (original.replace('"count": 3', '"count": 3.0'),
                      original.replace('"first": 1', '"first": true'),
                      original.replace('"last": 3', '"last": 2'),
                      original.replace('"version": 1', '"version": true'),
                      original.replace('"version": 1', '"version": 2, "version": 1')):
            self.assertNotEqual(value, original)
            self.list.write_text(value)
            with self.assertRaises(tool.Refused):
                tool.load_list(self.list)

    def test_independent_list_pin_for_reports_and_ledger(self):
        pin = tool.list_sha256(self.entries)
        path = self.list.with_name('after.json')
        path.write_text(json.dumps(report(self.entries, applied=3)))
        rows = self.list.with_name('rows')
        commands = [('check-report', '--report', str(path), '--phase', 'after-start'),
                    ('ledger', '--rows', str(rows))]
        for altered in (False, True):
            if altered:
                self.entries[0]['sha256'] = '0' * 64
                self.list.write_text(json.dumps(tool.record(self.entries)))
            rows.write_text(''.join('%d|%s|%s\n' % (e['version'], e['name'], e['sha256']) for e in self.entries))
            for command in commands:
                args = (*command, '--list', str(self.list))
                rc, out, err = run_main(*args)
                self.assertEqual(rc, 0, err)
                self.assertIs(json.loads(out)['list_pin_verified'], False)
                rc, out, err = run_main(*args, '--list-sha256', pin)
                if altered:
                    self.assertEqual(rc, 2)
                    self.assertIn('independent migration pin', err)
                else:
                    self.assertEqual(rc, 0, err)
                    self.assertIs(json.loads(out)['list_pin_verified'], True)

    def test_tampered_list_file_refuses(self):
        value = json.loads(self.list.read_text())
        value['migrations'][0]['name'] = 'other'
        self.list.write_text(json.dumps(value))
        rc, _, err = self.check(report(self.entries), 'before-start')
        self.assertEqual(rc, 2)
        self.assertIn('list_sha256', err)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.entries = tool.source_list(fixture(Path(d) / 'src', NAMES))
        self.rows = ['%d|%s|%s' % (e['version'], e['name'], e['sha256']) for e in self.entries]

    def test_full_ledger_passes_and_records_the_list(self):
        out = tool.check_ledger(self.entries, tool.parse_rows('\n'.join(self.rows) + '\n'))
        self.assertTrue(out['fully_applied'])
        self.assertEqual(out['applied_list_sha256'], tool.list_sha256(self.entries))

    def test_duplicates_gaps_unknown_and_drift_refuse(self):
        e = self.entries
        cases = [self.rows + [self.rows[2]], [self.rows[0], self.rows[2]],
                 self.rows + ['4|extra|%s' % ('1' * 64)], [self.rows[0], '2|auth|%s' % ('2' * 64)],
                 [self.rows[0], '2|renamed|%s' % e[1]['sha256']], ['1|operations'], ['0' + self.rows[0]], ['9' * 5000 + self.rows[0]], []]
        for rows in cases:
            with self.assertRaises(tool.Refused, msg=rows):
                tool.check_ledger(e, tool.parse_rows('\n'.join(rows)))

    def test_duplicate_message_names_the_number(self):
        with self.assertRaisesRegex(tool.Refused, 'repeats migration numbers 0002'):
            tool.check_ledger(self.entries, tool.parse_rows('\n'.join(self.rows[:2] + [self.rows[1]])))


if __name__ == '__main__':
    unittest.main()

import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from failure_cp_summary import SECTIONS, capture, capture_failure

SCHEMA = 'node_smoke_0123456789ab'
# Go-only canonical PostgreSQL oracle: migrations/failure_cp_summary_integration_test.go
# executes these exact statements, so the Go suite needs no Python interpreter.
ORACLE = Path(__file__).parent / 'testdata/failure-cp-summary-statements.json'
PEER = '43b5f4c693c8f8860e81e78c9da25d19'


def fixture(name):
    fields = SECTIONS[name][2]
    row = {key: None for key in fields}
    if name == 'machines':
        row.update(id=PEER, desired_state='deleted', observed_state='stopped', current_operation_id='a' * 32, current_operation_status='succeeded')
    elif name == 'deletions':
        row.update(machine_id=PEER, operation_id='b' * 32, completed=False, operation_status='pending')
    elif name == 'machine_holds':
        row.update(machine_id=PEER, compute_held=False, disk_held=True, reservation_held=True)
    counts = {'total': 1, **{key: int(row[key] is True) for key in fields if key.endswith('_held')}}
    return json.dumps({'rows': [row], 'counts': counts})


class CaptureTests(unittest.TestCase):
    def sql(self, statement):
        self.assertIn('BEGIN TRANSACTION READ ONLY;', statement)
        self.assertIn("statement_timeout='1500ms'", statement)
        self.assertIn("lock_timeout='250ms'", statement)
        self.assertIn('LIMIT 32', statement)
        self.assertTrue(statement.endswith('COMMIT;'))
        for name, (table, _, _) in SECTIONS.items():
            if 'FROM ' + SCHEMA + '.' + table + ')' in statement:
                return fixture(name)
        self.fail('Unexpected query')

    def test_failed_peer_delete_preserves_states_and_holds_before_teardown(self):
        result = {'passed': False, 'error': 'Peer did not delete', 'cleanup_verified': True}
        capture_failure(result, self.sql, SCHEMA, True)
        summary = result['final_cp_failure_summary']
        self.assertTrue(summary['complete'])
        sections = summary['sections']
        self.assertEqual(sections['machines']['rows'][0]['observed_state'], 'stopped')
        self.assertEqual(sections['deletions']['rows'][0]['operation_status'], 'pending')
        self.assertEqual(sections['machine_holds']['counts']['disk_held'], 1)
        self.assertEqual(result['error'], 'Peer did not delete')
        self.assertTrue(result['cleanup_verified'])  # capture cannot rewrite cleanup evidence
        self.assertFalse(result['passed'])

    def test_partial_capture_failure_is_sanitized_and_later_sections_continue(self):
        def broken(statement):
            if SCHEMA + '.machine_deletions)' in statement:
                raise RuntimeError('postgres://secret password raw user payload')
            return self.sql(statement)
        summary = capture(broken, SCHEMA)
        self.assertFalse(summary['complete'])
        self.assertIn('checkpoint_holds', summary['sections'])
        self.assertEqual(summary['errors'], [{'section': 'deletions', 'reason': 'capture_failed'}])
        self.assertNotIn('secret', json.dumps(summary))

    def test_invalid_schema_and_success_never_query(self):
        def forbidden(_): self.fail('must not query')
        self.assertFalse(capture(forbidden, 'public; DROP SCHEMA public')['complete'])
        result = {'passed': True}
        capture_failure(result, forbidden, SCHEMA, True)
        capture_failure({'passed': False}, forbidden, SCHEMA, False)
        self.assertNotIn('final_cp_failure_summary', result)

    def test_oversized_or_extra_payload_is_not_retained(self):
        for raw in ('x' * 32769, json.dumps({'counts': {'total': 1}, 'rows': [{'payload': 'secret'}]})):
            summary = capture(lambda _: raw, SCHEMA)
            self.assertFalse(summary['complete'])
            self.assertEqual(summary['sections'], {})
            self.assertNotIn('secret', json.dumps(summary))

    def test_deadline_and_truncation_are_explicit(self):
        with patch('failure_cp_summary.time.monotonic', side_effect=[0, 21]):
            summary = capture(self.sql, SCHEMA)
        self.assertEqual(summary['errors'][0]['reason'], 'capture_deadline')
        def truncated(statement):
            data = json.loads(self.sql(statement)); data['counts']['total'] = 99
            return json.dumps(data)
        self.assertTrue(capture(truncated, SCHEMA)['sections']['machines']['truncated'])

    def test_capture_hook_precedes_teardown(self):
        from pathlib import Path
        source = Path(__file__).with_name('service_split_smoke.py').read_text()
        start = source.index('capture_failure(result, sql, schema, created)')
        self.assertLess(start, source.index("sql('DROP SCHEMA '"))
        self.assertLess(start, source.index('terminal_cleanup_failures = []'))

    def test_canonical_postgres_oracle_matches_generated_sql(self):
        statements = []
        def record(statement):
            statements.append(statement)
            return self.sql(statement)
        self.assertTrue(capture(record, SCHEMA)['complete'])
        self.assertEqual(len(statements), len(SECTIONS))
        oracle = {'schema': SCHEMA, 'sections': [
            {'name': name, 'fields': list(fields), 'statement': statement}
            for (name, (_, _, fields)), statement in zip(SECTIONS.items(), statements)]}
        encoded = json.dumps(oracle, indent=1) + '\n'
        if os.environ.get('FAILURE_CP_SUMMARY_WRITE_ORACLE') == '1':
            ORACLE.write_text(encoded)
        self.assertEqual(ORACLE.read_text(), encoded, 'regenerate with FAILURE_CP_SUMMARY_WRITE_ORACLE=1')


if __name__ == '__main__':
    unittest.main()

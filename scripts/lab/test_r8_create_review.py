"""Synthetic R8 failed-create observations. No host or journal access."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r8_create_review as check  # noqa: E402


STEPS = ('setup', 'copy', 'clone', 'root_verify', 'data_verify', 'sync')
MAX_MS = (2**63 - 1) // 1_000_000
# Match TestLaunchStageArtifactBreakdown, with a known entry budget.
ARTIFACT = dict(msg='runtime_artifacts_failed', path='start', step='data_verify',
                elapsed_ms=101, entry_budget_ms=90, unwind_ms=60000,
                setup_ms=15, copy_ms=4, clone_ms=22, root_verify_ms=11,
                data_verify_ms=23, sync_ms=26)
INTERVALS = dict(active_item='data', active_ms=23, longest_step='data_verify',
                 longest_item='data', longest_ms=23)
DETAILED = dict(ARTIFACT, **INTERVALS)
CREATE = dict(action='machine.create', status='failed', revision=1,
              watch_status='failed', watch_revision=1, desired='running', observed='stopped',
              started_receipt=False, cleanup_verified=True, guest_ready=False,
              compute_released=True, disk_released=False)
DELETE = dict(status='succeeded', receipt=True, resources_released=True, disk_absent=True,
              vmm=False, veth=False, namespace=False, cgroup=False)
ROW = dict(node_outcome='canceled', node_elapsed_ms=89832,
           artifact=ARTIFACT, create=CREATE, delete=DELETE)


def line(row):
    return json.dumps(row).encode() + b'\n'


class Review(unittest.TestCase):
    def invoke(self, raw, expected, args=()):
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(check.main(args, io.BytesIO(raw)), expected)
        if expected == 1:
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), 'Incomplete R8 create evidence. Preserve the private records.\n')
            return
        self.assertEqual(err.getvalue(), '')
        report = json.loads(out.getvalue())
        self.assertEqual(report['scope'], 'sanitized_create_observations_only')
        self.assertEqual(report['cause'], 'undetermined')
        self.assertIs(report['delete_authorized'], False)
        self.assertIs(report['complete'], expected == 0)
        return report

    def review(self, expected, **changes):
        row = dict(ROW, **changes)
        report = self.invoke(line(row), expected)
        if expected != 1:
            for field in ('node_outcome', 'node_elapsed_ms', 'artifact'):
                self.assertEqual(report[field], row[field])
            self.assertIs(report['deletion_observed'], row['delete'] is not None)

    def test_independent_window_includes_final_sweep(self):
        args = ['--window-ms', '90000']
        times = dict(create_verified_ns=89_900_000_000, delete_requested_ns=89_950_000_000,
                     delete_verified_ns=90_000_000_000)
        row = dict(ROW, timeline=times)
        self.assertNotIn('window_status', self.invoke(line(ROW), 0))
        self.invoke(line(row), 1)
        self.assertEqual(self.invoke(line(ROW), 2, args)['window_status'], 'unmeasured')
        # Both intervals fit individually even though their sum exceeds the window.
        self.assertEqual(self.invoke(line(row), 0, args)['window_status'], 'within')
        late = dict(row, timeline=dict(times, delete_verified_ns=90_000_000_001))
        self.assertEqual(self.invoke(line(late), 2, args)['window_status'], 'overrun')
        self.invoke(line(dict(row, artifact=None)), 2, args)
        self.invoke(line(dict(row, node_outcome='failure')), 2, args)
        pending = dict(ROW, delete=None, timeline=dict(times, delete_requested_ns=None, delete_verified_ns=None))
        self.assertEqual(self.invoke(line(pending), 2, args)['window_status'], 'incomplete')
        self.assertEqual(self.invoke(line(pending), 2, ['--window-ms', '80000'])['window_status'], 'overrun')
        self.invoke(line(dict(row, delete=None)), 1, args)

    def test_window_rejects_impossible_timestamps_and_bad_limits(self):
        args = ['--window-ms', '90000']
        times = dict(create_verified_ns=89_900_000_000, delete_requested_ns=89_950_000_000,
                     delete_verified_ns=90_000_000_000)
        row = dict(ROW, timeline=times)
        for changes in (dict(create_verified_ns=89_831_999_999), dict(delete_requested_ns=89_900_000_000),
                        dict(delete_verified_ns=89_950_000_000), dict(delete_verified_ns=89_949_999_999),
                        dict(delete_verified_ns=2**63), dict(delete_verified_ns=None), dict(private='detail')):
            self.invoke(line(dict(row, timeline=dict(times, **changes))), 1, args)
        for field in times:
            for bad in (True, float(times[field]), str(times[field])):
                self.invoke(line(dict(row, timeline=dict(times, **{field: bad}))), 1, args)
        self.invoke(line(dict(row, artifact=dict(ARTIFACT, unwind_ms=89800))), 1, args)
        for bad in ('', '0', '-1', '+1', '01', ' 1', '1.0', '１', str(MAX_MS + 1)):
            self.invoke(line(row), 1, ['--window-ms', bad])

    def test_node_and_helper_outcomes_are_independent(self):
        for node in ('canceled', 'failure'):
            for msg in ('runtime_artifacts_failed', 'runtime_artifacts_canceled'):
                for deleted in (True, False):
                    with self.subTest(node=node, msg=msg, deleted=deleted):
                        canceled = node == 'canceled' or msg == 'runtime_artifacts_canceled'
                        self.review(0 if canceled and deleted else 2, node_outcome=node,
                                    artifact=dict(ARTIFACT, msg=msg), delete=DELETE if deleted else None)
            self.review(2, node_outcome=node, artifact=None)
            self.review(2, node_outcome=node, artifact=None, delete=None)
        self.review(2, artifact=dict(ARTIFACT, entry_budget_ms=-1))
        self.review(0, artifact=dict(ARTIFACT, entry_budget_ms=0))
        self.review(0, artifact=dict(ARTIFACT, entry_budget_ms=90000))
        for bad in ('success', 'failed', 'cancelled', [], None):
            self.review(1, node_outcome=bad)
        for changes in (dict(path='resume'), dict(step='verify'), dict(step=[]),
                        dict(msg='runtime_artifacts_success'), dict(msg='runtime_artifacts_cancelled')):
            self.review(1, artifact=dict(ARTIFACT, **changes))

    def test_exact_legacy_or_complete_interval_record(self):
        for artifact in (ARTIFACT, DETAILED):
            self.review(0, artifact=artifact)
            self.review(2, artifact=artifact, delete=None)
            self.review(0, artifact=dict(artifact, msg='runtime_artifacts_canceled'), node_outcome='failure')
        for field in INTERVALS:
            with self.subTest(field=field):
                partial = DETAILED.copy()
                del partial[field]
                self.review(1, artifact=partial)
                self.review(1, artifact=dict(ARTIFACT, **{field: INTERVALS[field]}))
        self.review(1, artifact=dict(DETAILED, private_path='/private-detail'))
        raw = line(dict(ROW, artifact=DETAILED))
        self.invoke(raw.replace(b'"active_ms":', b'"active_ms": 23, "active_ms":'), 1)

    def test_failure_cannot_include_later_work(self):
        # The first copy precedes both disks. Even valid totals and item
        # names cannot place a data verification before that copy.
        self.review(1, artifact=dict(DETAILED, step='copy', active_item='firecracker', active_ms=4))
        self.review(1, artifact=dict(ARTIFACT, step='root_verify'))
        zero = dict.fromkeys((step + '_ms' for step in STEPS), 0)
        first = dict(DETAILED, **zero, elapsed_ms=0, step='copy', active_item='firecracker',
                     active_ms=0, longest_step='setup', longest_item='workspace', longest_ms=0)
        self.review(0, artifact=first)
        self.review(1, artifact=dict(first, longest_step='copy', longest_item='jailer'))
        self.review(1, artifact=dict(first, longest_step='setup', longest_item='root'))
        self.review(1, artifact=dict(first, elapsed_ms=1, clone_ms=1))
        self.review(1, artifact=dict(first, elapsed_ms=1, copy_ms=1))
        self.review(0, artifact=dict(first, elapsed_ms=1))
        self.review(1, artifact=dict(first, elapsed_ms=2))

    def test_disk_prefix_and_optional_initrd(self):
        zero = dict.fromkeys((step + '_ms' for step in STEPS), 0)
        event = dict(DETAILED, **zero, elapsed_ms=0, step='clone', active_item='root',
                     active_ms=0, longest_step='copy', longest_item='kernel', longest_ms=0)
        self.review(0, artifact=event)
        self.review(1, artifact=dict(event, longest_item='initrd'))
        self.review(1, artifact=dict(event, elapsed_ms=1, sync_ms=1))
        self.review(1, artifact=dict(event, elapsed_ms=1, clone_ms=1))
        self.review(0, artifact=dict(event, active_item='data', elapsed_ms=1, clone_ms=1))
        self.review(1, artifact=dict(event, active_item='data', elapsed_ms=1, data_verify_ms=1))
        self.review(0, artifact=dict(event, step='copy', active_item='initrd', elapsed_ms=3, copy_ms=3))
        self.review(0, artifact=dict(event, step='sync', active_item='directories', longest_item='initrd'))
        self.review(0, artifact=dict(event, step='setup', active_item='workspace',
                                     longest_step='sync', longest_item='directories'))

    def test_step_item_pairs(self):
        items = dict(setup=('workspace', 'root', 'data'),
                     copy=('firecracker', 'jailer', 'kernel', 'initrd'), clone=('root', 'data'),
                     root_verify=('root',), data_verify=('data',), sync=('root', 'data', 'directories'))
        zero = dict.fromkeys((step + '_ms' for step in STEPS), 0)
        base = dict(DETAILED, **zero, elapsed_ms=0, active_ms=0, longest_ms=0)
        for step, valid in items.items():
            for item in ('workspace', 'root', 'data', 'firecracker', 'jailer', 'kernel',
                         'initrd', 'directories', 'private-detail', None, [], {}):
                with self.subTest(step=step, item=item):
                    expected = 0 if item in valid else 1
                    self.review(expected, artifact=dict(base, step=step, active_item=item,
                                                        longest_step='setup', longest_item='workspace'))
                    self.review(expected, artifact=dict(base, longest_step=step, longest_item=item,
                                                        step='setup', active_item='workspace'))
        for value in (None, [], 'other'):
            self.review(1, artifact=dict(base, longest_step=value))

    def test_interval_bounds_and_repeated_items(self):
        for field in ('active_ms', 'longest_ms'):
            for bad in (True, False, None, '23', 23.0, -1, MAX_MS + 1):
                self.review(1, artifact=dict(DETAILED, **{field: bad}))
        # Only one data verification. Its interval must equal the total.
        self.review(1, artifact=dict(DETAILED, active_ms=22))
        self.review(1, artifact=dict(DETAILED, longest_ms=24))
        self.review(1, artifact=dict(DETAILED, active_ms=22, longest_ms=22))
        # A category total can exceed the longest individual interval.
        event = dict(DETAILED, step='sync', active_item='data', active_ms=3,
                     longest_step='sync', longest_item='root')
        self.review(0, artifact=event)
        self.review(1, artifact=dict(event, active_ms=4))
        self.review(0, artifact=dict(event, longest_item='data'))
        self.review(1, artifact=dict(event, longest_item='data', active_ms=4))
        self.review(1, artifact=dict(event, active_ms=24, sync_ms=47, elapsed_ms=122))
        self.review(1, artifact=dict(event, active_item='directories', longest_item='directories'))
        self.review(1, artifact=dict(DETAILED, step='copy', active_item='kernel', active_ms=5))

    def test_longest_bound_allows_rounded_submillisecond_intervals(self):
        zero = dict.fromkeys((step + '_ms' for step in STEPS), 0)
        event = dict(DETAILED, **zero, elapsed_ms=3, active_ms=0,
                     longest_step='copy', longest_item='firecracker', longest_ms=0)
        event['copy_ms'] = 3
        self.review(1, artifact=event)  # Only three copies before data verification.
        event.update(step='sync', active_item='directories')
        self.review(0, artifact=event)
        self.review(1, artifact=dict(event, elapsed_ms=4, copy_ms=4))
        event.update(step="data_verify", active_item="data", copy_ms=0, data_verify_ms=MAX_MS, elapsed_ms=MAX_MS, active_ms=MAX_MS,
                     longest_step='data_verify', longest_item='data', longest_ms=MAX_MS)
        self.review(0, artifact=event)

    def test_six_independently_rounded_steps(self):
        for difference in range(-1, 7):
            with self.subTest(difference=difference):
                self.review(0 if 0 <= difference <= 5 else 1,
                            artifact=dict(ARTIFACT, elapsed_ms=101 + difference))
        zero = dict.fromkeys((step + '_ms' for step in STEPS), 0)
        for step in STEPS:
            with self.subTest(step=step):
                # The last step may have taken less than a millisecond.
                event = dict(ARTIFACT, **zero, elapsed_ms=0, step=step, unwind_ms=0)
                self.review(0, artifact=event, node_elapsed_ms=0)
                event.update(elapsed_ms=MAX_MS, unwind_ms=MAX_MS)
                event[step + '_ms'] = MAX_MS
                self.review(0, artifact=event, node_elapsed_ms=MAX_MS)
                event[step + '_ms'] = event['elapsed_ms'] = MAX_MS + 1
                self.review(1, artifact=event)

    def test_exact_millisecond_types_and_bounds(self):
        for bad in (True, False, None, '1', 1.0, float('nan'), -1, MAX_MS + 1):
            self.review(1, node_elapsed_ms=bad)
            self.review(1, artifact=dict(ARTIFACT, unwind_ms=bad))
        for bad in (-2, 90001, False, 90.0, '90'):
            self.review(1, artifact=dict(ARTIFACT, entry_budget_ms=bad))
        for name, value in ARTIFACT.items():
            if name.endswith('_ms'):
                self.review(1, artifact=dict(ARTIFACT, **{name: float(value)}))
        self.review(1, artifact=dict(ARTIFACT, copy_ms=-1, clone_ms=27))

    def test_create_and_deletion_records_cannot_substitute_for_each_other(self):
        for section in ('create', 'delete'):
            for key, value in ROW[section].items():
                alternatives = (not value, int(value)) if type(value) is bool else (
                    (0, 2, True, 1.0) if type(value) is int else ('pending', 'machine.stop'))
                for other in alternatives:
                    with self.subTest(section=section, key=key, other=other):
                        self.review(1, **{section: dict(ROW[section], **{key: other})})
        self.review(1, create=None)
        self.review(1, create=dict(CREATE, disk_released=True), delete=None)
        self.review(1, create=dict(CREATE, cleanup_verified=False), artifact=None)

    def test_strict_shape_including_nested_objects(self):
        for section in (None, 'artifact', 'create', 'delete'):
            record = ROW if section is None else ROW[section]
            for key in record:
                with self.subTest(section=section, key=key):
                    changed = record.copy()
                    del changed[key]
                    self.invoke(line(changed if section is None else dict(ROW, **{section: changed})), 1)
            for key in ('operation_id', 'machine_id', 'error'):
                extra = dict(record, **{key: 'private-detail'})
                self.invoke(line(extra if section is None else dict(ROW, **{section: extra})), 1)
            first = next(iter(record))
            field = json.dumps(first).encode() + b': '
            repeated = field + json.dumps(record[first]).encode() + b', ' + field
            source = json.dumps(record).encode()
            self.invoke(line(ROW).replace(source, source.replace(field, repeated, 1), 1), 1)
        for section in ('artifact', 'create', 'delete'):
            for malformed in (True, [], 'private-detail'):
                self.review(1, **{section: malformed})

    def test_one_bounded_terminated_observation(self):
        raw = line(ROW)
        self.invoke(raw.rjust(check.MAX_LINE), 0)
        for malformed in (b'', b'[]\n', b'\xff\n', raw[:-1], raw + raw, raw + b'\n',
                          raw + b'private-detail', raw.rjust(check.MAX_LINE + 1),
                          b'[' * 1010 + b']' * 1010 + b'\n'):
            self.invoke(malformed, 1)
        self.invoke(raw, 1, ['private-detail'])


if __name__ == '__main__':
    unittest.main()

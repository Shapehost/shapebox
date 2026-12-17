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

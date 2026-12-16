"""Exercise the LW7 offline comparison on synthetic observer output."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lw7_review_exit as review

DB = 'ac_rn_' + 'a' * 12
NODE, A, B, OPA, OPB, OLD = [c * 32 for c in '123456']
T0, T1, T2 = ['2026-12-16T03:00:0%d.12+00:00' % n for n in range(3)]


def machine(mid, op):
    return dict(id=mid, operation_id=op, current_operation_id=op, node_id=NODE,
                observed_state='running', desired_state='running', vmm_exits=[], vmm_exits_count=0,
                reservation=dict(vcpus=1, memory_mib=768, disk_mib=4096, released_at=None))


def pair(case):
    before = dict(payload='lw7-cp-vmm-exit', version=1, database=DB, requested=[A, B], now=T0,
                  problems=[], observation='complete', machines=[machine(A, OPA), machine(B, OPB)])
    after = copy.deepcopy(before)
    after['now'] = T2
    after['machines'][0].update(vmm_exits_count=1, vmm_exits=[
        dict(operation_id=OPA, first_recorded_at=T1, recorded_at=T2, **{'class': review.CLASSES[case]})])
    return before, after


class Comparison(unittest.TestCase):
    def test_both_cases_and_pruned_previous_start(self):
        for case in review.CLASSES:
            before, after = pair(case)
            previous = dict(after['machines'][0]['vmm_exits'][0], operation_id=OLD,
                            first_recorded_at=T0, recorded_at=T0)
            before['machines'][0].update(vmm_exits_count=1, vmm_exits=[previous])
            after['machines'].reverse()
            for doc in (before, after):
                next(row for row in doc['machines'] if row['id'] == A)['operation_id'] = OLD
            review.review(before, after, case, DB, NODE, A, OPA, B, OPB)

    def test_stale_history_can_only_be_pruned(self):
        before, after = pair('leaf')
        previous = dict(after['machines'][0]['vmm_exits'][0], operation_id=OLD,
                        first_recorded_at=T0, recorded_at=T0)
        after['machines'][1].update(vmm_exits_count=1, vmm_exits=[previous])
        with self.assertRaises(ValueError):
            review.review(before, after, 'leaf', DB, NODE, A, OPA, B, OPB)
        before['machines'][1].update(vmm_exits_count=1, vmm_exits=[previous.copy()])
        review.review(before, after, 'leaf', DB, NODE, A, OPA, B, OPB)
        previous['class'] = 'requested_stop'
        with self.assertRaises(ValueError):
            review.review(before, after, 'leaf', DB, NODE, A, OPA, B, OPB)
        before['machines'][1]['vmm_exits'][0]['class'] = previous['class'] = 'invalid'
        with self.assertRaises(ValueError):
            review.review(before, after, 'leaf', DB, NODE, A, OPA, B, OPB)

    def test_refusals(self):
        for mutate in (
            lambda d, a, b, e: d.update(database='ac_rn_' + 'b' * 12),
            lambda d, a, b, e: d.update(observation='refused'),
            lambda d, a, b, e: d.update(requested=[A, A]),
            lambda d, a, b, e: b.update(id=A),
            lambda d, a, b, e: b.update(node_id=OLD),
            lambda d, a, b, e: b.update(current_operation_id=OLD),
            lambda d, a, b, e: a.update(observed_state='stopped'),
            lambda d, a, b, e: b.update(desired_state='stopped'),
            lambda d, a, b, e: a.update(reservation=None),
            lambda d, a, b, e: a['reservation'].update(released_at=T1),
            lambda d, a, b, e: b['reservation'].update(memory_mib=1),
            lambda d, a, b, e: b['reservation'].update(vcpus=True),
            lambda d, a, b, e: a.update(vmm_exits_count=17),
            lambda d, a, b, e: e.update(operation_id=OLD),
            lambda d, a, b, e: e.update(first_recorded_at=T0),
            lambda d, a, b, e: e.update(recorded_at=T0),
            lambda d, a, b, e: d.update(now=T1),
            lambda d, a, b, e: e.update({'class': 'oom_killed_ancestor'}),
            lambda d, a, b, e: b.update(vmm_exits_count=1, vmm_exits=[dict(e, operation_id=OPB)]),
            lambda d, a, b, e: a.update(vmm_exits_count=2, vmm_exits=[e, e]),
        ):
            before, after = pair('leaf')
            victim, peer = after['machines']
            mutate(after, victim, peer, victim['vmm_exits'][0])
            with self.subTest(line=mutate.__code__.co_firstlineno), self.assertRaises((ValueError, TypeError)):
                review.review(before, after, 'leaf', DB, NODE, A, OPA, B, OPB)

    def test_cli_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            before, after = Path(tmp) / 'before', Path(tmp) / 'after'
            for path, data in zip((before, after), pair('leaf')):
                path.write_text(json.dumps(data))
            args = [sys.executable, '-IB', review.__file__, 'leaf', '--before', before, '--after', after,
                    '--database', DB, '--node', NODE, '--victim', A, '--victim-op', OPA,
                    '--peer', B, '--peer-op', OPB]
            subprocess.run(args, check=True, capture_output=True)
            after.write_text('{"database":"private-marker",' + after.read_text()[1:])
            result = subprocess.run(args, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b'private-marker', result.stderr + result.stdout)


if __name__ == '__main__':
    unittest.main()

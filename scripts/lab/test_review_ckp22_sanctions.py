"""Synthetic G2 receipt comparisons only. No shell, database or host access."""

import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import review_ckp22_sanctions as check


DATA = '/var/lib/shapebox'
LAB = '/var/lib/agents-cloud'
RUN = 'ckp22-20261216-demo'
NODE, PLAN, STACK = 'a' * 32, 'b' * 64, 'c' * 64
BOOT, ALT, BACK = [c * 8 + ('-' + c * 4) * 3 + '-' + c * 12 for c in '123']
TIME = '2026-12-16T13:02:54Z'


def pins(data=DATA, scope='BK'):
    args = ['--scope', scope, '--run', RUN, '--node', NODE, '--data', data,
            '--plan-sha', PLAN, '--stack-sha', STACK, '--boot-b', BOOT]
    if scope == 'BK':
        args.extend(['--boot-disarm', ALT, '--boot-rearm', BACK])
    return args


def records(data=DATA):
    result = []
    for mode, boot in zip(('arm', 'unchanged', 'disarm', 'rearm'), (BOOT, BOOT, ALT, BACK)):
        receipt = dict(version=1, status='armed', stack_sha256=STACK, changed_fields=[],
                       sanctioned_at=TIME, baseline_path=data + '/service-agent/host-stack-baseline.json')
        if mode == 'unchanged':
            receipt.update(status='unchanged', previous_stack_sha256=STACK)
        if mode == 'disarm':
            receipt.update(status='disarmed', previous_stack_sha256=STACK,
                           sanctioned_at='0001-01-01T00:00:00Z', stack_sha256='')
        if mode == 'rearm':
            receipt.update(sanctioned_at='2026-12-16T13:02:21Z')
        result.append(dict(run=RUN, node=NODE, mode=mode, boot_id=boot,
                           plan_file_sha256=PLAN, receipt=receipt))
    return result


class Sanctions(unittest.TestCase):
    def compare(self, entries, args=None, match=False):
        raw = entries if isinstance(entries, bytes) else json.dumps(entries).encode()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = check.main(args if args is not None else pins(), io.BytesIO(raw))
        self.assertEqual(status, 0 if match else 1)
        if match:
            self.assertEqual(err.getvalue(), '')
            self.assertEqual(out.getvalue(), 'CKP-22 offline receipt comparison matched scope '
                             + ('B' if len(entries) == 2 else 'BK') + '\n')
        else:
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), 'CKP-22 offline receipt comparison refused\n')

    def test_scopes_and_layouts(self):
        for data in (DATA, LAB):
            self.compare(records(data), pins(data), True)
            self.compare(records(data)[:2], pins(data, 'B'), True)

    def test_phase_count_and_order(self):
        a, b, d, r = records()
        for rows in ([a, b], [a, b, d], [a, a, d, r], [a, b, r, d], [a, b, d, r, r], [b, a, d, r]):
            self.compare(rows)
        self.compare(records(), pins(scope='B'))
        self.compare([a, b], pins(scope='B') + ['--boot-disarm', ALT])
        self.compare(records(), pins()[:-2])

    def test_installation_and_boot_pins(self):
        for index in range(4):
            for field, value in [('node', '0' * 32), ('run', RUN + 'x'),
                                 ('plan_file_sha256', STACK), ('boot_id', ALT if index != 2 else BOOT),
                                 ('unreviewed', None)]:
                rows = records()
                rows[index][field] = value
                self.compare(rows)
        self.compare(records(LAB))
        for bad in (BOOT, ALT, 'bad', '0' * 8 + '-0000-0000-0000-' + '0' * 12):
            rows = records()
            rows[3]['boot_id'] = bad
            self.compare(rows, pins()[:-1] + [bad])
        self.compare(records(), pins() + ['--run', RUN])
        self.compare(records(), pins() + ['--extra', 'private'])

    def test_receipt_shape_and_continuity(self):
        for index in range(4):
            for field, value in [('version', True), ('version', 1.0), ('version', 2),
                                 ('baseline_path', '/wrong'), ('changed_fields', ['kernel']),
                                 ('previous_stack_sha256', PLAN), ('status', 'ok'),
                                 ('stack_sha256', PLAN), ('sanctioned_at', '2026-02-29T01:00:00Z')]:
                rows = records()
                rows[index]['receipt'][field] = value
                self.compare(rows)
        for index in (1, 2):
            rows = records()
            rows[index]['receipt']['sanctioned_at'] = '2026-12-16T13:02:55Z'
            self.compare(rows)

    def test_strict_bounded_input(self):
        raw = json.dumps(records()).encode()
        for bad in (raw + b'{}', raw + b'\xff', b'null', b'[null,null,null,null]', b'[' * 5000,
                    raw.replace(b'"mode":', b'"mode":"arm","mode":', 1),
                    raw.replace(b'"version":', b'"version":1,"version":', 1),
                    raw.replace(b'"version": 1', b'"version": NaN', 1),
                    raw.ljust(check.LIMIT + 1)):
            self.compare(bad)
        stream = io.BytesIO(raw.ljust(check.LIMIT + 20))
        with self.assertRaises(ValueError):
            check.review(stream, scope='BK', run=RUN, node=NODE, data=DATA, plan_sha=PLAN,
                         stack_sha=STACK, boot_b=BOOT, boot_disarm=ALT, boot_rearm=BACK)
        self.assertEqual(stream.tell(), check.LIMIT + 1)


if __name__ == '__main__':
    unittest.main()

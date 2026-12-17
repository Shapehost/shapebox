#!/usr/bin/env python3
"""Check M3 runner pins and the fresh-cycle operator setting offline.

The separate publication change fills both pending rows, updates the
operator setting and sets AWAITING to False. The imports stay pinned
throughout. Use --require-published before staging and verify the source
merge separately. This check never imports or executes the runner.
"""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / 'docs/runbooks'
AWAITING = False
HEADING = '### Current runner pins'
STEP = '## E. Step-3 rerun on the fresh installation (rerun 9)'
FILES = ('scripts/lab/persistent_user_workflow.py',
         'scripts/lab/test_persistent_user_workflow.py',
         'scripts/lab/desktop_fixture.py',
         'scripts/lab/file_stream_browser_fixture.py',
         'scripts/lab/browser_machine_fixture.py',
         'scripts/lab/linux_product_fixture.py')


def section(text, heading):
    lines = text.splitlines()
    if lines.count(heading) != 1:
        raise AssertionError('expected exactly one ' + heading)
    body = []
    for line in lines[lines.index(heading) + 1:]:
        if line.startswith('#'):
            break
        body.append(line)
    return '\n'.join(body)


def check(runbook, cycle, digests, awaiting):
    current = section(runbook, HEADING)
    if ('**AWAITING ' in current) != awaiting:
        raise AssertionError('runner publication notice disagrees with pin status')
    pins = list(digests)
    if awaiting:
        pins[:2] = ['AWAITING', 'AWAITING']
    table = ['| File | SHA-256 |', '| --- | --- |']
    table.extend('| `%s` | `%s` |' % (path, pin) for path, pin in zip(FILES, pins))
    # The first row supplies RUNNER_SHA256. Never use a historical table
    # or accept a reordered, split or partially published current table.
    rows = [line for line in current.splitlines() if line.lstrip().startswith('|')]
    if rows != table or '\n'.join(table) not in current:
        raise AssertionError('current M3 runner table differs from expected paths, order or file hashes')
    operator = section(cycle, STEP)
    if operator.count('RUNNER_SHA256=') != 1 or '`RUNNER_SHA256=%s`' % pins[0] not in operator:
        raise AssertionError('fresh-cycle RUNNER_SHA256 must match the first current pin')


def check_checkout(require_published=False):
    if require_published and AWAITING is not False:
        raise AssertionError('M3 runner pins still awaiting publication')
    digests = [hashlib.sha256((ROOT / path).read_bytes()).hexdigest() for path in FILES]
    check((DOCS / 'm3-loopback-origin.md').read_text(encoding='utf-8'),
          (DOCS / 'm3-lab02-fresh-cycle.md').read_text(encoding='utf-8'), digests, AWAITING)


class M3RunnerPins(unittest.TestCase):
    def setUp(self):
        self.hashes = [hashlib.sha256(path.encode()).hexdigest() for path in FILES]
        self.rows = ['| `%s` | `%s` |' % pair for pair in zip(FILES, self.hashes)]
        self.table = '| File | SHA-256 |\n| --- | --- |\n' + '\n'.join(self.rows)
        self.current = HEADING + '\n' + self.table
        self.cycle = STEP + '\n`RUNNER_SHA256=%s`' % self.hashes[0]
        self.pending = self.current.replace(HEADING, HEADING + '\n**AWAITING publication.**')
        for digest in self.hashes[:2]:
            self.pending = self.pending.replace(digest, 'AWAITING')
        self.held = self.cycle.replace(self.hashes[0], 'AWAITING')

    def test_checkout(self):
        check_checkout()
        if AWAITING:
            with self.assertRaisesRegex(AssertionError, 'awaiting publication'):
                check_checkout(require_published=True)
        else:
            check_checkout(require_published=True)

    def test_partial_publication_or_changed_bytes(self):
        check(self.pending, self.held, self.hashes, True)
        check(self.current, self.cycle, self.hashes, False)
        for i, digest in enumerate(self.hashes[:2]):
            mixed = self.pending.replace(self.rows[i].replace(digest, 'AWAITING'), self.rows[i])
            cycle = self.cycle if i == 0 else self.held
            with self.assertRaises(AssertionError):
                check(mixed, cycle, self.hashes, True)
        with self.assertRaises(AssertionError):
            check(self.pending, self.held, self.hashes, False)
        for i in range(len(FILES)):
            changed = self.hashes.copy()
            changed[i] = '0' * 64
            with self.assertRaises(AssertionError, msg=FILES[i]):
                check(self.current, self.cycle, changed, False)
            if i >= 2:
                with self.assertRaises(AssertionError, msg=FILES[i]):
                    check(self.pending, self.held, changed, True)

    def test_only_one_complete_ordered_current_table(self):
        historical = '### Historical runner pins\n' + self.table + '\n'
        check(historical + self.current, self.cycle, self.hashes, False)
        for bad in (HEADING, self.current + '\n' + HEADING,
                    self.current.replace(self.rows[1], ''),
                    self.current + '\n' + self.rows[0],
                    self.current + '\n| `extra.py` | `AWAITING` |',
                    self.current.replace(self.table, '### Historical pins\n' + self.table),
                    self.current.replace('\n'.join(self.rows), '\n'.join(reversed(self.rows)))):
            with self.assertRaises(AssertionError):
                check(historical + bad, self.cycle, self.hashes, False)

    def test_fresh_cycle_requires_one_matching_assignment(self):
        for bad in (self.held, self.cycle.replace(self.hashes[0], self.hashes[1]),
                    self.cycle + '\n`RUNNER_SHA256=AWAITING`',
                    self.cycle.replace(STEP, STEP + '\n## F. Next step')):
            with self.assertRaises(AssertionError):
                check(self.current, bad, self.hashes, False)


if __name__ == '__main__':
    if sys.argv[1:] == ['--require-published']:
        try:
            check_checkout(require_published=True)
        except (AssertionError, OSError) as exc:
            sys.exit(str(exc))
        print('M3 runner publication bytes match. Verify merge ancestry separately.')
    else:
        unittest.main()

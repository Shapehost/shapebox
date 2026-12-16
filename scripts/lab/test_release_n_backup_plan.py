"""Offline G-DR1 comparison tests using the synthetic release-N build."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_backup_plan as tool  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402


def encoded(obj):
    return tool.record_text(obj).encode()


def write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return fixtures.sha(raw)


class BackupPlan(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        cfg, host = stack.enter_context(fixtures.setup())
        record = fixtures.tool.build(cfg, host)
        pin = fixtures.sha(encoded(record))
        checked = fixtures.tool.check_release(cfg, host, pin)
        self.plan = tool.installer.layout(checked, dict(record_sha256=pin, restore=False,
                                          guest_agent_sha256='a'*64, artifacts={}), dict(expected_node_id='c'*32))
        self.plan['approval_sha256'] = 'b'*64
        self.directory = cfg.tools.resolve() / 'input'
        self.directory.mkdir(mode=0o700)
        self.report = self.directory / 'installer.json'
        self.policy = self.directory / 'budget.json'
        self.pin = self.write_review(self.plan)
        self.budget = dict(rev=cfg.rev, record_sha256=pin,
                           retention=dict(daily=2, weekly=0, max_total_bytes=2 << 30,
                                          max_deletions_per_run=16, keep_failed_attempts=2),
                           entry_bytes=1 << 30, staging_bytes=2 << 30,
                           free_bytes=5 << 30, reserve_bytes=1 << 30)
        self.budget_pin = write(self.policy, encoded(self.budget))

    def write_review(self, plan):
        pin = fixtures.sha(encoded(plan))
        write(self.report, encoded(dict(plan, review_sha256=pin)))
        return pin

    def check(self, accepted=False, pin=None, budget_pin=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                patch('subprocess.Popen', side_effect=AssertionError('unexpected command')):
            result = tool.main(['--fixture', str(self.directory), '--review-sha256', pin or self.pin,
                                '--budget-sha256', budget_pin or self.budget_pin])
        if accepted:
            self.assertEqual((result, err.getvalue()), (0, ''))
            return json.loads(out.getvalue())
        self.assertEqual((result, out.getvalue(), err.getvalue()), (2, '', 'offline backup plan refused\n'))

    def test_exact_schedule_and_replay(self):
        expected = (LAB / 'testdata/release_n_backup_schedule.json').read_bytes()
        before = {p: p.read_bytes() for p in self.directory.iterdir()}
        plan = self.check(True)
        self.assertEqual(self.check(True), plan)
        self.assertEqual({p: p.read_bytes() for p in self.directory.iterdir()}, before)
        self.assertIs(plan['applicable'], False)
        self.assertEqual(plan['review_sha256'], self.pin)
        self.assertEqual(plan['budget_sha256'], self.budget_pin)
        self.assertEqual(plan['record_sha256'], self.budget['record_sha256'])
        self.assertEqual(plan['capacity']['required_free_bytes'], 5 << 30)
        self.assertEqual(plan['packaging_sha256'], tool.FORMAT4_UNIT_PINS)
        self.assertEqual(plan['binaries'], self.plan['control_plane']['binaries'])
        self.assertEqual(encoded(plan['schedule']), expected)
        self.assertEqual(plan['schedule_sha256'], fixtures.sha(expected))
        self.assertIn('distinct database snapshot_at UTC dates', plan['outstanding'][-1])

    def test_pins_and_installer_layout(self):
        self.check(pin='0'*64)
        self.check(budget_pin='0'*64)
        for key, value in [('rev', 'f'*40), ('record_sha256', 'f'*64),
                           ('scope', 'offline-format4-dr-identity'), ('applicable', 0)]:
            self.check(pin=self.write_review(dict(self.plan, **{key: value})))
        for key in ('service', 'timer'):
            changed = copy.deepcopy(self.plan)
            changed['control_plane']['packaging_sha256']['share/systemd/shapebox-control-plane-backup.' + key] = 'f'*64
            self.check(pin=self.write_review(changed))
        changed = copy.deepcopy(self.plan)
        binaries = changed['control_plane']['binaries']
        binaries['/opt/agents-cloud/bin/vmctl'] = binaries.pop('/opt/shapebox/bin/shapebox')
        self.check(pin=self.write_review(changed))
        # A self-consistent rehash cannot replace the independent review pin.
        self.write_review(dict(self.plan, archive_sha256='9'*64))
        self.check()

    def test_explicit_bounds_and_capacity(self):
        for key, value in [('daily', 1), ('daily', 367), ('weekly', -1), ('weekly', 521),
                           ('weekly', False), ('max_deletions_per_run', 0), ('max_deletions_per_run', 1025),
                           ('keep_failed_attempts', 0), ('keep_failed_attempts', 33),
                           ('max_total_bytes', (2 << 30)-1), ('max_total_bytes', 1 << 63),
                           ('offsite', 'private-marker')]:
            with self.subTest(key=key, value=value):
                policy = dict(self.budget['retention'], **{key: value})
                self.check(budget_pin=write(self.policy, encoded(dict(self.budget, retention=policy))))
        for key, value in [('free_bytes', (5 << 30)-1), ('entry_bytes', (1 << 30)+1),
                           ('staging_bytes', 1 << 30), ('staging_bytes', (2 << 30)-1), ('entry_bytes', True),
                           ('reserve_bytes', 0), ('free_bytes', 1 << 63), ('key', 'private-marker')]:
            with self.subTest(key=key):
                self.check(budget_pin=write(self.policy, encoded(dict(self.budget, **{key: value}))))
        for key in self.budget:
            short = self.budget.copy()
            del short[key]
            self.check(budget_pin=write(self.policy, encoded(short)))

    def test_malformed_and_oversize(self):
        for raw in (b'{', b'null', b'{"rev":"private-marker",' + encoded(self.budget)[1:],
                    encoded(self.budget).replace(b'"weekly": 0', b'"weekly": -0'),
                    encoded(self.budget).replace(b'"daily": 2', b'"daily": 2.0'),
                    encoded(self.budget) + b' '*4096):
            self.check(budget_pin=write(self.policy, raw))
        write(self.policy, encoded(self.budget))
        write(self.report, self.report.read_bytes() + b' ')
        self.check()

    def test_private_inputs_only(self):
        self.directory.chmod(0o755)
        self.check()
        self.directory.chmod(0o700)
        self.report.chmod(0o644)
        self.check()
        self.report.chmod(0o400)
        self.check(True)
        extra = self.directory / 'private-marker'
        extra.touch()
        self.check()
        extra.unlink()
        linked = self.directory.parent / 'linked'
        os.link(self.report, linked)
        self.check()
        self.report.unlink()
        self.report.symlink_to(linked)
        self.check()


if __name__ == '__main__':
    unittest.main()

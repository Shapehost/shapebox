"""Format 4 observers with relocated files, fake commands and loopback HTTP only."""

import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lw_observers_format4 as current
import test_lw_lab02_lw4 as ops
import test_lw_lab02_payloads as old
import test_lw_lab02_pins as pins


class Observers(unittest.TestCase):
    def setUp(self):
        self.payloads = current.candidates()
        replacement = patch.object(old, 'text', lambda name: self.payloads[name].decode())
        replacement.start()
        self.addCleanup(replacement.stop)

    def test_pins_and_layout(self):
        published = {}
        for book, (heading, expected) in pins.SECTIONS.items():
            published.update(pins.rows((pins.ROOT / book).read_text(), heading, expected))
        root = current.ROOT
        cgroup = '/sys/fs/cgroup/system.slice/' + current.HELPER
        self.assertIn(f'const DelegatedCgroupRoot = "{cgroup}"',
                      (root / 'internal/hostruntime/cgroup.go').read_text())
        self.assertIn('helperCgroupRoot = hostruntime.DelegatedCgroupRoot',
                      (root / 'cmd/node-agent/system.go').read_text())
        installer = (current.LAB / 'release_n_lab02_install_v4.py').read_text()
        self.assertIn(f"cgroup_root='{cgroup}'", installer)
        self.assertIn(f"'units': {[current.HELPER, current.NODE]}", installer)
        self.assertIn('configRoot + "/smoke-profile.json"',
                      (root / 'internal/serviceinstall/host_stack.go').read_text())
        for name, digest in current.SOURCES.items():
            self.assertEqual(published['scripts/lab/lw_lab02/' + name], digest)
            raw = (old.DIR / name).read_bytes()
            for wrong, data in [(name, raw + b' '), ('lw7-memory-max.sh', raw)]:
                with self.assertRaises(ValueError):
                    current.derive(wrong, data)
            subprocess.run([old.BASH, '-n'], input=self.payloads[name], check=True)
            body = old.python_body(name)
            ast.parse(body)
            for forbidden in ('os.O_WRONLY', 'os.O_RDWR', 'O_CREAT', 'os.kill', 'os.unlink', 'shell=True'):
                self.assertNotIn(forbidden, body)
            self.assertEqual(raw.split(b'set -u\n')[1].split(b'python3 -I')[0],
                             self.payloads[name].split(b'set -u\n')[1].split(b'python3 -I')[0])
        old.LW6Text.test_nft_is_only_listed_and_nothing_is_written(self)

    def ops_fixture(self):
        f = ops.Ops10Fixture(self)
        group = f.root / 'sys/fs/cgroup/system.slice' / old.HELPER_UNIT
        group.rename(group.with_name(current.HELPER))
        old.write(f.bin / 'systemctl', ops.FAKE_SYSTEMCTL.replace(old.HELPER_UNIT, current.HELPER), 0o755)
        return f

    def test_nonfinite_metrics_are_unknown(self):
        f = self.ops_fixture()
        gauge = 'shapebox_node_helper_goroutines'
        f.dev = {gauge: float('inf'), 'shapebox_node_helper_open_fds': float('nan')}
        f.extra = 'shapebox_node_relay_unknown -Inf\nshapebox_node_helper_launches_total NaN\n'
        doc = f.observe()
        json.dumps(doc, allow_nan=False)
        self.assertFalse(doc['all_match'])
        self.assertIsNone(doc['first_scrape'][gauge])
        self.assertIsNone(doc['relay']['shapebox_node_relay_unknown'])
        self.assertIsNone(doc['launch']['shapebox_node_helper_launches_total'])
        self.assertEqual({row['series'] for row in doc['comparisons'] if row['result'] == 'nan'}, set(f.dev))

    def test_loopback_metrics(self):
        f = self.ops_fixture()
        self.assertTrue(f.observe()['all_match'])
        self.assertTrue(f.observe(code=2, METRICS='localhost:9465').startswith('refused:'))
        shutil.copytree(f.root / 'proc/777', f.root / 'proc/778')
        # Both endpoints return identical values but belong to different helpers.
        old.write(f.bin / 'systemctl', """#!/bin/sh
if [ -f "$FAKE/once" ]; then echo 778; else echo 777; touch "$FAKE/once"; fi
""", 0o755)
        self.assertIn('helper changed', f.observe(code=3)['failure'])
        paths = []

        def redirect(handler):
            paths.append(handler.path)
            handler.send_response(302 if handler.path == '/metrics' else 404)
            handler.send_header('Location', '/elsewhere')
            handler.end_headers()

        with patch.object(f.server.RequestHandlerClass, 'do_GET', redirect):
            self.assertEqual(f.observe(code=3)['observation'], 'refused')
        self.assertEqual(paths, ['/metrics'])

    def network_fixture(self):
        f = old.LW6Fixture(self)
        profile = f.root / current.CONFIG.lstrip('/') / 'smoke-profile.json'
        profile.parent.mkdir()
        original, = list((f.root / 'etc').glob('*/smoke-profile.json'))
        original.rename(profile)
        return f, profile, original

    def test_claim_read_requires_a_bounded_regular_file(self):
        f, profile, _ = self.network_fixture()
        claim = Path(json.loads(profile.read_text())['workspace']) / 'persistent-network' / (old.ID1 + '.active.json')
        exact = claim.read_bytes().ljust(1 << 16)
        claim.write_bytes(exact)
        doc = old.LW6Run.observe(self, f, (old.ID1,))
        self.assertEqual(doc['claims'][0]['claim']['sha256'], hashlib.sha256(exact).hexdigest())
        claim.write_bytes(exact + b'!')
        doc = old.LW6Run.observe(self, f, (old.ID1,), code=3)
        self.assertIsNone(doc['claims'][0]['claim'])
        claim.unlink()
        os.mkfifo(claim)
        result = f.run(current.NET, {'IDS': old.ID1}, timeout=15)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIsNone(json.loads(result.stdout)['claims'][0]['claim'])

    def test_network_claims(self):
        f, profile, original = self.network_fixture()
        ids = (old.ID1, old.ID2)
        before = profile.read_bytes()
        doc = old.LW6Run.observe(self, f, ids)
        self.assertEqual(doc['observation'], 'complete')
        self.assertEqual(len(doc['claims']), 2)
        self.assertEqual(profile.read_bytes(), before)
        profile.rename(original)
        profile.symlink_to(original)
        refused = old.LW6Run.observe(self, f, ids, code=3)
        self.assertIsNone(refused['listing']['workspace'])

    def memory_fixture(self):
        f = old.LW7Fixture(self)
        f.h.rename(f.slice / current.HELPER)
        f.unit(current.HELPER, dict(old.RUNNING, LoadState='loaded'))
        f.unit(current.NODE, dict(old.RUNNING, LoadState='loaded', MainPID='4300'))
        return f

    def test_journal_limit_cannot_hide_a_late_event(self):
        f = self.memory_fixture()
        journal = f.fake / 'journal_kernel.txt'
        event = 'Killed process 42'
        journal.write_text(('\n' + event).rjust(8 << 20))
        doc = old.LW7Observe.observe(self, f)
        self.assertEqual(doc['journal']['kernel_oom']['count'], 1)
        journal.write_text(' ' * (8 << 20) + event)
        refused = old.LW7Observe.observe(self, f, code=3)
        self.assertEqual(refused['observation'], 'refused')
        self.assertIn('kernel journal: output over 8 MiB', refused['problems']['items'])

    def test_journal_deadline_after_pipe_closes(self):
        f = self.memory_fixture()
        self.payloads[current.MEM] = self.payloads[current.MEM].replace(b'= 20, 64, 300,', b'= 1, 64, 300,')
        old.write(f.bin / 'journalctl', """#!/usr/bin/python3
import os, sys, time
if '-k' in sys.argv:
    os.close(1)
    time.sleep(3)
""", 0o755)
        refused = old.LW7Observe.observe(self, f, code=3)
        self.assertIn('kernel journal: TimeoutExpired', refused['problems']['items'])

    def test_memory_and_units(self):
        f = self.memory_fixture()
        before = f.tree()
        doc = old.LW7Observe.observe(self, f)
        self.assertEqual(doc['observation'], 'complete')
        self.assertEqual(doc['units']['helper']['OOMPolicy'], 'continue')
        self.assertEqual(doc['units']['node']['MainPID'], '4300')
        calls = f.calls()
        for unit in (current.HELPER, current.NODE):
            self.assertTrue(any(line.startswith('journalctl -u ' + unit + ' ') for line in calls))
        self.assertEqual(before, f.tree())
        f.unit(current.NODE, dict(old.RUNNING, LoadState='not-found'))
        self.assertEqual(old.LW7Observe.observe(self, f, code=3)['observation'], 'refused')


if __name__ == '__main__':
    unittest.main()

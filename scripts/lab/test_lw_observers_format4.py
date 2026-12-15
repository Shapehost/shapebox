"""Format 4 observers with relocated files, fake commands and loopback HTTP only."""

import ast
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

    def test_loopback_metrics(self):
        f = ops.Ops10Fixture(self)
        group = f.root / 'sys/fs/cgroup/system.slice' / old.HELPER_UNIT
        group.rename(group.with_name(current.HELPER))
        old.write(f.bin / 'systemctl', ops.FAKE_SYSTEMCTL.replace(old.HELPER_UNIT, current.HELPER), 0o755)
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

    def test_network_claims(self):
        f = old.LW6Fixture(self)
        ids = (old.ID1, old.ID2)
        profile = f.root / current.CONFIG.lstrip('/') / 'smoke-profile.json'
        profile.parent.mkdir()
        original, = list((f.root / 'etc').glob('*/smoke-profile.json'))
        original.rename(profile)
        before = profile.read_bytes()
        doc = old.LW6Run.observe(self, f, ids)
        self.assertEqual(doc['observation'], 'complete')
        self.assertEqual(len(doc['claims']), 2)
        self.assertEqual(profile.read_bytes(), before)
        profile.rename(original)
        profile.symlink_to(original)
        refused = old.LW6Run.observe(self, f, ids, code=3)
        self.assertIsNone(refused['listing']['workspace'])

    def test_memory_and_units(self):
        f = old.LW7Fixture(self)
        f.h.rename(f.slice / current.HELPER)
        f.unit(current.HELPER, dict(old.RUNNING, LoadState='loaded'))
        f.unit(current.NODE, dict(old.RUNNING, LoadState='loaded', MainPID='4300'))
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

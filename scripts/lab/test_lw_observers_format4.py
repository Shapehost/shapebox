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

    def test_duplicate_gauge_cannot_replace_unknown(self):
        f = self.ops_fixture()
        gauge = 'shapebox_node_helper_goroutines'
        f.dev = {gauge: float('nan')}
        f.extra = gauge + ' 41\n'
        doc = f.observe(code=3)
        self.assertIn('duplicate metric', doc['failure'])
        self.assertNotIn('all_match', doc)

    def test_duplicate_filesystem_labels(self):
        f = self.ops_fixture()
        for volumes in (f'state={f.rt},state={f.state}', f'{f.fs()},runtime={f.rt}'):
            with self.subTest(volumes=volumes):
                self.assertIn('duplicate filesystem', f.observe(code=2, FILESYSTEMS=volumes))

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
        # The historical fixture uses pre-format-4 limit names. Ordinary starts
        # record host_ifindex and omit both restore-specific TAP identity fields.
        directory = Path(json.loads(profile.read_text())['workspace']) / 'persistent-network'
        for index, cid in enumerate((old.ID1, old.ID2), 20):
            path = directory / (cid + '.active.json')
            claim = json.loads(path.read_text())
            del claim['tap_mac']
            claim['host_ifindex'] = index
            claim['limits'] = {'egress_kbps': 50000, 'ingress_kbps': 100000, 'egress_packets_per_second': 20000,
                               'new_connections_per_second': 100, 'max_connections': 1024}
            path.write_text(json.dumps(claim))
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

    def test_duplicate_outer_index(self):
        f, profile, _ = self.network_fixture()
        links = f.fake / 'ns/host/ip_link_show.json'
        rows = json.loads(links.read_text())
        rows[2]['ifindex'] = rows[1]['ifindex']
        links.write_text(json.dumps(rows))
        path = Path(json.loads(profile.read_text())['workspace']) / 'persistent-network' / (old.ID2 + '.active.json')
        path.write_text(json.dumps(dict(json.loads(path.read_text()), host_ifindex=rows[1]['ifindex'])))
        doc = old.LW6Run.observe(self, f, (old.ID1, old.ID2), code=3)
        self.assertEqual(doc['observation'], 'refused')

    def test_network_claim_bindings(self):
        f, profile, _ = self.network_fixture()
        path = Path(json.loads(profile.read_text())['workspace']) / 'persistent-network' / (old.ID1 + '.active.json')
        claim = json.loads(path.read_text())
        restored = dict(claim, tap_ifindex=3, tap_mac='06:00:fc:00:01:01')
        path.write_text(json.dumps(restored))
        observed = old.LW6Run.observe(self, f, (old.ID1,))['claims'][0]['claim']
        self.assertEqual(observed['limits'], claim['limits'])
        self.assertEqual(observed['tap_ifindex'], 3)
        for label, change in (
                ('wrong link', dict(claim, host_ifindex=21)),
                ('wrong slot', dict(claim, slot=2)),
                ('missing index', dict(claim, tap_mac=restored['tap_mac'])),
                ('missing mac', dict(claim, tap_ifindex=3)),
                ('wrong mac', dict(restored, tap_mac='06:00:fc:00:02:01')),
                ('wrong index', dict(restored, tap_ifindex=4)),
                ('wrong version', dict(claim, version=True)),
                ('missing limits', dict(claim, limits={})),
                ('unknown limit', dict(claim, limits=dict(claim['limits'], unknown=1))),
                ('empty limit', dict(claim, limits=dict(claim['limits'], ingress_kbps=0))),
                ('boolean limit', dict(claim, limits=dict(claim['limits'], new_connections_per_second=True))),
                ('oversized limit', dict(claim, limits=dict(claim['limits'], max_connections=65537)))):
            with self.subTest(case=label):
                path.write_text(json.dumps(change))
                ids = (old.ID1, old.ID2) if label == 'wrong slot' else (old.ID1,)
                self.assertEqual(old.LW6Run.observe(self, f, ids, code=3)['observation'], 'refused')
        path.write_text('{"slot":2,' + json.dumps(claim)[1:])
        self.assertEqual(old.LW6Run.observe(self, f, (old.ID1,), code=3)['observation'], 'refused')

    def test_incomplete_ip_reads(self):
        f, _, _ = self.network_fixture()
        ns = f.fake / 'ns' / ('ac-persistent-' + old.ID1)
        for key, raw in [('link_show_dev_tap0', '[]'), ('link_show_dev_tap0', '[{}]'),
                         ('6_route_show', '{}'), ('6_route_show', ''), ('6_route_show', '[null]'), ('6_route_show', '[{}]')]:
            with self.subTest(key=key, raw=raw):
                path = ns / ('ip_' + key + '.json')
                before = path.read_bytes()
                try:
                    path.write_text(raw)
                    doc = old.LW6Run.observe(self, f, (old.ID1,), code=3)
                    self.assertEqual(doc['observation'], 'refused')
                finally:
                    path.write_bytes(before)
        (ns / 'ip_6_route_show.json').write_text('[]')
        self.assertEqual(old.LW6Run.observe(self, f, (old.ID1,))['observation'], 'complete')

    def test_conntrack_and_network_rows(self):
        f, _, _ = self.network_fixture()
        ns = f.fake / 'ns' / ('ac-persistent-' + old.ID1)
        host = f.root / 'proc/sys/net/netfilter'
        for path, raw in [(ns / 'nf_conntrack_count', ''), (host / 'nf_conntrack_max', '-1'),
                          (host / 'nf_conntrack_count', 'unavailable'),
                          (ns / 'ip_6_addr_show_dev_tap0.json', '[{"ifname":"elsewhere","addr_info":[]}]'),
                          (ns / 'ip_6_addr_show_dev_tap0.json', '[{"ifname":"tap0","addr_info":"invalid"}]'),
                          (ns / 'ip_6_addr_show_dev_tap0.json', '[{"ifname":"tap0","addr_info":[{}]}]'),
                          (ns / 'ip_neigh_show_dev_tap0.json', '[{}]'),
                          (ns / 'ip_neigh_show_dev_tap0.json', '[{"dst":"10.0.0.1","dev":"elsewhere"}]')]:
            with self.subTest(name=path.name, raw=raw):
                before = path.read_bytes()
                try:
                    path.write_text(raw)
                    self.assertEqual(old.LW6Run.observe(self, f, (old.ID1,), code=3)['observation'], 'refused')
                finally:
                    path.write_bytes(before)
        # A filtered ip command can omit dev or return an empty list.
        (ns / 'nf_conntrack_count').write_text('0')
        (ns / 'ip_6_addr_show_dev_tap0.json').write_text('[]')
        (ns / 'ip_neigh_show_dev_tap0.json').write_text('[{"dst":"10.0.0.1","state":["FAILED"]}]')
        self.assertEqual(old.LW6Run.observe(self, f, (old.ID1,))['observation'], 'complete')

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

    def test_boot_and_current_readings(self):
        f = self.memory_fixture()
        for path, raw in [(f.root / 'proc/sys/kernel/random/boot_id', ''),
                          (f.root / 'proc/sys/kernel/random/boot_id', 'invalid'),
                          (f.slice / current.HELPER / 'memory.current', 'max')]:
            with self.subTest(name=path.name, raw=raw):
                before = path.read_bytes()
                try:
                    path.write_text(raw)
                    self.assertEqual(old.LW7Observe.observe(self, f, code=3)['observation'], 'refused')
                finally:
                    path.write_bytes(before)

    def test_required_memory_counters(self):
        f = self.memory_fixture()
        for path, raw in [(f.root / 'proc/vmstat', 'nr_free_pages 1\n'),
                          (f.slice / current.HELPER / 'memory.events', ''),
                          (f.slice / current.HELPER / 'memory.events', 'oom 0\noom_kill 1\noom_kill 0\n'),
                          (f.slice / current.HELPER / 'memory.stat', 'file 0\nshmem 0\n')]:
            with self.subTest(file=path.name, raw=raw):
                before = path.read_bytes()
                try:
                    path.write_text(raw)
                    doc = old.LW7Observe.observe(self, f, code=3)
                    self.assertEqual(doc['observation'], 'refused')
                finally:
                    path.write_bytes(before)

    def test_swap_verdict_requires_complete_input(self):
        f = self.memory_fixture()
        swaps = f.root / 'proc/swaps'
        header = swaps.read_text()
        for raw in ('', header + '/dev/vda file 123\n', header + '/dev/vda partition ? 0 -2\n'):
            with self.subTest(raw=raw):
                swaps.write_text(raw)
                doc = old.LW7Observe.observe(self, f, code=3)
                self.assertEqual(doc['swap']['leaves'][old.OPA]['verdict'], 'unknown')
        swaps.write_text(header + '/dev/vda partition 123 0 -2\n')
        doc = old.LW7Observe.observe(self, f)
        self.assertEqual(doc['swap']['leaves'][old.OPA]['verdict'], 'not_reached_swap_available')

        (f.slice / current.HELPER / 'memory.swap.max').write_text('missing\n')
        doc = old.LW7Observe.observe(self, f, code=3)
        self.assertEqual(doc['swap']['leaves'][old.OPA]['verdict'], 'unknown')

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

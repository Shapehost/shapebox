"""Simulated Linux counters, process identity and pidfd. No host service access."""
from contextlib import contextmanager, ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import publication_decoder_observer as observer
from test_publication_decoder_evidence import fixture


EVENTS = 'low 0\nhigh 0\nmax 0\noom 2\noom_kill 1\noom_group_kill 0\n'
BOOT = '11111111-1111-1111-1111-111111111111\n'
MOUNTS = '1 2 0:1 / /proc rw - proc proc rw\n3 2 0:2 / /sys/fs/cgroup rw - cgroup2 none rw\n'
FDINFO = 'pos:\t0\nflags:\t02100000\nmnt_id:\t3\nino:\t123\n'


@contextmanager
def simulated_node(pins):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        leaf = home / 'service'
        leaf.mkdir()
        executable = home / 'node-agent'
        executable.write_bytes(b'fixture')
        executable.chmod(0o755)
        pins['node_executable_sha256'] = hashlib.sha256(b'fixture').hexdigest()
        for name, value in {'memory.events.local': EVENTS, 'memory.max': '268435456\n',
                            'memory.swap.max': '0\n', 'memory.current': '4096\n',
                            'memory.peak': '8192\n', 'cgroup.procs': '42\n'}.items():
            (leaf / name).write_text(value)
        proc = {'/proc/self/mountinfo': MOUNTS, '/proc/self/cgroup': '0::/observer\n',
                '/proc/sys/kernel/random/boot_id': BOOT}
        state = dict(start_ticks='12', state='S')

        def read(path, *_):
            if path.startswith('/proc/self/fdinfo/'):
                os.fstat(int(path.rsplit('/', 1)[1]))
                return FDINFO
            return proc[path]

        def identity(path):
            st = os.stat(path)
            return [st.st_dev, st.st_ino]

        def fake_pidfd(pid):
            if pid != 42:
                raise ValueError('wrong pid')
            return os.open(os.devnull, os.O_RDONLY)

        stamp = observer._stamp
        def owned(st):
            # Preserve the real inode, mode, size and nanosecond timestamps.
            return stamp(SimpleNamespace(st_uid=0, **{k: getattr(st, k) for k in (
                'st_mode', 'st_dev', 'st_ino', 'st_size', 'st_ctime_ns', 'st_mtime_ns')}))

        for key, value in dict(LEAF=str(leaf), node_executable=lambda _: executable,
                               read=read, process=lambda *_: state,
                               protected_directory=identity, _stamp=owned).items():
            stack.enter_context(patch.object(observer, key, value))
        stack.enter_context(patch.object(observer.os, 'pidfd_open', fake_pidfd, create=True))
        poll = stack.enter_context(patch.object(observer.select, 'poll')).return_value
        poll.poll.return_value = []
        yield leaf, proc, state, poll


def measured(case):
    with simulated_node(case['pins']) as (leaf, _, _, _):
        with observer.decoder_window(pins=case['pins'], command=case['command']) as window:
            for index, sample in enumerate(case['samples']):
                (leaf / 'memory.peak').write_text(str((33 + index) << 20) + '\n')
                window.record(sample['boundary'], sample.get('ack', sample.get('status')))
            return window.finish(**{k: case[k] for k in ('release', 'manifest', 'journal')})


@unittest.skipUnless(sys.platform == 'linux', 'requires Linux procfs')
class DescriptorTests(unittest.TestCase):
    def test_kernel_mount_id(self):
        with tempfile.TemporaryDirectory() as home:
            (Path(home) / 'counter').write_bytes(b'42\n')
            fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
            try:
                mount = observer._fd_mount(fd)
                inventory = Path('/proc/self/mountinfo').read_bytes().splitlines()
                self.assertIn(str(mount).encode(), [line.split()[0] for line in inventory])
                self.assertEqual(observer._leaf_read(fd, 'counter'), '42\n')
            finally:
                os.close(fd)


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture()
        self.leaf, self.proc, self.state, self.poll = self.enterContext(simulated_node(self.case['pins']))

    def window(self):
        return self.enterContext(observer.decoder_window(pins=self.case['pins'], command=self.case['command']))

    def record(self, window, index):
        sample = self.case['samples'][index]
        window.record(sample['boundary'], sample.get('ack', sample.get('status')))

    def frames(self):
        return [json.dumps(dict(boundary=s['boundary'], receipt=s.get('ack', s.get('status')))).encode()
                + b'\n' for s in self.case['samples']]

    def stream(self, data, replies, journal):
        return observer.supervise_decoder(
            **{k: self.case[k] for k in ('pins', 'command', 'manifest', 'release')},
            incoming=io.BytesIO(data), outgoing=replies, read_journal=journal)

    def test_stream_refuses_before_next_reply(self):
        begin, write, seal = self.frames()
        partial = write.replace(b'"bytes": 1024', b'"bytes": 1023')
        for data, sent in (
                (begin[:-1], 1), (b' ' * 65536 + begin, 1),
                (b'{"boundary":"begin",' + begin[1:], 1), (write, 1),
                (begin + partial, 2), (begin + write + begin, 3),
                (begin + write + seal + seal, 4)):
            replies = io.BytesIO()
            with self.subTest(sent=sent), self.assertRaises(ValueError):
                self.stream(data, replies, lambda: self.fail('unexpected journal read'))
            self.assertEqual(len(replies.getvalue().splitlines()), sent)

    def test_interval_before_reply(self):
        memory = observer._memory
        for index, field, value, error in (
                (0, 'memory.max', 1, 'service memory interval'),
                (1, 'memory.events.local', {}, 'memory event drift'),
                (2, 'memory.peak', 4096, 'service memory interval'),
                (3, 'memory.events.local', {}, 'memory event drift'),
                (4, 'memory.events.local', {}, 'memory event drift')):
            calls = iter(range(5))

            def changed(directory):
                row = memory(directory)
                if next(calls) == index:
                    row[field] = value
                return row

            replies = io.BytesIO()
            with self.subTest(index=index), patch.object(observer, '_memory', changed):
                with self.assertRaisesRegex(ValueError, error):
                    self.stream(b''.join(self.frames()), replies, lambda: self.case['journal'])
                self.assertEqual(len(replies.getvalue().splitlines()), index)

    def test_exit_during_journal_read(self):
        def read():
            self.poll.poll.return_value = [(42, 1)]
            return self.case['journal']

        with self.assertRaisesRegex(ValueError, 'node exited'):
            self.stream(b''.join(self.frames()), io.BytesIO(), read)

    def test_stream_requires_committed_journal(self):
        replies = io.BytesIO()
        with self.assertRaisesRegex(ValueError, 'terminal journal'):
            self.stream(b''.join(self.frames()), replies, lambda: {})
        self.assertEqual(len(replies.getvalue().splitlines()), 4)

    def test_complete(self):
        window = self.window()
        self.record(window, 0)
        self.case['samples'][0]['status'].clear()
        (self.leaf / 'memory.peak').write_text('12288\n')
        self.record(window, 1)
        self.record(window, 2)
        args = {k: self.case[k] for k in ('release', 'manifest', 'journal')}
        self.assertEqual(window.finish(**args), 12288)
        with self.assertRaises(ValueError):
            window.finish(**args)

    def test_failed_comparison_consumes_window(self):
        window = self.window()
        self.case['samples'][1]['ack']['bytes'] -= 1
        for index in range(3):
            self.record(window, index)
        args = {k: self.case[k] for k in ('release', 'manifest', 'journal')}
        with self.assertRaisesRegex(ValueError, 'gzip write acknowledgement'):
            window.finish(**args)
        with self.assertRaisesRegex(ValueError, 'incomplete observation'):
            window.finish(**args)

    def test_wrong_state_consumes_window(self):
        window = self.window()
        with patch.dict(self.case['samples'][0]['status'], state='prepared'), self.assertRaises(ValueError):
            self.record(window, 0)
        with self.assertRaises(ValueError):
            self.record(window, 0)

    def test_preflight(self):
        for key in ('command_sha256', 'resource_policy_sha256', 'node_executable_sha256'):
            with self.subTest(key=key), patch.dict(self.case['pins'], {key: '0'*64}):
                with self.assertRaises(ValueError):
                    self.window()
        for own in (observer.CG, observer.CG + '/observer'):
            self.proc['/proc/self/cgroup'] = '0::' + own + '\n'
            with self.assertRaises(ValueError):
                self.window()

    def test_missed_or_duplicate_boundary(self):
        for first in (0, 1, 2):
            window = self.window()
            if first == 0:
                self.record(window, 0)
            with self.assertRaises(ValueError):
                self.record(window, first)
            with self.assertRaises(ValueError):
                self.record(window, 1)

    def test_process_or_boot_change(self):
        for target, key, value in ((self.state, 'start_ticks', '13'), (self.state, 'state', 'T'),
                                   (self.proc, '/proc/sys/kernel/random/boot_id', 'changed\n')):
            window = self.window()
            with patch.dict(target, {key: value}), self.assertRaises(ValueError):
                self.record(window, 0)
        window = self.window()
        self.poll.poll.side_effect = [[], [(42, 1)]]
        with self.assertRaises(ValueError):
            self.record(window, 0)

    def test_cgroup_and_executable_replacement(self):
        for path in (self.leaf, self.leaf.parent / 'node-agent'):
            window = self.window()
            old = path.with_suffix('.old')
            path.rename(old)
            if old.is_dir():
                path.mkdir()
            else:
                path.write_bytes(old.read_bytes())
                path.chmod(0o755)
            with self.assertRaises(ValueError):
                self.record(window, 0)
            old.replace(path)

    def test_overlaid_counters(self):
        for suffix in ('/system.slice', observer.CG, observer.CG + '/memory.peak'):
            window = self.window()
            raw = MOUNTS + f'4 3 0:2 /other /sys/fs/cgroup{suffix} rw - cgroup2 none rw\n'
            with patch.dict(self.proc, {'/proc/self/mountinfo': raw}):
                with self.assertRaisesRegex(ValueError, 'overlaid service cgroup'):
                    self.record(window, 0)
                with self.assertRaisesRegex(ValueError, 'overlaid service cgroup'):
                    self.window()

    def test_mount_change_and_unrelated_sibling(self):
        self.proc['/proc/self/mountinfo'] += (
            '4 3 0:2 /other /sys/fs/cgroup/system.slice/shapebox-node.service-other rw - cgroup2 none rw\n')
        window = self.window()
        self.record(window, 0)
        self.proc['/proc/self/mountinfo'] = MOUNTS.replace('3 2 0:2', '5 2 0:2')
        with self.assertRaisesRegex(ValueError, 'service cgroup mount changed'):
            self.record(window, 1)

    def test_bad_descriptor_mount_id(self):
        for raw in ('pos:\t0\n', FDINFO + 'mnt_id:\t3\n', 'mnt_id:\t03\n', 'mnt_id:\t3x\n'):
            with self.subTest(raw=raw), patch.object(observer, 'read', return_value=raw):
                with self.assertRaisesRegex(ValueError, 'invalid descriptor mount ID'):
                    observer._fd_mount(42)

    def test_transient_entry_mount(self):
        read = observer.read
        for name in ('cgroup.procs', 'memory.peak', 'memory.events.local'):
            window = self.window()
            target = (self.leaf / name).stat()

            def changed(path, *args):
                if path.startswith('/proc/self/fdinfo/'):
                    fd = int(path.rsplit('/', 1)[1])
                    if os.path.samestat(os.fstat(fd), target):
                        return 'mnt_id:\t4\n'
                return read(path, *args)

            with self.subTest(name=name), patch.object(observer, 'read', changed):
                with self.assertRaisesRegex(ValueError, 'unexpected cgroup entry mount'):
                    self.record(window, 0)
            with self.assertRaisesRegex(ValueError, 'unexpected boundary'):
                self.record(window, 0)

    def test_bad_counter_or_membership(self):
        for name, value in [('memory.current', '8193'), ('memory.max', 'max'),
                            ('memory.peak', '268435457'), ('memory.swap.max', '1'),
                            ('memory.peak', '1'*4096), ('memory.events.local', 'low 0'),
                            ('memory.events.local', EVENTS + 'low 0'), ('cgroup.procs', '42\n43')]:
            path = self.leaf / name
            original = path.read_bytes()
            window = self.window()
            path.write_text(value + '\n')
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.record(window, 0)
            path.write_bytes(original)

    def test_event_during_sample(self):
        window = self.window()
        read = observer._leaf_read
        def drift(fd, name):
            if name == 'memory.peak':
                (self.leaf / 'memory.events.local').write_text(EVENTS.replace('oom 2', 'oom 3'))
            return read(fd, name)
        with patch.object(observer, '_leaf_read', drift), self.assertRaises(ValueError):
            self.record(window, 0)


if __name__ == '__main__':
    unittest.main()

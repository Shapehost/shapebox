"""Tests for the cold versus cached boot timing tool (M0-11).

Run from the repository root:
  python3 -B -m unittest discover -s scripts/lab -p test_boot_timing.py

Nothing here boots a VM. The jailer is a fake Python script that reads the jail
the tool prepared, records which boot inputs it "read" into a fake page cache
(a JSON set of inode keys), creates a fake cgroup and prints serial lines.
`fincore`, `cp` and `ip` are fakes first on PATH; fincore reports an input as
resident exactly when its inode is in the fake cache: fully, or up to
FAKE_RES_CAP bytes (a VMM that reads only an ELF kernel's loadable segments). The Host subclass
replaces identity, filesystem type, owner, chown and the cache drop only.
"""
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parent))
import boot_timing as bt  # noqa: E402

FAKE_JAILER = r'''#!PYTHON
import json, os, signal, sys, time
a = sys.argv[1:]
arg = lambda k: a[a.index(k) + 1]
sid, base, exe = arg('--id'), arg('--chroot-base-dir'), arg('--exec-file')
jail = os.path.join(base, os.path.basename(exe), sid, 'root')
mode = os.environ.get('FAKE_MODE', 'ok')
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write(json.dumps({'argv': a, 'config': json.load(open(os.path.join(jail, 'config.json'))),
                        'files': sorted(os.listdir(jail))}) + '\n')
cg = os.path.join(os.environ['FAKE_CGROUP_ROOT'], sid)
assert os.path.isdir(cg)
open(os.path.join(cg, 'cgroup.procs'), 'w').write(str(os.getpid()) + '\n')
def leave(*_):
    # a real cgroup empties when its processes exit; 'busy' simulates a leftover
    open(os.path.join(cg, 'cgroup.procs'), 'w').write('busy\n' if mode == 'busy' else '')
    sys.exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN if mode == 'stubborn' else leave)
if mode != 'nocache':
    cache = os.environ['FAKE_CACHE']
    keys = set(map(tuple, json.load(open(cache))))
    cfg = json.load(open(os.path.join(jail, 'config.json')))
    # clones are deleted after each sample and inode numbers can be reused
    paths = ['vmlinux'] + [d['path_on_host'].lstrip('/') for d in cfg['drives'] if d['is_read_only']]
    if os.path.exists(os.path.join(jail, 'initrd')):
        paths.append('initrd')
    for p in paths:
        st = os.stat(os.path.join(jail, p))
        keys.add((st.st_dev, st.st_ino))
    json.dump(sorted(keys), open(cache, 'w'))
out = sys.stdout
def say(s):
    out.write(s + '\r\n'); out.flush(); time.sleep(0.01)
if mode == 'early_exit':
    say('Linux version 6.1'); leave()
if mode == 'flood':
    for _ in range(3000):
        out.write('x' * 1000 + '\n')
    out.flush()
if mode in ('no_newline', 'partial_ready'):
    out.write('Linux version Run /init M0_GUEST_READ')
    out.flush()
    if mode == 'no_newline':
        time.sleep(0.01)
        out.write('Y')
        out.flush()
elif mode == 'reversed_line':
    say('M0_GUEST_READY Run /init Linux version')
elif mode == 'out_of_order':
    say('Run /init as init process'); say('Linux version 6.1'); say('M0_GUEST_READY')
elif mode not in ('silent', 'flood'):
    say('Linux version 6.1.155'); say('noise'); say('Run /init as init process'); say('M0_GUEST_READY uptime=0.31')
while True:
    time.sleep(0.05)
'''

FAKE_FINCORE = r'''#!PYTHON
import json, os, sys
a = sys.argv[1:]
assert a[:4] == ['--json', '--bytes', '--output', 'RES,SIZE,FILE'], a
keys = set(map(tuple, json.load(open(os.environ['FAKE_CACHE']))))
cap = int(os.environ.get('FAKE_RES_CAP', '0')) or None
rows = []
for p in a[4:]:
    st = os.stat(p)
    res = min(st.st_size, cap or st.st_size) if (st.st_dev, st.st_ino) in keys else 0
    rows.append({'res': str(res), 'size': st.st_size, 'file': p})
print(json.dumps({'fincore': rows}))
'''

FAKE_CP = r'''#!PYTHON
import shutil, sys
assert sys.argv[1:3] == ['--reflink=always', '--'], sys.argv
shutil.copyfile(sys.argv[3], sys.argv[4])
'''

FAKE_IP = r'''#!PYTHON
import os, sys
path = os.path.join(os.environ['FAKE_NS_ROOT'], sys.argv[3])
if sys.argv[2] == 'add':
    open(path, 'x').close()
elif os.environ.get('FAKE_MODE') != 'retain_namespace':
    os.unlink(path)
open(os.environ['FAKE_IP_LOG'], 'a').write(' '.join(sys.argv[1:]) + '\n')
'''


class FakeHost(bt.Host):
    def __init__(self, root, cache):
        self.base = root / 'base'
        self.runtime = root / 'runtime'
        self.netns_root = root / 'netns'
        self.netns_root.mkdir()
        self.cgroup_root = root / 'cgroup' / 'agents-cloud-m0'
        self.drop_caches_path = root / 'drop_caches'
        self.trusted_uid = os.getuid()
        self.min_free = 0  # test temporary directories may be small tmpfs mounts
        self.cache = cache
        self.drops = 0
        self.chowned = []
        self.identity_calls = 0
        self.identity_error = None
        self.fs = 'xfs'
        self.drop_works = True

    def identity(self):
        self.identity_calls += 1
        if self.identity_error:
            raise self.identity_error
        return 'agents-cloud-m0-02'

    def fs_type(self, path):
        return self.fs

    def drop_caches(self):
        super().drop_caches()  # writes '3\n' to the temporary path
        self.drops += 1
        if self.drop_works:
            self.cache.write_text('[]')

    def chown(self, path):
        self.chowned.append(Path(path).name)

    def reserve_cgroup(self, path):
        super().reserve_cgroup(path)
        # Linux creates this file with the leaf, even before a child starts.
        (path / 'cgroup.procs').touch()

    def remove_cgroup(self, path):
        shutil.rmtree(path)

    def cgroup_busy(self, path):
        text = (path / 'cgroup.procs').read_text().strip()
        if text == 'busy':
            return True
        try:
            os.kill(int(text), 0)
        except (ValueError, ProcessLookupError):
            return False
        return True

    def facts(self):
        return {'hostname': 'agents-cloud-m0-02', 'product_uuid': 'cb9d', 'kernel': '6.8', 'cpu': {}, 'mem_total_kib': 1, 'nested': True}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cache = self.tmp / 'cache.json'
        self.cache.write_text('[]')
        self.host = FakeHost(self.tmp, self.cache)
        for d in ('reports', 'runs', 'artifacts'):
            (self.host.base / d).mkdir(parents=True)
        self.host.cgroup_root.mkdir(parents=True)
        self.host.runtime.mkdir()
        bindir = self.tmp / 'bin'
        bindir.mkdir()
        for name, text in (('fincore', FAKE_FINCORE), ('cp', FAKE_CP), ('ip', FAKE_IP)):
            self._script(bindir / name, text)
        self._script(self.host.runtime / 'jailer-v1.16.0-x86_64', FAKE_JAILER)
        (self.host.runtime / 'firecracker-v1.16.0-x86_64').write_bytes(b'fake firecracker')
        old_pins = dict(bt.PINS)
        bt.PINS.update({n: sha(self.host.runtime / n) for n in bt.PINS})
        self.addCleanup(lambda: (bt.PINS.clear(), bt.PINS.update(old_pins)))
        self.jlog, self.iplog = self.tmp / 'jailer.log', self.tmp / 'ip.log'
        env = {'PATH': str(bindir) + os.pathsep + os.environ['PATH'], 'FAKE_LOG': str(self.jlog), 'FAKE_IP_LOG': str(self.iplog),
               'FAKE_NS_ROOT': str(self.host.netns_root), 'FAKE_CACHE': str(self.cache), 'FAKE_CGROUP_ROOT': str(self.host.cgroup_root), 'FAKE_MODE': 'ok'}
        old_env = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v) for k, v in old_env.items()])
        art = self.host.base / 'artifacts'
        self.kernel, self.root, self.data = art / 'vmlinux', art / 'root.ext4', art / 'data.ext4'
        self.kernel.write_bytes(b'k' * 5000)
        self.root.write_bytes(b'r' * 7000)
        self.data.write_bytes(b'd' * 3000)
        for p in (self.kernel, self.root, self.data):
            p.chmod(0o644)
        self.profile = self.write_profile()

    def _script(self, path, text):
        path.write_text(text.replace('#!PYTHON', '#!' + sys.executable, 1))
        path.chmod(0o755)

    def prof_dict(self, **over):
        d = {'version': 1, 'name': 'linux-minimal',
             'kernel': {'path': str(self.kernel), 'sha256': sha(self.kernel)},
             'drives': [{'id': 'root', 'path': str(self.root), 'sha256': sha(self.root), 'mode': 'clone', 'root': True},
                        {'id': 'data', 'path': str(self.data), 'sha256': sha(self.data), 'mode': 'shared-ro'}],
             'boot_args': 'console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init',
             'vcpu_count': 1, 'mem_size_mib': 256,
             'marks': [['kernel', 'Linux version'], ['init', 'Run /init'], ['ready', 'M0_GUEST_READY']],
             'deadline_seconds': 5}
        d.update(over)
        return d

    def write_profile(self, **over):
        p = self.tmp / 'profile.json'
        p.write_text(json.dumps(self.prof_dict(**over)))
        return p

    def main(self, *args, pairs='2'):
        out = io.StringIO()
        with redirect_stdout(out):
            try:
                code = bt.main(['--profile', str(self.profile), '--pairs', pairs, *args], self.host)
                exc = None
            except BaseException as e:  # noqa: B902
                code, exc = None, e
        text = out.getvalue()
        return code, exc, (json.loads(text) if text else None)

    def jailer_calls(self):
        return [json.loads(line) for line in self.jlog.read_text().splitlines()] if self.jlog.exists() else []

    def ip_calls(self):
        return self.iplog.read_text().splitlines() if self.iplog.exists() else []


class ProfileTests(Fixture):
    def refused(self, msg_part=None, **over):
        p = self.write_profile(**over)
        with self.assertRaises(bt.Refusal) as cm:
            bt.load_profile(p, os.getuid())
        if msg_part:
            self.assertIn(msg_part, str(cm.exception))

    def test_profile_hash_uses_parsed_bytes(self):
        original = sha(self.profile)
        artifact = bt._artifact

        def swap(*args):
            self.write_profile(name='replacement')
            return artifact(*args)

        with patch.object(bt, '_artifact', swap):
            parsed = bt.load_profile(self.profile, os.getuid())
        self.assertEqual(parsed['name'], 'linux-minimal')
        self.assertNotEqual(sha(self.profile), original)
        self.assertEqual(parsed['sha256'], original)

    def test_ambiguous_profile(self):
        for version in (True, 1.0):
            self.refused(version=version)
        self.refused(name='linux\n')
        self.refused(kernel={'path': str(self.kernel), 'sha256': sha(self.kernel) + '\n'})
        self.refused(marks=[['ready\n', 'ready']])
        drives = self.prof_dict()['drives']
        drives[0]['id'] += '\n'
        self.refused(drives=drives)
        raw = json.dumps(self.prof_dict())
        for key in ('version', 'path', 'id'):
            duplicate = raw.replace('"' + key + '":', '"' + key + '": null, "' + key + '":', 1)
            self.profile.write_text(duplicate)
            with self.assertRaisesRegex(bt.Refusal, 'duplicate profile key'):
                bt.load_profile(self.profile, os.getuid())

    def test_valid_profile(self):
        p = bt.load_profile(self.profile, os.getuid())
        self.assertEqual(p['kernel'], (self.kernel, sha(self.kernel)))
        self.assertEqual([d['mode'] for d in p['drives']], ['clone', 'shared-ro'])
        self.assertEqual(p['marks'][-1], ('ready', 'M0_GUEST_READY'))
        self.assertEqual(p['sha256'], sha(self.profile))
        self.assertEqual(bt.load_profile(self.write_profile(deadline_seconds=600), os.getuid())['deadline'], 600)
        self.assertEqual(bt.load_profile(self.write_profile(vcpu_count=8, mem_size_mib=16384), os.getuid())['vcpu_count'], 8)
        d = self.prof_dict()
        del d['deadline_seconds']
        self.profile.write_text(json.dumps(d))
        self.assertEqual(bt.load_profile(self.profile, os.getuid())['deadline'], 60)

    def test_profile_refusals(self):
        k = {'path': str(self.kernel), 'sha256': sha(self.kernel)}
        root = {'id': 'root', 'path': str(self.root), 'sha256': sha(self.root), 'mode': 'clone', 'root': True}
        data = {'id': 'data', 'path': str(self.data), 'sha256': sha(self.data), 'mode': 'shared-ro'}
        self.refused('known keys', extra=1)
        self.refused('known keys', version=2)
        self.refused('name', name='Bad Name')
        self.refused('unexpected keys', kernel={**k, 'x': 1})
        self.refused('unexpected keys', kernel={'path': str(self.kernel)})
        self.refused('absolute', kernel={**k, 'path': 'vmlinux'})
        self.refused('absolute', kernel={**k, 'path': str(self.kernel.parent / '..' / 'artifacts' / 'vmlinux')})
        self.refused('absolute', kernel={**k, 'sha256': 'A' * 64})
        self.refused('missing', kernel={**k, 'path': str(self.kernel) + '.absent'})
        self.refused('unexpected keys', initrd=None)
        link = self.kernel.with_name('link')
        link.symlink_to(self.kernel)
        self.refused('regular', kernel={**k, 'path': str(link)})
        self.kernel.chmod(0o664)
        self.refused('writable', kernel=k)
        self.kernel.chmod(0o640)
        self.refused('read a linked input', kernel=k)
        self.kernel.chmod(0o644)
        self.data.chmod(0o640)
        self.refused('read a linked input')
        self.data.chmod(0o644)
        self.root.chmod(0o640)
        bt.load_profile(self.write_profile(), os.getuid())  # a clone drive is copied, so it need not be world-readable
        with self.assertRaises(bt.Refusal):
            bt.load_profile(self.write_profile(), os.getuid() + 1)
        self.refused('1..4', drives=[])
        self.refused('1..4', drives=[root] + [dict(data, id=f'd{i}') for i in range(4)])
        self.refused('mode', drives=[dict(root, mode='copy')])
        self.refused('unique', drives=[root, dict(data, id='root')])
        self.refused('unique', drives=[root, dict(data, id='Data')])
        self.refused('root must be true', drives=[root, dict(data, root=False)])
        self.refused('exactly one root', drives=[dict(root, root=True), dict(data, root=True)])
        self.refused('exactly one root', drives=[data])
        self.refused('listed first', drives=[data, root])
        self.refused('unexpected keys', drives=[dict(root, extra=1)])
        self.refused('console=ttyS0', boot_args='console=tty0 root=/dev/vda')
        self.refused('console=ttyS0', boot_args='console=ttyS0\n')
        self.refused('console=ttyS0', boot_args='console=ttyS0 é')
        self.refused('console=ttyS0', boot_args='console=ttyS0 ' + 'x' * 1024)
        for bad in (0, 9, True, '1'):
            self.refused('vcpu_count', vcpu_count=bad)
        for bad in (127, 16385, 256.0):
            self.refused('mem_size_mib', mem_size_mib=bad)
        self.refused('1..8', marks=[])
        self.refused('1..8', marks=[[f'm{i}', 'x'] for i in range(9)])
        self.refused('unique', marks=[['a', 'x'], ['a', 'y']])
        self.refused('unique', marks=[['a', 'x'], ['b', 'x']])
        self.refused('unique', marks=[['a', 'x' * 65]])
        self.refused('unique', marks=[['a', '']])
        self.refused('unique', marks=[['a', 'x\ty']])
        self.refused('unique', marks=[['a', 'x', 'y']])
        for bad in (4, 601, 5.5):
            self.refused('deadline', deadline_seconds=bad)
        self.profile.write_text('{')
        with self.assertRaises(bt.Refusal):
            bt.load_profile(self.profile, os.getuid())


class DeviceTests(Fixture):
    @unittest.skipUnless(os.path.isdir('/dev/shm') and os.access('/dev/shm', os.W_OK), 'needs /dev/shm')
    def test_artifact_on_another_mount_refused(self):
        if os.stat('/dev/shm').st_dev == os.stat(self.host.base).st_dev:
            self.skipTest('/dev/shm shares the test mount')
        other = Path(tempfile.mkdtemp(dir='/dev/shm'))
        self.addCleanup(shutil.rmtree, other, True)
        k = other / 'vmlinux'
        k.write_bytes(self.kernel.read_bytes())
        k.chmod(0o644)
        self.profile = self.write_profile(kernel={'path': str(k), 'sha256': sha(k)})
        code, exc, rec = self.main(pairs='1')
        self.assertIsInstance(exc, bt.Refusal)
        self.assertIn('kernel must be on the project mount', str(exc))
        self.assertEqual(self.jailer_calls(), [])


class PureTests(unittest.TestCase):
    def test_classify(self):
        full, none, part = (10, 10), (0, 10), (4, 10)
        self.assertTrue(bt.classify('cold', [('kernel', none), ('drive:d', none)]))
        self.assertFalse(bt.classify('cold', [('kernel', none), ('drive:d', (1, 10))]))
        self.assertTrue(bt.classify('cold', []))
        floor = {'kernel': 4, 'drive:d': 4}
        self.assertTrue(bt.classify('cached', [('kernel', part), ('drive:d', part)], floor))
        self.assertTrue(bt.classify('cached', [('kernel', full), ('drive:d', full)], floor))
        self.assertFalse(bt.classify('cached', [('kernel', (3, 10)), ('drive:d', part)], floor))
        self.assertFalse(bt.classify('cached', [('kernel', part), ('drive:d', (3, 10))], floor))
        self.assertFalse(bt.classify('cached', [('kernel', part)], None))
        self.assertFalse(bt.classify('cached', [('kernel', full)], None))  # no previous boot: never verified
        self.assertFalse(bt.classify('cached', [('kernel', part)], {}))  # no floor for an input: it must be full
        self.assertTrue(bt.classify('cached', [('kernel', full)], {}))
        # a drive the cold boot never read before ready may stay unread; the kernel and initrd may not
        self.assertTrue(bt.classify('cached', [('kernel', part), ('drive:d', none)], {'kernel': 4, 'drive:d': 0}))
        self.assertFalse(bt.classify('cached', [('kernel', none)], {'kernel': 0}))
        self.assertFalse(bt.classify('cached', [('initrd', none)], {'initrd': 0}))

    def test_nearest_rank_stats(self):
        v = list(range(100, 0, -1))
        self.assertEqual(bt.stats(v), {'count': 100, 'min': 1, 'p50': 50, 'p95': 95, 'max': 100})
        self.assertEqual(bt.stats([3, 1, 2]), {'count': 3, 'min': 1, 'p50': 2, 'p95': 3, 'max': 3})
        self.assertEqual(bt.stats([]), {'count': 0})
        self.assertIsNone(bt.nearest_rank([], 50))
        self.assertEqual(bt.nearest_rank([5], 0), 5)

    def test_summary_uses_valid_samples_of_each_kind(self):
        marks = [('ready', 'R')]
        mk = lambda kind, v, ok: {'kind': kind, 'valid': ok, 'prepare_seconds': v, 'teardown_seconds': v, 'marks_seconds': {'ready': v}}
        s = bt.summarize([mk('cold', 1.0, True), mk('cold', 9.0, False), mk('cached', 0.5, True), mk('cached', 0.7, True),
                          {'kind': 'cached', 'valid': False}], marks)
        self.assertEqual(s['cold']['valid_samples'], 1)
        self.assertEqual(s['cold']['invalid_samples'], 1)
        self.assertEqual(s['cold']['marks_seconds']['ready']['max'], 1.0)
        self.assertEqual(s['cached']['invalid_samples'], 1)
        self.assertEqual(s['cached']['marks_seconds']['ready'], {'count': 2, 'min': 0.5, 'p50': 0.5, 'p95': 0.7, 'max': 0.7})
        self.assertEqual(s['cached']['prepare_seconds']['count'], 2)

    def test_serial_first_occurrences_in_byte_order(self):
        marks = [('init', 'INIT'), ('ready', 'READY')]
        for line, order in [(b'READY INIT READY\n', ['ready', 'init']),
                            (b'x' * 65534 + b'INIT READY\n', ['init', 'ready'])]:
            with self.subTest(order=order):
                r = bt.Serial(io.BytesIO(line), io.BytesIO(), marks, time.monotonic_ns())
                r.run()
                self.assertEqual(list(r.seen), order)
                self.assertEqual(r.seen['init'], r.seen['ready'])
        r = bt.Serial(io.BytesIO(b'ABC\n'), io.BytesIO(), [('a', 'AB'), ('b', 'BC')], 0)
        r.run()
        self.assertIn('overlap', r.error)

    def test_unterminated_limit_and_late_overflow(self):
        data = b'x' * (bt.SERIAL_LIMIT - 5) + b'READY'
        for extra in (b'', b'!'):
            with self.subTest(extra=extra):
                log = io.BytesIO()
                r = bt.Serial(io.BytesIO(data + extra), log, [('ready', 'READY')], 0)
                r.run()
                self.assertIn('ready', r.seen)
                self.assertEqual(log.getvalue(), data)
                if extra:
                    self.assertIn('2 MiB', r.error)
                else:
                    self.assertTrue(r.eof)
                    self.assertIsNone(r.error)

    def test_overlap_across_serial_reads(self):
        data = b'x' * 65534 + b'ABC'
        r = bt.Serial(io.BytesIO(data), io.BytesIO(), [('a', 'AB'), ('b', 'BC')], 0)
        r.run()
        self.assertIn('overlap', r.error)

    def test_serial_reader_stamps_first_lines_and_bounds_output(self):
        log = io.BytesIO()
        r = bt.Serial(io.BytesIO(b'boot\r\nA one\r\nA again B\r\nC\r\n'), log, [('a', 'A'), ('b', 'B'), ('c', 'C')], time.monotonic_ns())
        r.run()
        self.assertEqual(r.order, ['a', 'b', 'c'])
        self.assertTrue(r.ready.is_set())
        self.assertTrue(0 <= r.seen['a'] <= r.seen['b'] <= r.seen['c'])
        self.assertEqual(log.getvalue(), b'boot\r\nA one\r\nA again B\r\nC\r\n')
        r = bt.Serial(io.BytesIO(b'x' * (bt.SERIAL_LIMIT + 10)), io.BytesIO(), [('a', 'A')], 0)
        r.run()
        self.assertIn('2 MiB', r.error)
        self.assertTrue(r.ready.is_set())
        r = bt.Serial(io.BytesIO(b'B\r\nA\r\n'), io.BytesIO(), [('a', 'A'), ('b', 'B')], 0)
        r.run()
        self.assertEqual(r.order, ['b', 'a'])


class RunTests(Fixture):
    def test_fincore_rejects_ambiguous_or_impossible_counts(self):
        path = self.kernel
        size = path.stat().st_size
        page = os.sysconf('SC_PAGE_SIZE')
        rounded = ((size + page - 1) // page) * page
        row = dict(file=str(path), size=str(size), res=str(rounded))
        with patch.object(bt, 'run', return_value=json.dumps({'fincore': [row]})):
            self.assertEqual(self.host.residency([path]), {str(path): (rounded, size)})
        duplicate = json.dumps({'fincore': [row]}).replace('"res":', '"res": 0, "res":')
        with patch.object(bt, 'run', return_value=duplicate):
            with self.assertRaisesRegex(RuntimeError, 'duplicate fincore field'):
                self.host.residency([path])
        for bad in ([], [row, dict(row, res=0)], [dict(row, size=size + 1)],
                    [dict(row, res=rounded + 1)], [dict(row, res=-1)],
                    [dict(row, res=False)], [dict(row, res=0.5)],
                    [dict(row, size=float(size))], [dict(row, res=None)]):
            with self.subTest(rows=bad), patch.object(bt, 'run', return_value=json.dumps({'fincore': bad})):
                with self.assertRaisesRegex(RuntimeError, 'fincore'):
                    self.host.residency([path])

    def test_invalid_after_ready_counts_cannot_seed_cached_boot(self):
        real_run = bt.run

        def observe(*args, **kwargs):
            result = real_run(*args, **kwargs)
            if args[0] == 'fincore' and self.jlog.exists():
                report = json.loads(result)
                report['fincore'][0]['res'] = -1
                return json.dumps(report)
            return result

        with patch.object(bt, 'run', side_effect=observe):
            _, exc, rec = self.main(pairs='1')
        self.assertIsInstance(exc, RuntimeError)
        self.assertIn('fincore', str(exc))
        self.assertFalse(rec['passed'])
        self.assertTrue(rec['cleanup_verified'])
        self.assertEqual(len(self.jailer_calls()), 1)
        self.assertEqual(rec['summary']['cold']['invalid_samples'], 1)
        self.assertEqual(rec['summary']['cached']['valid_samples'], 0)

    def test_pairs_receipt_and_cleanup(self):
        code, exc, rec = self.main()
        self.assertIsNone(exc)
        self.assertEqual(code, 0, json.dumps(rec, indent=1))
        self.assertTrue(rec['passed'])
        self.assertEqual(rec['schema'], 'm0-boot-timing/v1')
        self.assertEqual(self.host.identity_calls, 1)
        self.assertFalse(rec['parent_cache_controlled'])
        self.assertEqual([s['kind'] for s in rec['samples']], ['cold', 'cached', 'cold', 'cached'])
        self.assertEqual(self.host.drops, 2)
        self.assertEqual(self.host.drop_caches_path.read_text(), '3\n')
        for s in rec['samples']:
            self.assertTrue(s['completed'] and s['valid'] and s['cache_state_verified'] and s['marks_in_order'] and s['cleanup_verified'], s)
            self.assertEqual(('drop_seconds' in s), s['kind'] == 'cold')
            m = s['marks_seconds']
            self.assertTrue(0 < m['kernel'] <= m['init'] <= m['ready'], m)
            self.assertGreater(s['prepare_seconds'], 0)
            res = {r['input']: (r['resident_bytes'], r['size_bytes']) for r in s['residency']}
            self.assertEqual(set(res), {'kernel', 'drive:data', 'clone:root', 'firecracker'})
            self.assertEqual(res['clone:root'], (0, 7000))
            if s['kind'] == 'cold':
                self.assertEqual(res['kernel'], (0, 5000))
                self.assertEqual(res['drive:data'], (0, 3000))
            else:
                self.assertEqual(res['kernel'], (5000, 5000))
                self.assertEqual(res['drive:data'], (3000, 3000))
            self.assertEqual(s['resident_after_ready'], {'kernel': 5000, 'drive:data': 3000})
            self.assertTrue((self.host.base / 'reports' / rec['run_id'] / (s['id'] + '.serial.log')).read_bytes().startswith(b'Linux version'))
        self.assertEqual(rec['summary']['cold']['valid_samples'], 2)
        self.assertEqual(rec['summary']['cached']['marks_seconds']['ready']['count'], 2)
        self.assertEqual(rec['profile']['sha256'], sha(self.profile))
        self.assertEqual(rec['profile']['drives'][1], {'id': 'data', 'mode': 'shared-ro', 'root': False, 'sha256': sha(self.data)})
        saved = json.loads((self.host.base / 'reports' / rec['run_id'] / 'receipt.json').read_text())
        self.assertEqual(saved, rec)
        calls = self.jailer_calls()
        self.assertEqual(len(calls), 4)
        a = calls[0]['argv']
        sid = rec['samples'][0]['id']
        self.assertEqual(a[a.index('--id') + 1], sid)
        self.assertEqual(a[a.index('--uid') + 1], '61000')
        self.assertEqual(a[a.index('--gid') + 1], '61000')
        self.assertEqual(a[a.index('--netns') + 1], str(self.host.netns_root / sid))
        self.assertEqual(a[a.index('--parent-cgroup') + 1], 'agents-cloud-m0')
        cg = [a[i + 1] for i, x in enumerate(a) if x == '--cgroup']
        self.assertEqual(cg, [f'memory.max={(256 + 512) * 1024**2}', 'cpu.max=100000 100000', 'pids.max=64'])
        self.assertEqual(a[a.index('--') + 1:], ['--config-file', '/config.json', '--api-sock', '/api.socket'])
        cfg = calls[0]['config']
        self.assertEqual(cfg['machine-config'], {'vcpu_count': 1, 'mem_size_mib': 256})
        self.assertEqual(cfg['boot-source'], {'kernel_image_path': '/vmlinux', 'boot_args': self.prof_dict()['boot_args']})
        self.assertEqual(cfg['drives'], [
            {'drive_id': 'root', 'path_on_host': '/root.img', 'is_root_device': True, 'is_read_only': False},
            {'drive_id': 'data', 'path_on_host': '/data.img', 'is_root_device': False, 'is_read_only': True}])
        self.assertEqual(calls[0]['files'], ['config.json', 'data.img', 'root.img', 'vmlinux'])
        self.assertEqual(self.host.chowned, ['root.img', 'config.json'] * 4)
        ips = self.ip_calls()
        self.assertEqual(ips, [x for s in rec['samples'] for x in ('netns add ' + s['id'], 'netns del ' + s['id'])])
        self.assertEqual(list((self.host.base / 'runs').iterdir()), [])
        self.assertEqual(list(self.host.cgroup_root.iterdir()), [])
        self.assertEqual(self.kernel.stat().st_nlink, 1)

    def test_initrd_is_linked_and_must_be_cached(self):
        initrd = self.host.base / 'artifacts' / 'initrd'
        initrd.write_bytes(b'i' * 100)
        initrd.chmod(0o644)
        self.profile = self.write_profile(initrd={'path': str(initrd), 'sha256': sha(initrd)}, vcpu_count=2, mem_size_mib=1024)
        code, exc, rec = self.main(pairs='1')
        self.assertEqual(code, 0, rec)
        a = self.jailer_calls()[0]['argv']
        self.assertEqual([a[i + 1] for i, x in enumerate(a) if x == '--cgroup'],
                         [f'memory.max={(1024 + 512) * 1024**2}', 'cpu.max=200000 100000', 'pids.max=64'])
        cfg = self.jailer_calls()[0]['config']
        self.assertEqual(cfg['machine-config'], {'vcpu_count': 2, 'mem_size_mib': 1024})
        self.assertEqual(cfg['boot-source']['initrd_path'], '/initrd')
        self.assertIn('initrd', self.jailer_calls()[0]['files'])
        self.assertEqual({r['input'] for r in rec['samples'][1]['residency']}, {'kernel', 'initrd', 'drive:data', 'clone:root', 'firecracker'})

    def test_cold_sample_with_warm_inputs_is_invalid(self):
        self.host.drop_works = False
        code, exc, rec = self.main()
        self.assertEqual(code, 1)
        self.assertEqual([s['valid'] for s in rec['samples']], [True, True, False, True])
        self.assertFalse(rec['samples'][2]['cache_state_verified'])
        self.assertFalse(rec['passed'])
        self.assertEqual(rec['summary']['cold']['invalid_samples'], 1)

    def test_partly_read_kernel_counts_as_cached(self):
        # Firecracker reads only an ELF kernel's loadable segments, so a cached
        # kernel need not be fully resident; it must keep what the boot read.
        os.environ['FAKE_RES_CAP'] = '1000'
        self.addCleanup(os.environ.pop, 'FAKE_RES_CAP', None)
        code, exc, rec = self.main(pairs='1')
        self.assertEqual(code, 0, json.dumps(rec, indent=1))
        cold, cached = rec['samples']
        self.assertEqual(cold['resident_after_ready'], {'kernel': 1000, 'drive:data': 1000})
        res = {r['input']: r['resident_bytes'] for r in cached['residency']}
        self.assertEqual((res['kernel'], res['drive:data']), (1000, 1000))
        self.assertTrue(cached['cache_state_verified'] and cached['valid'])

    def test_cached_sample_without_cached_kernel_is_invalid(self):
        os.environ['FAKE_MODE'] = 'nocache'
        code, exc, rec = self.main(pairs='1')
        self.assertEqual(code, 1)
        self.assertEqual([s['valid'] for s in rec['samples']], [True, False])

    def test_reversed_serial_line_excluded_from_both_summaries(self):
        os.environ['FAKE_MODE'] = 'reversed_line'
        code, exc, rec = self.main(pairs='1')
        self.assertIsNone(exc)
        self.assertEqual(code, 1)
        self.assertFalse(rec['passed'])
        self.assertEqual(len(rec['samples']), 2)
        for sample in rec['samples']:
            self.assertTrue(sample['completed'] and sample['cleanup_verified'])
            self.assertFalse(sample['marks_in_order'] or sample['valid'])
            self.assertEqual(rec['summary'][sample['kind']]['valid_samples'], 0)

    def test_out_of_order_marks_complete_but_invalid(self):
        os.environ['FAKE_MODE'] = 'out_of_order'
        code, exc, rec = self.main(pairs='1')
        self.assertEqual(code, 1)
        s = rec['samples'][0]
        self.assertTrue(s['completed'])
        self.assertFalse(s['marks_in_order'])
        self.assertFalse(s['valid'])

    def failed(self, mode, message, pairs='1'):
        os.environ['FAKE_MODE'] = mode
        code, exc, rec = self.main(pairs=pairs)
        self.assertIsInstance(exc, RuntimeError)
        self.assertIn(message, str(exc))
        self.assertFalse(rec['passed'])
        self.assertIn(message, rec['error'])
        self.assertEqual(len(rec['samples']), 1)
        s = rec['samples'][0]
        self.assertFalse(s['completed'] or s['valid'])
        self.assertIn(message, s['error'])
        return rec, s

    def test_run_collision_preserves_existing_directory(self):
        run = self.host.base / 'runs' / 'bt-abc'
        work = run / 'bt-abc-000-cold'
        work.mkdir(parents=True)
        (work / 'other').write_text('keep')
        with patch.object(bt.secrets, 'token_hex', return_value='abc'):
            _, exc, rec = self.main()
        self.assertIsInstance(exc, FileExistsError)
        self.assertFalse(rec['passed'] or rec['cleanup_verified'])
        self.assertEqual((work / 'other').read_text(), 'keep')
        self.assertFalse(self.ip_calls() or self.jailer_calls())

    def test_existing_cgroup_is_not_removed(self):
        cg = self.host.cgroup_root / 'bt-abc-000-cold'
        cg.mkdir()
        (cg / 'cgroup.procs').write_text('')
        with patch.object(bt.secrets, 'token_hex', return_value='abc'):
            _, exc, rec = self.main()
        self.assertIsInstance(exc, bt.Refusal)
        self.assertFalse(rec['samples'][0]['cleanup_verified'])
        self.assertTrue(cg.exists())
        self.assertFalse(self.ip_calls() or self.jailer_calls())

    def test_unconfirmed_namespace_removal(self):
        os.environ['FAKE_MODE'] = 'retain_namespace'
        code, exc, rec = self.main()
        self.assertIsNone(exc)
        self.assertEqual(code, 1)
        self.assertFalse(rec['passed'] or rec['cleanup_verified'])
        sample, = rec['samples']
        self.assertFalse(sample['cleanup_verified'] or sample['valid'])
        self.assertTrue((self.host.netns_root / sample['id']).exists())

    def test_replaced_paths_never_deleted(self):
        for kind in ('run', 'work', 'namespace', 'cgroup'):
            with self.subTest(kind=kind):
                busy = self.host.cgroup_busy
                ident = 'bt-' + kind
                sid = ident + '-000-cold'
                run = self.host.base / 'runs' / ident
                path = {'run': run, 'work': run / sid, 'namespace': self.host.netns_root / sid,
                        'cgroup': self.host.cgroup_root / sid}[kind]

                def replace(cg):
                    result = busy(cg)
                    path.rename(path.with_suffix('.original'))
                    if kind == 'namespace':
                        path.write_text('keep')
                    else:
                        path.mkdir()
                    return result

                with patch.object(bt.secrets, 'token_hex', return_value=kind), patch.object(self.host, 'cgroup_busy', replace):
                    code, exc, rec = self.main(pairs='1')
                self.assertIsNone(exc)
                self.assertEqual(code, 1)
                self.assertFalse(rec['passed'] or rec['cleanup_verified'])
                self.assertFalse(rec['samples'][0]['cleanup_verified'])
                self.assertTrue(path.exists())
                self.assertTrue(path.with_suffix('.original').exists())

                if kind == 'cgroup':
                    self.assertTrue((run / sid).is_dir())
                    self.assertTrue((self.host.netns_root / sid).exists())
                    self.assertNotIn('netns del ' + sid, self.ip_calls())

    def test_cgroup_removal_must_be_confirmed_before_other_cleanup(self):
        remove = self.host.remove_cgroup
        for mode in ('busy', 'noop', 'lost_reply'):
            with self.subTest(mode=mode):
                def fail(cg):
                    if mode == 'noop':
                        return
                    if mode == 'lost_reply':
                        remove(cg)
                    raise OSError('simulated cgroup removal failure')

                with patch.object(self.host, 'remove_cgroup', fail):
                    code, exc, rec = self.main(pairs='1')
                self.assertIsNone(exc)
                self.assertEqual(code, 1)
                self.assertFalse(rec['passed'] or rec['cleanup_verified'])
                sample, = rec['samples']
                self.assertFalse(sample['cleanup_verified'] or sample['valid'])
                sid = sample['id']
                self.assertEqual((self.host.cgroup_root / sid).exists(), mode != 'lost_reply')
                self.assertTrue((self.host.base / 'runs' / rec['run_id'] / sid).is_dir())
                self.assertTrue((self.host.netns_root / sid).exists())
                self.assertNotIn('netns del ' + sid, self.ip_calls())

    def test_run_directory_cleanup_failure(self):
        remove = self.host.remove_cgroup

        def leave_marker(cg):
            remove(cg)
            run, = (self.host.base / 'runs').iterdir()
            (run / 'unrelated').write_text('keep')

        with patch.object(self.host, 'remove_cgroup', leave_marker):
            code, exc, rec = self.main(pairs='1')
        self.assertIsNone(exc)
        self.assertEqual(code, 1)
        self.assertFalse(rec['passed'] or rec['cleanup_verified'])
        self.assertIn('cleanup_error', rec)
        self.assertEqual((self.host.base / 'runs' / rec['run_id'] / 'unrelated').read_text(), 'keep')

    def test_namespace_created_before_add_timeout_is_not_claimed(self):
        run = bt.run

        def lose_reply(*args, **kwargs):
            result = run(*args, **kwargs)
            if args[:3] == ('ip', 'netns', 'add'):
                # The fake ip recorded the effect, but the caller never saw success.
                raise bt.subprocess.TimeoutExpired(args, 60)
            return result

        with patch.object(bt, 'run', lose_reply):
            _, exc, rec = self.main()
        self.assertIsInstance(exc, bt.subprocess.TimeoutExpired)
        self.assertFalse(rec['passed'])
        sample, = rec['samples']
        self.assertEqual(self.ip_calls(), ['netns add ' + sample['id']])
        self.assertEqual(self.jailer_calls(), [])
        self.assertEqual(self.host.drops, 0)
        self.assertFalse(sample['cleanup_verified'])
        self.assertFalse(sample['valid'] or sample['completed'])
        self.assertIn('namespace creation unconfirmed', sample['cleanup_errors'][0])
        self.assertFalse(rec['cleanup_verified'])
        report = self.host.base / 'reports' / rec['run_id']
        self.assertFalse((report / (sample['id'] + '.serial.log')).exists())
        self.assertEqual(list((self.host.base / 'runs').iterdir()), [])

    def test_early_exit_fails_closed_and_cleans(self):
        rec, s = self.failed('early_exit', 'VMM exited before the ready mark')
        self.assertTrue(s['cleanup_verified'])
        self.assertEqual(list((self.host.base / 'runs').iterdir()), [])

    def test_nested_cache_scope_survives_hidden_hypervisor_flag(self):
        facts = self.host.facts()
        facts.update(nested=False, cpu={'hypervisor_flag': False})
        with patch.object(self.host, 'facts', return_value=facts):
            code, exc, rec = self.main(pairs='1')
        self.assertEqual(code, 0, exc)
        self.assertTrue(rec['host']['nested'])
        self.assertFalse(rec['host']['cpu']['hypervisor_flag'])
        self.assertFalse(rec['parent_cache_controlled'])

    def test_open_console_needs_no_trailing_newline(self):
        os.environ['FAKE_MODE'] = 'no_newline'
        code, exc, rec = self.main(pairs='1')
        self.assertEqual(code, 0, exc)
        self.assertTrue(rec['passed'])
        for sample in rec['samples']:
            self.assertTrue(sample['valid'] and sample['cleanup_verified'])
            log = self.host.base / 'reports' / rec['run_id'] / (sample['id'] + '.serial.log')
            self.assertEqual(log.read_bytes(), b'Linux version Run /init M0_GUEST_READY')

    def test_partial_ready_times_out_with_earlier_marks(self):
        _, sample = self.failed('partial_ready', 'ready mark deadline exceeded')
        self.assertEqual(set(sample['marks_seconds']), {'kernel', 'init'})
        self.assertTrue(sample['cleanup_verified'])

    def test_timeout_wins_over_marks_published_after_wait(self):
        original = bt.Serial.start

        def late(reader):
            wait = reader.ready.wait

            def timed_out(timeout):
                wait(timeout)
                return False

            reader.ready.wait = timed_out
            original(reader)

        with patch.object(bt.Serial, 'start', late):
            rec, s = self.failed('ok', 'ready mark deadline exceeded')
        self.assertIn('ready', s['marks_seconds'])
        self.assertTrue(s['cleanup_verified'])

    def test_serial_failure_after_ready_invalidates_sample(self):
        original = bt.Serial.run

        def failed_drain(reader):
            original(reader)
            if reader.eof:
                reader.error = 'serial drain failed'

        with patch.object(bt.Serial, 'run', failed_drain):
            rec, s = self.failed('ok', 'serial drain failed')
        self.assertTrue(s['cleanup_verified'])
        self.assertEqual(rec['summary']['cold']['valid_samples'], 0)

    def test_launch_time_counts_against_ready_deadline(self):
        # The console arrives immediately after a slow process launch.
        times = iter([0])
        with patch.object(bt.time, 'monotonic_ns', side_effect=lambda: next(times, 5_000_000_001)):
            rec, s = self.failed('ok', 'ready mark deadline exceeded')
        self.assertTrue(s['cleanup_verified'])

    def test_serial_flood_fails(self):
        rec, s = self.failed('flood', 'serial output exceeded 2 MiB')
        self.assertTrue(s['cleanup_verified'])

    def test_ready_deadline_kills_and_cleans(self):
        rec, s = self.failed('silent', 'ready mark deadline exceeded')
        self.assertTrue(s['cleanup_verified'])
        self.assertEqual(s['marks_seconds'], {})

    def test_missing_earlier_mark_fails(self):
        self.profile = self.write_profile(marks=[['kernel', 'Linux version'], ['absent', 'NEVER'], ['ready', 'M0_GUEST_READY']])
        self.failed('ok', 'marks missing before ready: absent')

    def test_stubborn_vmm_is_killed(self):
        os.environ['FAKE_MODE'] = 'stubborn'
        code, exc, rec = self.main(pairs='1')
        self.assertIsInstance(exc, bt.subprocess.TimeoutExpired)
        s, = rec['samples']
        self.assertNotIn('teardown_seconds', s)
        self.assertFalse(s['completed'] or s['valid'] or rec['passed'])
        self.assertTrue(s['cleanup_verified'] and rec['cleanup_verified'])
        self.assertEqual(rec['summary']['cold']['valid_samples'], 0)

    def test_busy_cgroup_retains_runtime_files(self):
        os.environ['FAKE_MODE'] = 'busy'
        code, exc, rec = self.main(pairs='1')
        self.assertEqual(code, 1)
        s = rec['samples'][0]
        self.assertFalse(s['cleanup_verified'] or s['valid'])
        self.assertTrue(s['completed'])
        self.assertIn('teardown_seconds', s)
        self.assertFalse(rec['cleanup_verified'] or rec['passed'])
        self.assertIn('cgroup still has processes; retaining runtime files', s['cleanup_errors'])
        self.assertTrue((self.host.base / 'runs' / rec['run_id'] / s['id']).exists())
        self.assertEqual(len(rec['samples']), 1)
        self.assertEqual(len(self.jailer_calls()), 1)
        self.assertEqual(rec['summary']['cached']['valid_samples'], 0)

    def assert_refused(self, message, pairs='1'):
        code, exc, rec = self.main(pairs=pairs)
        self.assertIsInstance(exc, bt.Refusal, exc)
        self.assertIn(message, str(exc))
        self.assertIsNone(rec)
        self.assertEqual(list((self.host.base / 'reports').iterdir()), [])
        self.assertEqual(self.ip_calls(), [])
        self.assertEqual(self.jailer_calls(), [])
        self.assertEqual(self.host.drops, 0)

    def test_refusals_before_any_effect(self):
        self.assert_refused('--pairs must be', pairs='0')
        self.assert_refused('--pairs must be', pairs=str(bt.MAX_PAIRS + 1))
        self.host.identity_error = RuntimeError('Root and exact pinned isolated lab hostname/SMBIOS UUID required')
        code, exc, rec = self.main()
        self.assertIn('pinned isolated lab', str(exc))
        self.assertEqual(list((self.host.base / 'reports').iterdir()), [])
        self.host.identity_error = None
        self.host.fs = 'ext4'
        self.assert_refused('XFS')
        self.host.fs = 'xfs'
        # Concurrent jobs can free disk space between two real measurements.
        self.host.min_free = bt.Host.min_free
        with patch.object(bt.shutil, 'disk_usage') as usage:
            usage.return_value.free = self.host.min_free - 1
            self.assert_refused('less than 4 GiB free')
            usage.assert_called_once_with(self.host.base)
        self.host.min_free = 0
        self.assertEqual(bt.Host.min_free, 4 * 1024**3)
        (self.host.base / 'runs').rmdir()
        self.assert_refused('prepared directory')
        (self.host.base / 'runs').mkdir()
        self.host.cgroup_root.rmdir()
        self.assert_refused('cgroup parent')
        self.host.cgroup_root.mkdir()
        with open(self.host.base / 'boot-timing.lock', 'a') as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_refused('holds the lock')
        bt.PINS['jailer-v1.16.0-x86_64'] = '0' * 64
        self.assert_refused('runtime checksum mismatch')
        bt.PINS['jailer-v1.16.0-x86_64'] = sha(self.host.runtime / 'jailer-v1.16.0-x86_64')
        self.data.write_bytes(b'changed')
        self.assert_refused('drive data checksum mismatch')
        self.data.write_bytes(b'd' * 3000)
        self.kernel.write_bytes(b'changed')
        self.assert_refused('kernel checksum mismatch')


if __name__ == '__main__':
    unittest.main()

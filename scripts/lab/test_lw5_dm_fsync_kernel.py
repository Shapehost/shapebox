"""Real-kernel tests for two LW5 tools: the device-mapper fsync-error target and
the helper-death breakpoint (scripts/lab/lw5_lab02/lw5-dm-fsync.sh, lw5-helper-kill.sh).

They need root in a privileged Linux container with dm-flakey, losetup,
dmsetup, mkfs.ext4, findmnt, gdb and a Go toolchain, and they run only with
LW5_KERNEL_TEST=1. They never touch a device, mapping or process of anyone
else: the dm test makes its own 64 MiB loop-backed mapping through the payload
(relocated host files, real /dev), and the gdb test attaches only to a Go
process it started. Example (Mac Colima, one container):
  docker run --rm --privileged --memory 3g -v "$PWD":/src -w /src golang:1.27.3 sh -c \
    'apt-get install -y gdb dmsetup e2fsprogs procps && LW5_KERNEL_TEST=1 python3 -B -m unittest \
     discover -s scripts/lab -p test_lw5_dm_fsync_kernel.py -v'
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_lw5_lab02_payloads as t  # noqa: E402

ENABLED = os.environ.get('LW5_KERNEL_TEST') == '1' and sys.platform.startswith('linux') and os.geteuid() == 0
NAME = 'lw5fsync-' + t.RUN


def sh(*argv):
    return subprocess.run(list(argv), capture_output=True, text=True)


@unittest.skipUnless(ENABLED, 'needs LW5_KERNEL_TEST=1 and root on Linux (privileged container)')
class DmKernel(unittest.TestCase):
    def setUp(self):
        sh('modprobe', 'dm-flakey')
        if 'flakey' not in sh('dmsetup', 'targets').stdout:
            self.fail('the kernel lists no flakey target: dm-flakey is unavailable here')
        self.f = t.Fixture(self)
        os.unlink(str(self.f.bin / 'systemctl'))
        self.f.replace = [('MIB, FREE_MARGIN = 1 << 20, 10 << 30', 'MIB, FREE_MARGIN = 1 << 20, 1 << 20')]
        self.addCleanup(self.cleanup)

    def cleanup(self):
        mnt = self.f.root / 'run/agents-cloud-lab/lw5' / t.RUN / 'fsync-mnt'
        sh('umount', str(mnt))
        if sh('dmsetup', 'info', NAME).returncode == 0:
            sh('dmsetup', 'remove', NAME)
        img = self.f.root / 'var/lib/agents-cloud-lab/lw5' / t.RUN / 'fsync.img'
        for line in sh('losetup', '-j', str(img)).stdout.splitlines():
            sh('losetup', '-d', line.split(':')[0])

    def go(self, mode, code=0, **extra):
        v = {'BOOT_ID': t.BOOT, 'RUN': t.RUN, 'MODE': mode, 'LAB_CONFIRM': '--lab-confirm=dm-fsync:%s:%s' % (mode, t.RUN)}
        if mode == 'create':
            v['SIZE_MIB'] = '64'
        v.update(extra)
        return t.one_json(self, self.f.run('lw5-dm-fsync.sh', v), code)

    def test_fsync_fails_only_while_armed_and_remove_leaves_nothing(self):
        d = self.go('create')
        self.assertEqual(d['verdict'], 'created', d)
        self.assertEqual(sh('dmsetup', 'info', '-c', '--noheadings', '-o', 'uuid', NAME).stdout.strip(), 'LW5-FSYNC-' + t.RUN)
        p1 = self.go('probe')['probe']
        self.assertEqual((p1['write'], p1['fsync']), ('ok', 'ok'), p1)
        a = self.go('arm')
        self.assertTrue(a['table_after'].endswith('flakey %s 0 0 1 1 error_writes' % d['loop_majmin']), a)
        self.assertIn('flakey', sh('dmsetup', 'table', NAME).stdout)
        p2 = self.go('probe')['probe']
        self.assertEqual(p2.get('fsync'), 'EIO', p2)
        self.assertEqual(self.go('disarm')['table_after'].split()[2], 'linear')
        self.assertEqual(self.go('status')['target_before'], 'linear')
        r = self.go('remove')
        self.assertEqual(r['verdict'], 'removed', r)
        self.assertNotEqual(sh('dmsetup', 'info', NAME).returncode, 0)
        img = self.f.root / 'var/lib/agents-cloud-lab/lw5' / t.RUN / 'fsync.img'
        self.assertFalse(img.exists())
        self.assertNotIn(str(img), sh('losetup', '-a').stdout)
        print('\nDM_KERNEL probe healthy=%s armed=%s' % (p1, p2))

    def test_a_foreign_mapping_with_the_name_is_never_touched(self):
        loopfile = self.f.dir / 'other.img'
        with open(str(loopfile), 'wb') as f:
            f.truncate(8 << 20)
        loop = sh('losetup', '--find', '--show', str(loopfile)).stdout.strip()
        self.addCleanup(sh, 'losetup', '-d', loop)
        majmin = sh('losetup', '--list', '--noheadings', '--raw', '-O', 'MAJ:MIN', loop).stdout.strip()
        self.assertEqual(sh('dmsetup', 'create', NAME, '--uuid', 'SOMEONE-ELSE', '--table', '0 16384 linear %s 0' % majmin).returncode, 0)
        before = sh('dmsetup', 'table', NAME).stdout
        self.assertIn('already exists', self.go('create', 2)['refused'])
        self.assertIn('no target', self.go('arm', 2)['refused'])
        self.assertIn('no target', self.go('remove', 2)['refused'])
        self.assertEqual(sh('dmsetup', 'table', NAME).stdout, before)
        self.assertEqual(sh('dmsetup', 'info', '-c', '--noheadings', '-o', 'uuid', NAME).stdout.strip(), 'SOMEONE-ELSE')


GO_STORE = '''package checkpoint

type Store struct{ n int }

//go:noinline
func (s *Store) ClaimResume(x int) int { s.n += x; return s.n }
'''
GO_MAIN = '''package main

import (
	"os"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

func main() {
	s := &checkpoint.Store{}
	for {
		if _, e := os.Stat(os.Args[1]); e == nil {
			os.Remove(os.Args[1])
			s.ClaimResume(1)
			os.WriteFile(os.Args[2], []byte("called"), 0o644)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
'''


@unittest.skipUnless(ENABLED and shutil.which('gdb') and shutil.which('go'), 'needs LW5_KERNEL_TEST=1, root, gdb and go')
class GdbKernel(unittest.TestCase):
    """The payload's real gdb script against a Go process with the boundary's exact symbol."""

    @classmethod
    def setUpClass(cls):
        cls.build = Path(tempfile.mkdtemp(prefix='lw5go-', dir='/tmp'))
        (cls.build / 'internal/checkpoint').mkdir(parents=True)
        (cls.build / 'cmd/fakehelper').mkdir(parents=True)
        (cls.build / 'go.mod').write_text('module github.com/ccycv/agents-cloud\n\ngo 1.22\n')
        (cls.build / 'internal/checkpoint/store.go').write_text(GO_STORE)
        (cls.build / 'cmd/fakehelper/main.go').write_text(GO_MAIN)
        r = subprocess.run(['go', 'build', '-mod=mod', '-trimpath', '-buildvcs=false', '-ldflags=-buildid=', '-o', 'fakehelper',
                            './cmd/fakehelper'], cwd=str(cls.build), capture_output=True, text=True,
                           env=dict(os.environ, GOFLAGS='', GOWORK='off', CGO_ENABLED='0'))
        if r.returncode != 0:
            raise RuntimeError('go build failed: ' + r.stderr)
        cls.exe = (cls.build / 'fakehelper').read_bytes()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(str(cls.build), True)

    def fixture(self):
        trig, called = self.build / ('trigger-%d' % time.monotonic_ns()), self.build / ('called-%d' % time.monotonic_ns())
        f = t.KillFixture(self, with_gdb=False, argv=(str(self.build / 'fakehelper'), str(trig), str(called)), exe=self.exe)
        f.env['PATH'] = '%s:/usr/local/go/bin:/usr/bin:/bin:/usr/sbin:/sbin' % f.bin
        return f, trig, called

    def values(self, **extra):
        return t.kill_values(HELPER_SHA256=hashlib.sha256(self.exe).hexdigest(), **extra)

    def test_hit_stops_then_kills_exactly_the_process(self):
        f, trig, called = self.fixture()
        f.hit_later(before=lambda: trig.write_text('1'))
        d = t.one_json(self, f.run('lw5-helper-kill.sh', self.values(), timeout=120), 0)
        self.assertEqual(d['verdict'], 'killed', d)
        self.assertEqual(d['gdb_exit'], 0)
        f.proc.wait(timeout=10)
        self.assertEqual(f.proc.returncode, -9)
        self.assertIn('T', f.kernel.states)
        self.assertFalse(called.exists(), 'the boundary function returned before the kill')
        print('\nGDB_KERNEL hit: gdb_exit=%s helper_exit=%s states=%s' % (d['gdb_exit'], f.proc.returncode, f.kernel.states))

    def test_disarm_detaches_and_leaves_no_breakpoint_behind(self):
        f, trig, called = self.fixture()
        d = t.one_json(self, f.run('lw5-helper-kill.sh', self.values(), timeout=120), 3)
        self.assertEqual((d['verdict'], d['disarm']), ('not_reached', 'detached'), d)
        self.assertIsNone(f.proc.poll())
        log = (f.state_dir() / 'k5-claim.gdb.log').read_text()
        trig.write_text('1')
        deadline = time.time() + 10
        while not called.exists() and time.time() < deadline:
            time.sleep(0.05)
        self.assertTrue(called.exists(), 'the function did not run after the disarm: ' + log[-400:])
        time.sleep(0.3)
        self.assertIsNone(f.proc.poll(), 'the process died after the disarm (a breakpoint was left): ' + log[-400:])
        status = Path('/proc/%d/status' % f.proc.pid).read_text()
        self.assertIn('TracerPid:\t0\n', status)
        print('\nGDB_KERNEL disarm: process alive and untraced after calling the boundary function')

    def test_a_symbol_the_binary_lacks_never_attaches(self):
        f, trig, called = self.fixture()
        d = t.one_json(self, f.run('lw5-helper-kill.sh', self.values(BOUNDARY='capture', LAB_CONFIRM='--lab-confirm=k5:capture:%s' % t.RUN),
                                   timeout=120), 2)
        self.assertIn('symbol is missing', d['refused'])
        self.assertIn('TracerPid:\t0\n', Path('/proc/%d/status' % f.proc.pid).read_text())
        self.assertIsNone(f.proc.poll())


if __name__ == '__main__':
    unittest.main()

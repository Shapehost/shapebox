"""Tests for the LW4 lab02 payloads (LNX-04 balloon, OPS-10 observe).

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9) or in a Linux container:
  python3 -B -m unittest discover -s scripts/lab -p 'test_lw_lab02_lw4.py'

The payloads need root on lab02. These tests run them past the host check on
the relocated temporary root of test_lw_lab02_payloads.Fixture. For the
balloon, the allocation and its release are replaced by a recorder that moves
a fake /proc/meminfo MemAvailable by the same amount, so the fill loop, the
floor, the not-reached and the signal paths run without allocating. The real
allocate() is tested on its own, with a fake libc mlock. For the
OPS-10 observe, a fake loopback metrics endpoint serves values derived from
the fake /proc, cgroup and real statvfs values, with chosen deviations. The
pin rows are checked by test_lw_lab02_pins.py.
"""
import ctypes
import json
import mmap
import os
import re
import shlex
import signal
import subprocess
import tempfile
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from test_lw_lab02_payloads import BOOT, PATH_RE, Fixture, plain, text, write

RUN = 'lw4-20261201-l1'
MIB = 1 << 20

FAKE_ALLOCATE = r'''def allocate(mib, swap_on):
    import re as _re

    def mem(delta):
        p = os.path.join(os.environ['FAKE'], 'avail')
        a = int(open(p).read()) + delta
        open(p, 'w').write(str(a))
        t = open('/proc/meminfo').read()
        open('/proc/meminfo', 'w').write(_re.sub(r'MemAvailable: +[0-9]+ kB', 'MemAvailable: %d kB' % (a * 1024), t))
        with open(os.path.join(os.environ['FAKE'], 'mem.log'), 'a') as f:
            f.write('%+d\n' % -delta)

    if os.environ.get('FAKE_MLOCK_FAIL') and swap_on and os.path.exists(os.path.join(os.environ['FAKE'], 'mem.log')):
        raise OSError(12, 'mlock failed while swap is on')

    class Held:
        def close(self):
            mem(mib)
    mem(-mib)
    after = os.environ.get('FAKE_PRESSURE_AFTER')
    if after and len(open(os.path.join(os.environ['FAKE'], 'mem.log')).read().split()) == int(after):
        # another process takes memory during the fill: MemAvailable drops, not logged as the balloon's
        p = os.path.join(os.environ['FAKE'], 'avail')
        a = int(open(p).read()) - int(os.environ['FAKE_PRESSURE_MIB'])
        open(p, 'w').write(str(a))
        t = open('/proc/meminfo').read()
        open('/proc/meminfo', 'w').write(_re.sub(r'MemAvailable: +[0-9]+ kB', 'MemAvailable: %d kB' % (a * 1024), t))
    return (Held(), None)


'''


def python_def(src, name):
    a = src.index('def %s(' % name)
    return src[a:src.index('\ndef ', a + 1) + 1]


class BalloonFixture(Fixture):
    def __init__(self, test, avail=8192, total=16384, swap=0):
        Fixture.__init__(self, test)
        self.avail = avail
        write(self.fake / 'avail', str(avail))
        write(self.root / 'proc/meminfo', 'MemTotal:       %d kB\nMemFree:          100000 kB\nMemAvailable:   %d kB\nSwapTotal:      %d kB\n'
              % (total * 1024, avail * 1024, swap * 1024))
        (self.root / 'proc/self').mkdir(parents=True, exist_ok=True)

    def balloon(self, values, extra_env=None, timeout=60, hold_scale=True):
        t = text('lw4-mem-balloon.sh')
        t = t.replace(python_def(t, 'allocate'), FAKE_ALLOCATE)
        t = t.replace('SAMPLE_S, SETTLE_S = 2, 3', 'SAMPLE_S, SETTLE_S = 0.05, 0.05')
        if hold_scale:
            t = t.replace('int(sys.argv[3])\n', 'int(sys.argv[3]) / 30.0\n', 1)
        t = PATH_RE.sub(lambda m: str(self.root) + m.group(0), t)
        script = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t
        env = dict(self.env, **(extra_env or {}))
        return subprocess.Popen(['/bin/bash', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def log(self):
        p = self.fake / 'mem.log'
        return [int(x) for x in p.read_text().split()] if p.exists() else []

    def now(self):
        return int((self.fake / 'avail').read_text())


def children(pid):
    """The child PIDs of pid: /proc on Linux, pgrep elsewhere."""
    p = '/proc/%d/task/%d/children' % (pid, pid)
    if os.path.exists(p):
        return [int(x) for x in open(p).read().split()]
    return [int(x) for x in subprocess.run(['pgrep', '-P', str(pid)], capture_output=True, text=True).stdout.split()]


def values(leave='4096', hold='30', **kw):
    v = {'BOOT_ID': BOOT, 'RUN': RUN, 'LEAVE_MIB': leave, 'HOLD_S': hold, 'LAB_CONFIRM': '--lab-confirm=balloon:%s:%s' % (leave, RUN)}
    v.update(kw)
    return dict((k, x) for k, x in v.items() if x is not None)


class Balloon(unittest.TestCase):
    def done(self, p, code, timeout=60):
        out, err = p.communicate(timeout=timeout)
        self.assertEqual(p.returncode, code, out + err)
        lines = out.splitlines()
        self.assertEqual(len(lines), 1, out)
        if lines[0].startswith('refused: '):
            return lines[0]
        d = json.loads(lines[0])
        return d['refused'] if code == 2 else d

    def test_parses_and_never_touches_other_state(self):
        self.assertEqual(subprocess.run(['/bin/bash', '-n', str(Path(__file__).parent / 'lw_lab02/lw4-mem-balloon.sh')]).returncode, 0)
        body = text('lw4-mem-balloon.sh')
        compile(body[body.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0], 'balloon', 'exec')
        py = body[body.index("<<'PY'"):]
        for word in ('sysctl', 'systemctl', 'os.kill', 'cgroup', 'swapoff', 'subprocess', 'drop_caches', 'O_TRUNC'):
            self.assertNotIn(word, py, word)
        self.assertEqual(re.findall(r"open\('([^']+)', 'w'\)", py), ['/proc/self/oom_score_adj'])

    def test_refuses_bad_values_before_anything_runs(self):
        for k, x in (('LEAVE_MIB', '1023'), ('LEAVE_MIB', '262145'), ('LEAVE_MIB', '04096'), ('LEAVE_MIB', '4096 '), ('HOLD_S', '29'),
                     ('HOLD_S', '601'), ('RUN', 'lw7-20261201-x'), ('BOOT_ID', 'x'), ('LAB_CONFIRM', '--lab-confirm=balloon:4095:%s' % RUN),
                     ('LAB_CONFIRM', None)):
            v = values(**{k: x})
            if k == 'LEAVE_MIB':
                v['LAB_CONFIRM'] = '--lab-confirm=balloon:%s:%s' % (x, RUN)
            r = plain('lw4-mem-balloon.sh', v)
            self.assertEqual((r.returncode, r.stdout.split(':')[0]), (2, 'refused'), (k, x, r.stdout))
            self.assertTrue(r.stdout.startswith('refused: ' + k), (k, x, r.stdout))
        r = plain('lw4-mem-balloon.sh', values())  # this Mac is not lab02
        self.assertEqual(r.returncode, 2)

    def test_fills_to_leave_holds_and_frees(self):
        f = BalloonFixture(self, avail=8192)
        d = self.done(f.balloon(values(leave='4096')), 0)
        self.assertEqual(d['verdict'], 'held')
        log = f.log()
        self.assertEqual(sum(x for x in log if x > 0), 4096)
        self.assertTrue(all(0 < x <= 64 for x in log if x > 0))
        self.assertEqual(sum(log), 0)  # everything freed
        self.assertEqual((d['filled_mib'], d['reached_mib'], d['after_mib']), (4096, 4096, 8192))
        self.assertLessEqual(d['samples_max_mib'], 4096 + 128)
        self.assertEqual((f.root / 'proc/self/oom_score_adj').read_text(), '1000')
        rec = json.loads((f.root / 'run/agents-cloud-lab/lw4' / RUN / 'balloon-4096.json').read_text())
        self.assertEqual(rec['verdict'], 'held')
        self.assertIn('already recorded', self.done(f.balloon(values(leave='4096')), 2))
        self.assertEqual(self.done(f.balloon(values(leave='5000', LAB_CONFIRM='--lab-confirm=balloon:5000:%s' % RUN)), 0)['filled_mib'], 3192)

    def test_refuses_another_boot_or_host_before_anything_runs(self):
        f = BalloonFixture(self, avail=8192)
        write(f.root / 'proc/sys/kernel/random/boot_id', BOOT.replace('d', 'e', 1) + '\n')
        self.assertIn('not the boot BOOT_ID names', self.done(f.balloon(values()), 2))
        write(f.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        write(f.root / 'etc/hostname', 'agents-cloud-m0-01\n')
        self.assertIn('not lab02 (hostname)', self.done(f.balloon(values()), 2))
        self.assertEqual(f.log(), [])
        self.assertFalse((f.root / 'run').exists())

    def test_refuses_when_memavailable_is_already_low(self):
        f = BalloonFixture(self, avail=4300)
        self.assertIn('not above LEAVE_MIB', self.done(f.balloon(values(leave='4096')), 2))
        self.assertEqual(f.log(), [])

    def test_floor_during_the_hold_frees_and_stops(self):
        f = BalloonFixture(self, avail=8192)
        p = f.balloon(values(leave='1024', hold='600'), hold_scale=False)

        def pressure():
            while p.poll() is None:
                if f.log() and sum(f.log()) >= 1024:
                    time.sleep(0.2)
                    a = f.now()
                    (f.fake / 'avail').write_text(str(a - 700))
                    t = (f.root / 'proc/meminfo').read_text()
                    (f.root / 'proc/meminfo').write_text(re.sub(r'MemAvailable: +[0-9]+ kB', 'MemAvailable: %d kB' % ((a - 700) * 1024), t))
                    return
                time.sleep(0.01)
        threading.Thread(target=pressure, daemon=True).start()
        d = self.done(p, 4, timeout=30)
        self.assertEqual(d['verdict'], 'floor')
        self.assertLess(d['samples_min_mib'], 512)
        self.assertEqual(sum(x for x in f.log() if x > 0), 7168)
        self.assertEqual(sum(f.log()), 0)

    def test_not_reached_when_memory_does_not_come_down(self):
        f = BalloonFixture(self, avail=8192, total=2048)
        d = self.done(f.balloon(values(leave='4096')), 3)
        self.assertEqual(d['verdict'], 'not_reached')
        self.assertEqual(sum(f.log()), 0)

    def test_mlock_failure_with_swap_is_a_fault_and_frees(self):
        f = BalloonFixture(self, avail=8192, swap=1024)
        d = self.done(f.balloon(values(leave='4096'), {'FAKE_MLOCK_FAIL': '1'}), 4)
        self.assertEqual(d['verdict'], 'fault')
        self.assertIn('mlock failed', d['failure'])
        self.assertEqual(sum(f.log()), 0)

    def test_floor_during_the_fill_frees_and_stops(self):
        # Another process takes memory while the balloon fills: the fill stops at the floor, frees and never holds.
        f = BalloonFixture(self, avail=8192)
        d = self.done(f.balloon(values(leave='4096'), {'FAKE_PRESSURE_AFTER': '3', 'FAKE_PRESSURE_MIB': '7700'}), 4)
        self.assertEqual(d['verdict'], 'floor')
        self.assertEqual(d['floor_at_fill_mib'], 192)
        self.assertNotIn('held_from', d)
        self.assertEqual(sum(x for x in f.log() if x > 0), 192)
        self.assertEqual(sum(f.log()), 0)

    def test_the_real_allocate_locks_or_refuses_with_swap(self):
        # The fixture replaces allocate(); this runs the payload's own allocate() with a fake libc mlock.
        src = python_def(text('lw4-mem-balloon.sh'), 'allocate')

        def run(rc, swap_on):
            calls = []

            class Libc:
                def mlock(self, addr, size):
                    calls.append(size.value)
                    return rc
            fake = types.SimpleNamespace(c_char=ctypes.c_char, addressof=ctypes.addressof, c_void_p=ctypes.c_void_p,
                                         c_size_t=ctypes.c_size_t, CDLL=lambda *a, **k: Libc(), get_errno=lambda: 12)
            ns = {'mmap': mmap, 'ctypes': fake, 'doc': {}, 'MIB': MIB, 'OSError': OSError}
            exec(src, ns)
            try:
                held = ns['allocate'](4, swap_on)
            except OSError as e:
                return calls, ns['doc'], None, e
            return calls, ns['doc'], held, None

        calls, doc, held, err = run(-1, True)
        self.assertEqual((calls, held), ([4 * MIB], None))
        self.assertIn('mlock failed while swap is on', str(err))
        self.assertNotIn('mlock', doc)
        calls, doc, held, err = run(-1, False)
        self.assertIsNone(err)
        m, buf = held
        held = None
        self.assertTrue(doc['mlock'].startswith('failed (errno 12)'), doc)
        self.assertEqual((m[0], m[mmap.PAGESIZE], m[4 * MIB - mmap.PAGESIZE]), (1, 1, 1))  # touched instead
        del buf
        m.close()
        calls, doc, held, err = run(0, True)
        self.assertEqual((calls, doc, err), ([4 * MIB], {}, None))
        m, buf = held
        held = None
        self.assertEqual(m[0], 0)
        del buf
        m.close()

    def test_sigterm_frees_and_exits_4(self):
        f = BalloonFixture(self, avail=8192)
        p = f.balloon(values(leave='4096', hold='600'), hold_scale=False)
        t = time.monotonic()
        while sum(f.log()) < 4096 and time.monotonic() - t < 20:
            time.sleep(0.02)
        time.sleep(0.2)
        for k in children(p.pid):
            os.kill(k, signal.SIGTERM)
        d = self.done(p, 4, timeout=20)
        self.assertEqual((d['verdict'], d['signal']), ('interrupted', 'SIGTERM'))
        self.assertEqual(sum(f.log()), 0)


# ------------------------------------------------------------ OPS-10 -------
FAKE_SYSTEMCTL = '#!/bin/sh\n[ "$*" = "show agents-cloud-helper.service -pMainPID --value" ] || exit 9\necho "${FAKE_PID:-777}"\n'


class Ops10Fixture(Fixture):
    def __init__(self, test):
        Fixture.__init__(self, test)
        write(self.bin / 'systemctl', FAKE_SYSTEMCTL, 0o755)
        fd = self.root / 'proc/777/fd'
        fd.mkdir(parents=True)
        for i in range(37):
            (fd / str(i)).write_text('')
        write(self.root / 'proc/777/limits', 'Limit                     Soft Limit           Hard Limit           Units\n'
              'Max processes             62987                62987                processes\n'
              'Max open files            65536                524288               files\n')
        h = self.root / 'sys/fs/cgroup/system.slice/agents-cloud-helper.service'
        write(h / 'pids.current', '12\n')
        write(h / 'memory.current', '%d\n' % (300 * MIB))
        write(h / 'memory.events', 'low 0\nhigh 0\nmax 4\noom 2\noom_kill 1\noom_group_kill 0\n')
        write(self.root / 'proc/vmstat', 'nr_free_pages 1000\noom_kill 3\n')
        self.state, self.rt = self.dir / 'state', self.dir / 'runtime'
        self.state.mkdir()
        self.rt.mkdir()
        self.dev = {}
        self.missing = set()
        self.extra = ''
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = outer.metrics().encode() if self.path == '/metrics' else b''
                self.send_response(200 if self.path == '/metrics' else 404)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)

    def fs(self):
        return 'state=%s,runtime=%s' % (self.state, self.rt)

    def compose(self, name, values):
        t = Fixture.compose(self, name, values)
        assert t.count('REFRESH_S = 35\n') == 1
        return t.replace('REFRESH_S = 35\n', 'REFRESH_S = %s\n' % getattr(self, 'refresh', 0.05))

    def metrics(self):
        v = {'agents_cloud_node_helper_process_metrics_up': 1, 'agents_cloud_node_helper_max_fds': 65536, 'agents_cloud_node_helper_open_fds': 35,
             'agents_cloud_node_helper_goroutines': 41, 'agents_cloud_node_helper_cgroup_pids': 12,
             'agents_cloud_node_helper_cgroup_memory_bytes': 300 * MIB + 5 * MIB, 'agents_cloud_node_helper_cgroup_oom_events_total': 2,
             'agents_cloud_node_helper_cgroup_oom_kills_total': 1, 'agents_cloud_node_host_oom_kills_total': 3}
        for name, path in (('state', self.state), ('runtime', self.rt)):
            st = os.statvfs(str(path))
            v['agents_cloud_node_filesystem_size_bytes{volume="%s"}' % name] = st.f_blocks * st.f_bsize
            v['agents_cloud_node_filesystem_free_bytes{volume="%s"}' % name] = st.f_bavail * st.f_bsize - 10 * MIB
            v['agents_cloud_node_filesystem_free_inodes{volume="%s"}' % name] = st.f_ffree
        for k, d in self.dev.items():
            v[k] = d(v[k]) if callable(d) else d
        lines = ['# HELP x y', '# TYPE agents_cloud_node_helper_open_fds gauge', 'agents_cloud_go_goroutines 9']
        lines += ['%s %s' % (k, 'NaN' if isinstance(x, float) and x != x else repr(x)) for k, x in v.items() if k not in self.missing]
        lines += ['agents_cloud_node_helper_launches_total{path="start",outcome="success"} 4',
                  'agents_cloud_node_helper_launch_stage_seconds_count{path="start",stage="guest_ready"} 4',
                  'agents_cloud_node_helper_launch_stage_failures_total{path="start",stage="runtime_spawn"} 0',
                  'agents_cloud_node_relay_bytes_total{relay="file_stream",direction="sent"} 1048576']
        return '\n'.join(lines) + '\n' + self.extra

    def observe(self, code=0, **kw):
        v = {'METRICS': '127.0.0.1:%d' % self.server.server_address[1], 'FILESYSTEMS': self.fs()}
        v.update(kw)
        r = self.run('lw4-ops10-observe.sh', v)
        assert r.returncode == code, r.stdout + r.stderr
        line = r.stdout.strip()
        return line if line.startswith('refused: ') else json.loads(line)


class Ops10(unittest.TestCase):
    def rows(self, d):
        return dict((r['check'], r['result']) for r in d['comparisons'])

    def test_read_only_text(self):
        body = text('lw4-ops10-observe.sh')
        py = body[body.index("<<'PY'"):]
        compile(py.split('\n', 1)[1].rsplit('\nPY\n', 1)[0], 'ops10', 'exec')
        for word in ("'w'", 'O_WRONLY', 'O_RDWR', 'O_CREAT', 'os.kill', 'urlopen(', 'method=', 'data='):
            self.assertNotIn(word, py, word)
        self.assertEqual(re.findall(r"subprocess\.run\(\[([^\]]+)\]", py), ["'systemctl', 'show', 'agents-cloud-helper.service', '-pMainPID', '--value'"])

    def test_refuses_bad_values(self):
        for k, x in (('METRICS', '0.0.0.0:9465'), ('METRICS', '127.0.0.1:0'), ('METRICS', '127.0.0.1:70000'), ('METRICS', 'localhost:9465'),
                     ('FILESYSTEMS', 'runtime=/x'), ('FILESYSTEMS', 'state=x'), ('FILESYSTEMS', 'state=/a,cache=/b'), ('FILESYSTEMS', 'state=/a/../b'),
                     ('FILESYSTEMS', 'state=/a;id')):
            r = plain('lw4-ops10-observe.sh', {'METRICS': '127.0.0.1:9465', 'FILESYSTEMS': 'state=/var/lib/n', k: x})
            self.assertEqual((r.returncode, r.stdout.split(':')[0]), (2, 'refused'), (k, x))
            self.assertIn(k, r.stdout, (k, x))

    def test_everything_matches(self):
        f = Ops10Fixture(self)
        d = f.observe()
        self.assertEqual(d['observation'], 'complete')
        self.assertTrue(d['all_match'], d['comparisons'])
        self.assertEqual(len(d['comparisons']), 9 + 6)
        self.assertEqual(d['host']['open_fds'], 37)
        self.assertEqual(d['host']['max_fds'], 65536)
        self.assertEqual(d['launch'], {'agents_cloud_node_helper_launch_stage_failures_total{path="start",stage="runtime_spawn"}': 0.0,
                                       'agents_cloud_node_helper_launch_stage_seconds_count{path="start",stage="guest_ready"}': 4.0,
                                       'agents_cloud_node_helper_launches_total{path="start",outcome="success"}': 4.0})
        self.assertEqual(list(d['relay']), ['agents_cloud_node_relay_bytes_total{relay="file_stream",direction="sent"}'])

    def test_each_deviation_is_reported(self):
        cases = [('agents_cloud_node_helper_process_metrics_up', 0, 'helper poll up'),
                 ('agents_cloud_node_helper_max_fds', 1024, 'helper max fds'),
                 ('agents_cloud_node_helper_open_fds', 46, 'helper open fds'),
                 ('agents_cloud_node_helper_goroutines', 0, 'helper goroutines'),
                 ('agents_cloud_node_helper_cgroup_pids', 17, 'helper cgroup pids'),
                 ('agents_cloud_node_helper_cgroup_memory_bytes', 380 * MIB, 'helper cgroup memory'),
                 ('agents_cloud_node_helper_cgroup_oom_events_total', 3, 'helper cgroup oom events'),
                 ('agents_cloud_node_helper_cgroup_oom_kills_total', 0, 'helper cgroup oom kills'),
                 ('agents_cloud_node_host_oom_kills_total', 4, 'host oom kills'),
                 ('agents_cloud_node_filesystem_size_bytes{volume="runtime"}', lambda x: x + 4096, 'fs size runtime'),
                 ('agents_cloud_node_filesystem_free_bytes{volume="state"}', lambda x: x - max(600 * MIB, x // 20), 'fs free state'),
                 ('agents_cloud_node_filesystem_free_inodes{volume="state"}', lambda x: x + 5000 + x // 50, 'fs inodes state')]
        for series, value, check in cases:
            f = Ops10Fixture(self)
            f.dev = {series: value}
            d = f.observe()
            rows = self.rows(d)
            self.assertEqual(rows[check], 'differs', (check, d['comparisons']))
            self.assertEqual([k for k, v in rows.items() if v != 'match'], [check])
            self.assertFalse(d['all_match'])
            self.assertEqual(d['mismatches'], 1)

    def test_a_refresh_between_host_reads_is_matched(self):
        f = Ops10Fixture(self)
        calls = {'n': 0}

        def stale_then_fresh(x):
            calls['n'] += 1
            return x if calls['n'] > 1 else 999  # the first scrape still holds an old value
        f.dev = {'agents_cloud_node_helper_open_fds': lambda x: stale_then_fresh(37)}
        d = f.observe()
        self.assertTrue(d['all_match'], d['comparisons'])
        self.assertEqual(d['first_scrape']['agents_cloud_node_helper_open_fds'], 999)
        f2 = Ops10Fixture(self)
        calls['n'] = 0
        f2.dev = {'agents_cloud_node_helper_open_fds': lambda x: 37 if calls.__setitem__('n', calls['n'] + 1) or calls['n'] == 1 else 999}
        self.assertEqual(self.rows(f2.observe())['helper open fds'], 'differs')

    def test_a_host_change_during_the_wait_matches_the_second_host_read(self):
        f = Ops10Fixture(self)
        f.refresh = 0.6
        pids = f.root / 'sys/fs/cgroup/system.slice/agents-cloud-helper.service/pids.current'
        calls = {'n': 0}

        def after_change(x):
            calls['n'] += 1
            if calls['n'] == 1:
                threading.Timer(0.3, lambda: pids.write_text('30\n')).start()
                return 12
            return 30
        f.dev = {'agents_cloud_node_helper_cgroup_pids': after_change}
        d = f.observe()
        self.assertEqual((d['host']['cgroup_pids'], d['host_after']['cgroup_pids']), (12, 30))
        self.assertEqual(self.rows(d)['helper cgroup pids'], 'match', d['comparisons'])

    def test_the_compared_scrape_comes_one_refresh_after_the_first_host_read(self):
        # The node serves a fresh value only one refresh after the host read: a scrape taken right after
        # H1 (no wait between them) would compare a stale value.
        f = Ops10Fixture(self)
        f.refresh = 0.5
        stamp = f.fake / 'systemctl.stamp'
        write(f.bin / 'systemctl', FAKE_SYSTEMCTL.replace('echo ', 'touch "$FAKE/systemctl.stamp"\necho ', 1), 0o755)

        def fresh_after_wait(x):
            ok = stamp.exists() and time.time() - stamp.stat().st_mtime >= 0.4
            return x if ok else 999
        f.dev = {'agents_cloud_node_helper_cgroup_pids': fresh_after_wait}
        d = f.observe()
        self.assertEqual(d['first_scrape']['agents_cloud_node_helper_cgroup_pids'], 999)
        self.assertEqual(self.rows(d)['helper cgroup pids'], 'match', d['comparisons'])

    def test_within_tolerance_and_nan_and_missing(self):
        f = Ops10Fixture(self)
        f.dev = {'agents_cloud_node_helper_open_fds': 45, 'agents_cloud_node_helper_cgroup_pids': 16,
                 'agents_cloud_node_helper_cgroup_memory_bytes': 300 * MIB + 60 * MIB}
        self.assertTrue(f.observe()['all_match'])
        f.dev = {'agents_cloud_node_helper_open_fds': float('nan')}
        f.missing = {'agents_cloud_node_helper_goroutines'}
        d = f.observe()
        rows = self.rows(d)
        self.assertEqual((rows['helper open fds'], rows['helper goroutines']), ('nan', 'missing'))
        self.assertEqual((d['mismatches'], d['all_match']), (2, False))

    def test_a_failed_read_is_refused_observation(self):
        f = Ops10Fixture(self)
        d = f.observe(3, METRICS='127.0.0.1:1')
        self.assertEqual(d['observation'], 'refused')
        os.unlink(str(f.root / 'proc/vmstat'))
        self.assertIn('vmstat', f.observe(3)['failure'])
        f2 = Ops10Fixture(self)
        f2.extra = 'x' * (5 << 20)
        self.assertIn('exceed', f2.observe(3)['failure'])
        f3 = Ops10Fixture(self)
        r = f3.run('lw4-ops10-observe.sh', {'METRICS': '127.0.0.1:%d' % f3.server.server_address[1], 'FILESYSTEMS': f3.fs()}, {'FAKE_PID': '0'})
        self.assertEqual(r.returncode, 3)
        self.assertIn('no MainPID', json.loads(r.stdout)['failure'])


if __name__ == '__main__':
    unittest.main()

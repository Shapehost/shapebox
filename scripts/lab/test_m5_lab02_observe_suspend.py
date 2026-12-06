"""Tests for scripts/lab/m5_lab02/observe-suspend.sh (read-only W3″ E.4 suspend observer).

Run from the repository root under the Mac interpreters (/bin/bash 3.2; the payload
runs under /usr/bin/python3 3.9 whatever runs the tests):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_observe_suspend.py

test_m5_lab02_observe.py gives this payload the common G5 tests (each prepended
value refused by name before anything runs, root/hostname/UUID before any read,
no write or unit action in the text). These tests run it past the host check on
the G5 relocated root (test_m5_lab02_observe.Relocated: lab02's identity files and
a fake /proc) with the owner workspace laid out as the helper of REV_S3 3cadf7d1
leaves it after a suspend cut after Pause. Two constants are rewritten in the sent
copy only, besides the path relocation: ROOT_UID (the files here belong to the
test user, not root) and SAMPLE_SECONDS (5 s per run is too slow for every case);
test_shipped_constants pins both, and one run keeps the real 5 s.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import threading
import time
import unittest
from pathlib import Path

import test_m5_lab02_observe as g5

NAME = 'observe-suspend.sh'
PAYLOAD = g5.M5 / NAME
OWNER = '833f57058976630f998b5fa73aa01e71'
CK = '1189de3d0c794ec624593da772dc2cd2'
SUSPEND = '7faf37bd7b187cfb0e5e26c2032c681f'
VALUES = {'OWNER': OWNER, 'CHECKPOINT': CK, 'SUSPEND_OP': SUSPEND}
G3_WORKSPACE = '/var/lib/agents-cloud/m5-desktop-runtime/workspace'
CGROUP = '/system.slice/agents-cloud-helper.service/persistent/' + OWNER
ISSUED = '2026-11-27T16:32:30.123456789Z'
MEMORY = 536870912
PID = 5890
FIELDS = ('suspend_intent', 'suspend_receipt', 'capture_dir', 'jail_snapshot', 'vmm_paused', 'artifact_store')


def task_stat(tid, comm, utime, stime):
    fields = ['S', str(PID)] + ['0'] * 9 + [str(utime), str(stime)] + ['0'] * 30
    return '%d (%s) %s\n' % (tid, comm, ' '.join(fields))


class Suspend(g5.Relocated):
    """The owner workspace after the W3″ E.4 cut: intent, empty capture, memory file, paused VMM."""

    def setUp(self):
        super().setUp()
        self.ws = self.at(G3_WORKSPACE)
        self.write(self.at('/etc/agents-cloud-services/smoke-profile.json'),
                   json.dumps({'version': 1, 'workspace': str(self.ws), 'uid': 61010, 'restricted_network': True}))
        self.W = self.ws / 'fleet' / OWNER
        self.ws.parent.mkdir(parents=True, exist_ok=True)
        for d in (self.ws, self.ws / 'fleet', self.W):
            self.mkdir(d)
        self.journal = self.mkdir(self.W / 'persistent-checkpoints')
        self.intent_doc = {'network': {'mode': g5.SECRET}, 'version': 1, 'checkpoint_id': CK,
                           'source': {'start_operation_id': OWNER, 'suspend_operation_id': SUSPEND, 'node_id': g5.SECRET},
                           'compatibility': {'host_boot_id': g5.LAB02_BOOT}, 'resources': {'memory_mib': 512}, 'issued_at': ISSUED}
        self.intent = self.write(self.journal / (SUSPEND + '.suspend-intent.json'), g5.go_json(self.intent_doc))
        self.receipt = self.journal / (SUSPEND + '.suspended.json')
        self.captures = self.mkdir(self.W / 'checkpoint-captures')
        self.capture = self.mkdir(self.captures / CK)
        self.disks = self.mkdir(self.W / 'persistent-disks')
        d = self.disks
        for part in (OWNER, 'jails', 'firecracker', OWNER, 'root'):
            d = self.mkdir(d / part)
        self.jail = d
        self.memory = self.jail / ('checkpoint-%s-memory.bin' % CK)
        self.state = self.jail / ('checkpoint-%s-state.bin' % CK)
        with open(str(self.memory), 'wb') as f:
            f.truncate(MEMORY)   # sparse, as large as the 512 MiB guest's memory file
        os.chmod(str(self.memory), 0o600)
        self.write(self.jail / 'vmlinux', 'kernel')
        self.store = self.mkdir(self.W / 'checkpoint-artifacts')
        self.sockets = []
        self.listen(self.jail, 'api.socket')
        self.listen(self.jail, 'vsock.sock')
        self.vmm(PID, CGROUP, OWNER)

    def tearDown(self):
        for s in self.sockets:
            s.close()
        super().tearDown()

    @staticmethod
    def mkdir(path, mode=0o700):
        path = Path(path)
        path.mkdir(exist_ok=True)
        os.chmod(str(path), mode)
        return path

    def listen(self, directory, name):
        """A listening Unix socket, bound by a relative name (macOS caps socket paths at 104 bytes)."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        here = os.getcwd()
        try:
            os.chdir(str(directory))
            s.bind(name)
        finally:
            os.chdir(here)
        s.listen(4)
        s.setblocking(False)
        self.sockets.append(s)
        return s

    def vmm(self, pid, cgroup, session, name='firecracker', threads=(('firecracker', 3, 1), ('fc_api', 2, 2), ('fc_vcpu 0', 900, 40), ('fc_vcpu 1', 700, 30))):
        self.process(pid, name, uid=200000, gid=200000, ppid=5056, cgroup=cgroup, kvm=1,
                     args=('--id', session, '--start-time-us', '1', '--api-sock', '/api.socket'))
        for i, (comm, utime, stime) in enumerate(threads):
            self.task(pid, pid + i, comm, utime, stime)

    def task(self, pid, tid, comm, utime, stime):
        path = self.at('/proc/%d/task/%d/stat' % (pid, tid))
        path.parent.mkdir(parents=True, exist_ok=True)
        new = Path(str(path) + '.new')
        new.write_text(task_stat(tid, comm, utime, stime))
        os.chmod(str(new), 0o444)
        os.rename(str(new), str(path))   # atomic, so a sample never reads half a file

    def text(self, uid=None, sample=0):
        text = PAYLOAD.read_text()
        text = text.replace('\nROOT_UID = 0\n', '\nROOT_UID = %d\n' % (os.getuid() if uid is None else uid))
        text = text.replace('\nSAMPLE_SECONDS = 5\n', '\nSAMPLE_SECONDS = %s\n' % sample)
        return g5.PATH_RE.sub(lambda m: str(self.root) + m.group(0), text)

    def start(self, values=None, uid=None, sample=0):
        values = VALUES if values is None else values
        header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.root), 'LC_ALL': 'C', 'FAKE_LOG': str(self.log)}
        return subprocess.Popen([g5.BASH, '-c', header + self.text(uid, sample)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def run_payload(self, values=None, uid=None, sample=0, code=0):
        p = self.start(values, uid, sample)
        out, err = p.communicate(timeout=60)
        self.assertEqual(p.returncode, code, out + err)
        self.assertEqual(err, '')
        self.assertNotIn(g5.SECRET, out)
        self.assertNotIn('Traceback', out)
        return out

    def field(self, out, name):
        lines = [l for l in out.splitlines() if l.split(' ', 1)[0] == name]
        self.assertEqual(len(lines), 1, (name, out))
        return lines[0]

    def refused(self, out, reason):
        lines = [l for l in out.splitlines() if l.startswith('files_refused=')]
        self.assertEqual(len(lines), 1, out)
        self.assertIn(reason, lines[0].split('=', 1)[1].split(','), out)
        self.assertEqual(out.splitlines()[-1], 'observation=refused files_exit=3')


class Shipped(unittest.TestCase):
    def test_shipped_constants(self):
        text = PAYLOAD.read_text()
        self.assertEqual(text.count('\nROOT_UID = 0\n'), 1)
        self.assertEqual(text.count('\nSAMPLE_SECONDS = 5\n'), 1)
        self.assertEqual(text.count('ROOT_UID'), 3)          # the constant and its two checks
        self.assertEqual(text.count('SAMPLE_SECONDS'), 2)    # the constant and the one sleep
        self.assertIn("G3_WORKSPACE = '%s'" % G3_WORKSPACE, text)
        # -B: the interpreter writes no bytecode cache for the modules it imports, even as root.
        self.assertEqual(re.findall(r'(?m)^python3 .*$', text)[0].split(' /etc/')[0], 'python3 -I -B -')
        self.assertEqual(len(re.findall(r'\bpython3\b', re.sub(r'(?m)^#.*$', '', text))), 1)
        # Bounds no run here reaches: 700 columns and 64 lines.
        self.assertEqual(text.count("<<'PY' 2>&1 | cut -c1-700 | awk 'NR<=64{print} END{if(NR>64)print \"output_truncated=\"NR-64}'\n"), 1)
        # A directory or the intent replaced between its lstat and its open (a race no run here can make) is refused.
        self.assertEqual(text.count('if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):'), 2)
        self.assertEqual(text.count("raise Unsafe('replaced')"), 1)
        self.assertIn("SESSION_CGROUP = '/system.slice/agents-cloud-helper.service/persistent/' + owner", text)

    def python(self):
        text = PAYLOAD.read_text()
        body = text[text.index("<<'PY'"):]
        body = body[body.index('\n') + 1:body.index('\nPY\n')]
        return '\n'.join(l for l in body.splitlines() if not l.lstrip().startswith('#'))

    def test_no_socket_process_or_write_in_the_text(self):
        code = self.python()
        for pattern in (r'\bsocket\b', r'\bconnect\b', r'\bsend', r'\brecv', r'subprocess', r'\bselect\b', r'\bctypes\b',
                        r'O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND', r'(?<!\.)\bopen\(', r'\.write\(', r'api\.sock', r'vsock', r'\bS_ISSOCK\b',
                        r'os\.(remove|unlink|rename|replace|mkdir|makedirs|rmdir|chmod|chown|symlink|link|truncate|kill|system|popen|exec|mkfifo|utime)'):
            self.assertIsNone(re.search(pattern, code), pattern)
        self.assertEqual(re.findall(r'^import .*$', code, re.M), ['import json, os, re, stat, sys, time'])
        # Every open is read-only without following a symlink; no file in the jail is ever opened or listed.
        self.assertEqual(len(re.findall(r'os\.open\(', code)), 4)
        self.assertEqual(re.findall(r'os\.open\([^)]*\)', code), [
            'os.open(name, DIR, dir_fd=parent)', 'os.open(profile_path, FILE)',
            "os.open(suspend_op + '.suspend-intent.json', FILE, dir_fd=journal)", 'os.open(path, FILE)'])
        self.assertIn('DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC', code)
        self.assertIn('FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC', code)
        self.assertEqual(re.findall(r'os\.listdir\([^)]*\)', code), ['os.listdir(capture)', "os.listdir(PROC + '%s/task' % pid)", 'os.listdir(PROC)'])
        bash = PAYLOAD.read_text().split("<<'PY'")[0] + PAYLOAD.read_text().split('\nPY\n')[1]
        for pattern in (r'\bnc\b', r'\bsocat\b', r'\bcurl\b', r'/dev/tcp', r'\bsystemctl\b', r'\bjournalctl\b', r'\brunuser\b'):
            self.assertIsNone(re.search(pattern, re.sub(r'(?m)^#.*$', '', bash)), pattern)


class Fields(Suspend):
    def test_suspend_op_must_not_be_the_owner(self):
        p = self.start(dict(VALUES, SUSPEND_OP=OWNER))
        out, _ = p.communicate(timeout=60)
        self.assertEqual((p.returncode, out), (2, 'refused: SUSPEND_OP must be prepended as an operation other than OWNER\n'))
        self.assertEqual(self.calls(), '')

    def test_the_diagnosis_as_expected(self):
        out = self.run_payload()
        lines = out.splitlines()
        self.assertRegex(lines[0], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        size = self.intent.stat().st_size
        uid = os.getuid()
        self.assertEqual(lines[1:-1], [
            'boot_id=' + g5.LAB02_BOOT,
            'owner=%s checkpoint=%s suspend_op=%s' % (OWNER, CK, SUSPEND),
            'workspace=%s' % self.ws,
            'suspend_intent present=yes size=%d mode=600 uid=%d checkpoint_matches=yes start_op_matches=yes issued_at=%s' % (size, uid, ISSUED),
            'suspend_receipt present=no',
            'capture_dir present=yes entries=none',
            'jail_snapshot memory_bytes=536870912 state_bytes=absent',
            'vmm_paused pid=5890 vcpu_threads=2 utime_stime_delta=0',
            'artifact_store ck_present=no ownership_present=no',
        ])
        self.assertRegex(lines[-1], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')

    def test_the_real_sample_takes_five_seconds(self):
        began = time.monotonic()
        p = self.start(sample=5)
        out, err = p.communicate(timeout=60)
        self.assertGreaterEqual(time.monotonic() - began, 5)
        self.assertEqual(p.returncode, 0, out + err)
        self.assertIn('vmm_paused pid=5890 vcpu_threads=2 utime_stime_delta=0\n', out)

    def test_intent_fields(self):
        cases = [
            ({'checkpoint_id': 'ee' * 16}, 'checkpoint_matches=no start_op_matches=yes issued_at=' + ISSUED),
            ({'checkpoint_id': CK.upper()}, 'checkpoint_matches=no start_op_matches=yes issued_at=' + ISSUED),
            ({'source': {'start_operation_id': SUSPEND}}, 'checkpoint_matches=yes start_op_matches=no issued_at=' + ISSUED),
            ({'source': {'start_operation_id': OWNER}}, 'checkpoint_matches=yes start_op_matches=yes issued_at=' + ISSUED),
            ({'source': {'start_operation_id': OWNER, 'suspend_operation_id': 'ee' * 16}}, 'checkpoint_matches=yes start_op_matches=yes issued_at=' + ISSUED),
            ({'source': OWNER}, 'checkpoint_matches=yes start_op_matches=no issued_at=' + ISSUED),
            ({'source': None, 'checkpoint_id': None}, 'checkpoint_matches=no start_op_matches=no issued_at=' + ISSUED),
            ({'issued_at': '2026-11-27 16:32:30Z'}, 'checkpoint_matches=yes start_op_matches=yes issued_at=invalid'),
            ({'issued_at': ISSUED + ' x'}, 'checkpoint_matches=yes start_op_matches=yes issued_at=invalid'),
            ({'issued_at': g5.SECRET}, 'checkpoint_matches=yes start_op_matches=yes issued_at=invalid'),
            ({'issued_at': 1764261150}, 'checkpoint_matches=yes start_op_matches=yes issued_at=invalid'),
            ({'issued_at': '2026-11-27T16:32:30+02:00'}, 'checkpoint_matches=yes start_op_matches=yes issued_at=2026-11-27T16:32:30+02:00'),
        ]
        for change, expected in cases:
            doc = dict(self.intent_doc, **change)
            self.write(self.intent, g5.go_json(doc))
            out = self.run_payload()
            self.assertTrue(self.field(out, 'suspend_intent').endswith(' ' + expected), (change, out))
        for raw in (b'', b'not json', b'[1, 2]', b'"x"', b'\xff\xfe', b'{"checkpoint_id": "' + CK.encode() + b'"'):
            self.write(self.intent, raw)
            out = self.run_payload()
            self.assertEqual(self.field(out, 'suspend_intent'), 'suspend_intent present=yes size=%d mode=600 uid=%d checkpoint_matches=unreadable '
                             'start_op_matches=unreadable issued_at=unreadable' % (len(raw), os.getuid()), raw)

    def test_intent_size_bound(self):
        doc = dict(self.intent_doc, pad='x' * 70000)
        raw = g5.go_json(doc)
        self.write(self.intent, raw[:65536])
        out = self.run_payload()
        self.assertIn('suspend_intent present=yes size=65536 ', out)
        self.write(self.intent, raw[:65537])
        out = self.run_payload(code=3)
        self.assertEqual(self.field(out, 'suspend_intent'), 'suspend_intent present=unsafe reason=size_out_of_bounds size=65537 mode=600 uid=%d' % os.getuid())
        self.refused(out, 'suspend_intent_size_out_of_bounds')

    def test_missing_intent_and_receipt(self):
        self.intent.unlink()
        out = self.run_payload()
        self.assertIn('\nsuspend_intent present=no\nsuspend_receipt present=no\n', out)
        self.write(self.receipt, g5.go_json({'manifest': g5.SECRET}))
        out = self.run_payload()
        self.assertIn('\nsuspend_intent present=no\nsuspend_receipt present=yes\n', out)

    def test_receipt_is_never_opened(self):
        os.mkfifo(str(self.receipt), 0o600)   # an open would block; an lstat does not
        out = self.run_payload(code=3)
        self.assertIn('suspend_receipt present=unsafe reason=not_a_regular_file\n', out)
        self.refused(out, 'suspend_receipt_not_a_regular_file')

    def test_unsafe_journal_records(self):
        other = self.write(self.journal / 'elsewhere.json', g5.go_json(self.intent_doc))
        for record, prefix in ((self.intent, 'suspend_intent'), (self.receipt, 'suspend_receipt')):
            original = record.read_bytes() if record.exists() else None
            cases = [('symlink', lambda: os.symlink(str(other), str(record))),
                     ('owner_or_mode', lambda: self.write(record, b'{}', 0o640)),
                     ('owner_or_mode', lambda: self.write(record, b'{}', 0o400)),
                     ('not_a_regular_file', lambda: self.mkdir(record))]
            for why, make in cases:
                if record.is_dir() and not record.is_symlink():
                    record.rmdir()
                elif record.exists() or record.is_symlink():
                    record.unlink()
                make()
                out = self.run_payload(code=3)
                self.assertTrue(self.field(out, prefix).startswith('%s present=unsafe reason=%s' % (prefix, why)), (prefix, why, out))
                self.refused(out, '%s_%s' % (prefix, why))
                for name in FIELDS:
                    self.field(out, name)   # every other line still prints
            if record.is_dir():
                record.rmdir()
            else:
                record.unlink()
            if original is not None:
                self.write(record, original)

    def test_journal_directory(self):
        for why, make in (('symlink', lambda: os.symlink(str(self.captures), str(self.journal))),
                          ('owner_or_mode', lambda: self.mkdir(self.journal, 0o720)),
                          ('owner_or_mode', lambda: self.mkdir(self.journal, 0o702)),
                          ('not_a_directory', lambda: self.write(self.journal, 'x'))):
            self.clear(self.journal)
            make()
            out = self.run_payload(code=3)
            self.assertEqual(self.field(out, 'suspend_intent'), 'suspend_intent present=unsafe reason=%s' % why)
            self.assertEqual(self.field(out, 'suspend_receipt'), 'suspend_receipt present=unknown')
            self.refused(out, 'persistent_checkpoints_' + why)
        self.clear(self.journal)
        out = self.run_payload()
        self.assertIn('\nsuspend_intent present=no\nsuspend_receipt present=no\n', out)

    @staticmethod
    def clear(path):
        path = Path(path)
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            for p in sorted(path.rglob('*'), reverse=True):
                p.rmdir() if p.is_dir() and not p.is_symlink() else p.unlink()
            path.rmdir()

    def test_capture_directory(self):
        self.write(self.capture / 'root.ext4', b'r' * 1000)
        self.write(self.capture / 'memory.bin', b'm' * 4096)
        self.mkdir(self.capture / 'sub')
        os.symlink('/etc/passwd', str(self.capture / 'state.bin'))
        self.listen(self.capture, 'sock')
        self.write(self.capture / 'bad name', g5.SECRET)
        out = self.run_payload()
        self.assertEqual(self.field(out, 'capture_dir'),
                         'capture_dir present=yes entries=<unprintable>:%d,memory.bin:4096,root.ext4:1000,sock:other,state.bin:link,sub:dir' % len(g5.SECRET))
        for i in range(20):
            self.write(self.capture / ('f%02d' % i), b'')
        out = self.run_payload()
        line = self.field(out, 'capture_dir')
        self.assertEqual(line.split('entries=')[1].count(','), 15)
        self.assertTrue(line.endswith(' more=10'), line)

    def test_capture_absent(self):
        self.capture.rmdir()
        self.assertIn('\ncapture_dir present=no entries=none\n', self.run_payload())
        self.captures.rmdir()
        self.assertIn('\ncapture_dir present=no entries=none\n', self.run_payload())

    def test_capture_unsafe(self):
        for path, why, make in ((self.capture, 'symlink', lambda: os.symlink(str(self.store), str(self.capture))),
                                (self.capture, 'owner_or_mode', lambda: self.mkdir(self.capture, 0o770)),
                                (self.capture, 'not_a_directory', lambda: self.write(self.capture, '')),
                                (self.captures, 'symlink', lambda: os.symlink(str(self.store), str(self.captures))),
                                (self.captures, 'owner_or_mode', lambda: self.mkdir(self.captures, 0o777))):
            self.clear(self.captures)
            if path == self.capture:
                self.mkdir(self.captures)
            make()
            out = self.run_payload(code=3)
            self.assertEqual(self.field(out, 'capture_dir'), 'capture_dir present=unsafe reason=' + why)
            self.refused(out, 'capture_dir_' + why)

    def test_jail_snapshot_sizes(self):
        self.write(self.state, b's' * 12345)
        self.assertIn('\njail_snapshot memory_bytes=536870912 state_bytes=12345\n', self.run_payload())
        self.memory.unlink()
        self.assertIn('\njail_snapshot memory_bytes=absent state_bytes=12345\n', self.run_payload())
        self.state.unlink()
        self.assertIn('\njail_snapshot memory_bytes=absent state_bytes=absent\n', self.run_payload())
        self.clear(self.disks / OWNER / 'jails')
        self.assertIn('\njail_snapshot memory_bytes=absent state_bytes=absent\n', self.run_payload())
        self.clear(self.disks)
        self.assertIn('\njail_snapshot memory_bytes=absent state_bytes=absent\n', self.run_payload())

    def test_jail_snapshot_unsafe(self):
        os.symlink(str(self.jail / 'vmlinux'), str(self.state))
        out = self.run_payload(code=3)
        self.assertIn('\njail_snapshot memory_bytes=536870912 state_bytes=unsafe\n', out)
        self.refused(out, 'jail_state_not_a_regular_file')
        self.state.unlink()
        self.memory.unlink()
        self.mkdir(self.memory)
        out = self.run_payload(code=3)
        self.assertIn('\njail_snapshot memory_bytes=unsafe state_bytes=absent\n', out)
        self.refused(out, 'jail_memory_not_a_regular_file')

    def test_jail_path_unsafe(self):
        chain = [self.disks / OWNER, self.disks / OWNER / 'jails', self.disks / OWNER / 'jails' / 'firecracker',
                 self.disks / OWNER / 'jails' / 'firecracker' / OWNER, self.jail]
        for path in chain:
            moved = Path(str(path) + '.moved')
            os.rename(str(path), str(moved))
            os.symlink(str(moved), str(path))
            out = self.run_payload(code=3)
            self.assertEqual(self.field(out, 'jail_snapshot'), 'jail_snapshot memory_bytes=unsafe state_bytes=unsafe reason=symlink', path)
            self.refused(out, 'jail')
            path.unlink()
            os.rename(str(moved), str(path))
        # Only the helper's own levels must be root-owned and not group- or other-writable.
        for path, code in ((self.disks, 3), (self.disks / OWNER, 3), (self.disks / OWNER / 'jails', 0), (self.jail, 0)):
            os.chmod(str(path), 0o777)
            out = self.run_payload(code=code)
            if code:
                self.assertEqual(self.field(out, 'jail_snapshot'), 'jail_snapshot memory_bytes=unsafe state_bytes=unsafe reason=owner_or_mode')
            else:
                self.assertIn('\njail_snapshot memory_bytes=536870912 state_bytes=absent\n', out)
            os.chmod(str(path), 0o700)

    def test_artifact_store(self):
        self.mkdir(self.store / CK)
        self.assertIn('\nartifact_store ck_present=yes ownership_present=no\n', self.run_payload())
        self.write(self.store / (CK + '.ownership.json'), g5.SECRET)
        self.assertIn('\nartifact_store ck_present=yes ownership_present=yes\n', self.run_payload())
        (self.store / CK).rmdir()
        self.assertIn('\nartifact_store ck_present=no ownership_present=yes\n', self.run_payload())
        self.clear(self.store)
        self.assertIn('\nartifact_store ck_present=no ownership_present=no\n', self.run_payload())
        os.symlink(str(self.captures), str(self.store))
        out = self.run_payload(code=3)
        self.assertIn('\nartifact_store present=unsafe reason=symlink\n', out)
        self.refused(out, 'artifact_store_symlink')
        self.store.unlink()
        self.mkdir(self.store, 0o777)
        out = self.run_payload(code=3)
        self.assertIn('\nartifact_store present=unsafe reason=owner_or_mode\n', out)
        self.refused(out, 'artifact_store_owner_or_mode')

    def test_workspace(self):
        profile = self.at('/etc/agents-cloud-services/smoke-profile.json')
        for doc in ({'workspace': str(self.at('/var/lib/agents-cloud/m5-runtime/workspace'))}, {'workspace': str(self.ws) + '/'},
                    {'workspace': None}, {}):
            self.write(profile, json.dumps(doc))
            out = self.run_payload(code=3)
            self.assertEqual(out.splitlines()[3:5], ['workspace=unexpected (not the G3 workspace)', 'files_refused=workspace'])
            self.assertEqual(out.splitlines()[-1], 'observation=refused files_exit=3')
        for bad in (b'', b'[]', b'not json'):
            self.write(profile, bad)
            out = self.run_payload(code=3)
            self.assertRegex(out.splitlines()[3], r'^smoke_profile=unreadable [A-Za-z]+$')
            self.assertEqual(out.splitlines()[4], 'files_refused=smoke_profile')
        profile.unlink()
        os.symlink(str(self.intent), str(profile))
        out = self.run_payload(code=3)
        self.assertEqual(out.splitlines()[4], 'files_refused=smoke_profile')

    def test_owner_workspace(self):
        self.clear(self.W)
        out = self.run_payload()
        self.assertEqual(out.splitlines()[4:-1], [
            'owner_workspace present=no', 'suspend_intent present=no', 'suspend_receipt present=no', 'capture_dir present=no entries=none',
            'jail_snapshot memory_bytes=absent state_bytes=absent', 'vmm_paused pid=5890 vcpu_threads=2 utime_stime_delta=0',
            'artifact_store ck_present=no ownership_present=no'])
        os.symlink(str(self.ws), str(self.W))
        out = self.run_payload(code=3)
        self.assertEqual(out.splitlines()[4], 'owner_workspace present=unsafe reason=symlink')
        self.assertEqual(self.field(out, 'owner_workspace'), 'owner_workspace present=unsafe reason=symlink')   # one line, never also present=no
        self.refused(out, 'owner_workspace')
        self.assertIn('\nsuspend_intent present=no\n', out)
        self.W.unlink()
        self.mkdir(self.W)
        for path in (self.ws, self.ws / 'fleet', self.W):
            os.chmod(str(path), 0o770)
            out = self.run_payload(code=3)
            self.assertEqual(out.splitlines()[4], 'owner_workspace present=unsafe reason=owner_or_mode')
            os.chmod(str(path), 0o700)

    def test_root_owned_rule_is_root(self):
        # The shipped ROOT_UID: nothing here is root's, so the workspace itself is refused.
        out = self.run_payload(uid=0, code=3)
        self.assertEqual(out.splitlines()[4], 'owner_workspace present=unsafe reason=owner_or_mode')
        self.refused(out, 'owner_workspace')
        for name in FIELDS:
            self.assertNotIn('present=yes', self.field(out, name))


class Vmm(Suspend):
    def test_only_the_sessions_firecracker(self):
        shutil.rmtree(str(self.at('/proc/%d' % PID)))
        self.vmm(6001, CGROUP, 'ee' * 16)                                    # another --id
        self.vmm(6002, CGROUP + 'x', OWNER)                                  # another cgroup
        self.vmm(6003, '/system.slice/agents-cloud-helper.service/persistent/' + 'ee' * 16, OWNER)
        self.vmm(6004, CGROUP, OWNER, name='jailer')                         # not Firecracker
        self.process(6005, 'firecracker', cgroup=CGROUP, args=('--id=' + OWNER,))
        self.process(6006, 'firecracker', cgroup=CGROUP, args=(OWNER, '--id'))
        self.assertIn('\nvmm_paused pid=none vcpu_threads=0 utime_stime_delta=none\n', self.run_payload())
        self.vmm(7000, CGROUP, OWNER)
        self.assertIn('\nvmm_paused pid=7000 vcpu_threads=2 utime_stime_delta=0\n', self.run_payload())
        self.vmm(7100, CGROUP, OWNER)
        self.assertIn('\nvmm_paused pid=ambiguous vcpu_threads=0 utime_stime_delta=none\n', self.run_payload())

    def test_vcpu_threads_by_name(self):
        shutil.rmtree(str(self.at('/proc/%d' % PID)))
        self.vmm(PID, CGROUP, OWNER, threads=(('firecracker', 1, 1), ('fc_vcpu 0', 1, 1), ('fc_vcpu1', 1, 1), ('fc_vcpu 12', 1, 1),
                                              ('fc_vcpu x', 1, 1), ('fc_vcpu 0)', 1, 1), ('fc_api', 1, 1), ('fc_vcpu 1234', 1, 1)))
        self.assertIn('\nvmm_paused pid=5890 vcpu_threads=3 utime_stime_delta=0\n', self.run_payload())
        shutil.rmtree(str(self.at('/proc/%d/task' % PID)))
        self.at('/proc/%d/task' % PID).mkdir()
        self.assertIn('\nvmm_paused pid=5890 vcpu_threads=0 utime_stime_delta=none\n', self.run_payload())
        shutil.rmtree(str(self.at('/proc/%d/task' % PID)))
        out = self.run_payload()
        self.assertIn('\nvmm_paused pid=5890 vcpu_threads=unreadable utime_stime_delta=unreadable FileNotFoundError\n', out)

    def sampled(self, change):
        """Run with a 3 s sample and apply `change` 1.5 s in: after the first read, before the second."""
        p = self.start(sample=3)
        timer = threading.Timer(1.5, change)
        timer.start()
        out, err = p.communicate(timeout=60)
        timer.join()
        self.assertEqual(p.returncode, 0, out + err)
        return out

    def test_running_vcpus_show_a_delta(self):
        def run():
            self.task(PID, PID + 1, 'fc_api', 50, 50)          # not a vCPU: not counted
            self.task(PID, PID + 2, 'fc_vcpu 0', 1150, 45)     # +255
            self.task(PID, PID + 3, 'fc_vcpu 1', 701, 30)      # +1
        self.assertIn('\nvmm_paused pid=5890 vcpu_threads=2 utime_stime_delta=256\n', self.sampled(run))

    def test_changed_threads(self):
        def swap():
            os.unlink(str(self.at('/proc/%d/task/%d/stat' % (PID, PID + 3))))
            self.at('/proc/%d/task/%d' % (PID, PID + 3)).rmdir()
            self.task(PID, PID + 9, 'fc_vcpu 1', 700, 30)
        self.assertIn('\nvmm_paused pid=5890 vcpu_threads=2 utime_stime_delta=threads_changed\n', self.sampled(swap))

    def test_a_replaced_process_is_never_the_session(self):
        """The same PID after the sample with another start, cgroup, name or --id: pid_changed, threads unchanged."""
        p = self.at('/proc/%d' % PID)
        stat_line = (p / 'stat').read_text()
        cases = [('stat', stat_line.replace(' 123456 ', ' 123457 ')),
                 ('cgroup', '0::%s\n' % (CGROUP[:-2] + 'ee')),
                 ('status', (p / 'status').read_text().replace('Name:\tfirecracker', 'Name:\tjailer')),
                 ('cmdline', '\0'.join(('firecracker', '--id', 'ee' * 16)) + '\0')]
        self.assertEqual(stat_line.count(' 123456 '), 1)
        for name, replaced in cases:
            original = (p / name).read_text()
            out = self.sampled(lambda: self.write(p / name, replaced, 0o644))
            self.assertIn('\nvmm_paused pid=5890 vcpu_threads=2 utime_stime_delta=pid_changed\n', out, name)
            self.write(p / name, original, 0o644)
        self.assertIn('\nvmm_paused pid=5890 vcpu_threads=2 utime_stime_delta=0\n', self.run_payload())


class ReadOnly(Suspend):
    def tree(self):
        out = {}
        for base, dirs, files in os.walk(str(self.root)):
            for n in dirs + files:
                p = os.path.join(base, n)
                st = os.lstat(p)
                digest = None
                if stat.S_ISREG(st.st_mode) and st.st_size <= 1 << 20:
                    with open(p, 'rb') as f:
                        digest = hashlib.sha256(f.read()).hexdigest()
                out[p] = (st.st_mode, st.st_uid, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_nlink, digest)
        return out

    def test_nothing_is_written_and_no_socket_is_opened(self):
        self.write(self.receipt, g5.go_json({'manifest': g5.SECRET}))
        self.write(self.capture / 'memory.bin', b'm' * 10)
        self.listen(self.capture, 'stage.sock')
        self.mkdir(self.store / CK)
        for args in ({}, {'uid': 0, 'code': 3}):
            before = self.tree()
            self.run_payload(**args)
            self.assertEqual(self.tree(), before, args)
        # A refused run too: the capture directory replaced by a symlink.
        os.rename(str(self.captures), str(self.W / 'captures.real'))
        os.symlink(str(self.W / 'captures.real'), str(self.captures))
        before = self.tree()
        self.run_payload(code=3)
        self.assertEqual(self.tree(), before)
        for s in self.sockets:
            with self.assertRaises(BlockingIOError):
                s.accept()
        self.assertEqual(self.calls(), '')

    def test_the_full_run_changes_nothing(self):
        before = self.tree()
        self.run_payload()
        self.assertEqual(self.tree(), before)
        for s in self.sockets:
            with self.assertRaises(BlockingIOError):
                s.accept()


if __name__ == '__main__':
    unittest.main()

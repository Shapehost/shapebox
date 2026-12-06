"""Tests for the fault-matrix P1 and N1 lab02 payloads in scripts/lab/m3_fault_psvn/.

Run from the repository root (Mac /bin/bash 3.2, python3 3.9+):
  python3 -B -m unittest discover -s scripts/lab -p test_m3_fault_psvn_payloads.py

The payloads need root on lab02. These tests check that a missing or malformed
prepended value, a wrong host, boot or confirmation is refused before anything
runs, then run them past the host check on a relocated temporary root (fake
/etc, /sys, /proc, /run) with fake id, systemctl, ss and nft:

- P1 against a fake guest file-stream bridge on the fixture's vsock socket that
  follows the real bridge's framing rules (internal/guestfilestream/wire.go,
  internal/guestfilestreambridge/bridge.go), and against bridges that accept
  what they must refuse (the payload must report UNEXPECTED_ACCEPT);
- N1 with a fake nft that keeps its table in a file: the one table, its rule,
  the hold, the removal, the signal path and MODE=remove.
The real guest bridge is exercised by scripts/lab/p1bridgeharness (Linux).
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
DIR = LAB / 'm3_fault_psvn'
BASH = '/bin/bash'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
GUEST_BOOT = '0b3b1c55-2a4f-4c5e-9d0e-1f2a3b4c5d6e'
EPOCH = 'e' * 32
RUN = 'lw2-20261201-t1'
VM = 'a' * 32
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|sys|proc|run)(?=/)')
META_MAX = 16 << 10
CHUNK = 64 << 10
REQUEST_KEYS = {'version', 'operation', 'discovery', 'command', 'descriptor', 'expires_at', 'renew'}
COMMAND_KEYS = {'version', 'guest_boot_id', 'agent_epoch', 'project_id', 'machine_id', 'assignment_id', 'start_operation_id',
                'start_command_sha256', 'node_id', 'node_generation_sha256', 'machine_generation', 'assignment_epoch',
                'transfer_id', 'action', 'name', 'size', 'max_bytes', 'content_sha256', 'issued_at', 'expires_at'}


def text(name):
    return (DIR / name).read_text()


def write(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.chmod(str(path), mode)


def plain(name, values):
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + text(name)], capture_output=True, text=True, timeout=30, env=env)


class Root:
    """A short relocated root (AF_UNIX paths are limited to ~104 bytes) and fake binaries."""

    def __init__(self, test):
        self.dir = Path(tempfile.mkdtemp(prefix='fm', dir='/tmp'))
        test.addCleanup(shutil.rmtree, str(self.dir), True)
        self.root, self.bin, self.fake = self.dir / 'r', self.dir / 'b', self.dir / 'f'
        for d in (self.root, self.bin, self.fake):
            d.mkdir()
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.upper() + '\n')
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        write(self.bin / 'id', '#!/bin/sh\necho "${FAKE_UID:-0}"\n', 0o755)
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.dir), 'LC_ALL': 'C', 'FAKE': str(self.fake)}

    def compose(self, name, values):
        t = PATH_RE.sub(lambda m: str(self.root) + m.group(0), text(name))
        t = t.replace("NFT = '/usr/sbin/nft'", 'NFT = %r' % str(self.bin / 'nft'))
        return ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t

    def popen(self, name, values, extra=None):
        return subprocess.Popen([BASH, '-c', self.compose(name, values)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=dict(self.env, **(extra or {})))

    def run(self, name, values, extra=None, timeout=120):
        p = self.popen(name, values, extra)
        out, err = p.communicate(timeout=timeout)
        return p.returncode, out, err


def doc_of(out):
    lines = [l for l in out.splitlines() if l.startswith('{')]
    assert len(lines) == 1, out
    return json.loads(lines[0])


# ------------------------------------------------------------------ fake bridge
class FakeBridge:
    """The guest side of vsock port 1026, after the real bridge's rules.

    flaws: names of checks this bridge skips (to prove the payload notices)."""

    def __init__(self, path, flaws=()):
        self.path, self.flaws = str(path), set(flaws)
        self.transfers, self.published = {}, {}
        self.connections = 0
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(self.path)
        self.sock.listen(16)
        self.stop = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def close(self):
        self.stop = True
        self.sock.close()

    def serve(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.conn, args=(c,), daemon=True).start()

    @staticmethod
    def exact(c, n):
        b = b''
        while len(b) < n:
            part = c.recv(n - len(b))
            if not part:
                raise EOFError
            b += part
        return b

    def meta(self, c):
        (n,) = struct.unpack('>I', self.exact(c, 4))
        if n == 0 or n > META_MAX:
            raise ValueError
        v = json.loads(self.exact(c, n).decode())
        if not isinstance(v, dict):
            raise ValueError
        return v

    def send(self, c, v):
        b = json.dumps(v).encode()
        c.sendall(struct.pack('>I', len(b)) + b)

    def valid(self, q):
        if 'unknown' not in self.flaws and (set(q) - REQUEST_KEYS or set(q.get('command') or {}) - COMMAND_KEYS):
            return False
        if q.get('version') != 2 or q.get('operation') not in ('discover', 'prepare', 'write', 'commit', 'lookup', 'release'):
            return False
        exp = time.mktime(time.strptime(q['expires_at'], '%Y-%m-%dT%H:%M:%SZ')) - time.timezone
        if exp <= time.time() and 'expired' not in self.flaws:
            return False
        if q['operation'] in ('write', 'commit'):
            d, cmd = q.get('descriptor') or {}, q.get('command') or {}
            if (d.get('size') != cmd.get('size') or d.get('content_sha256') != cmd.get('content_sha256')) and 'descriptor' not in self.flaws:
                return False
        return True

    def conn(self, c):
        self.connections += 1
        c.settimeout(5)
        try:
            line = b''
            while not line.endswith(b'\n'):
                line += self.exact(c, 1)
            if line != b'CONNECT 1026\n':
                return
            if self.connections in getattr(self, 'refuse_connections', ()):
                return  # the handshake fails: no OK line
            c.sendall(b'OK 1073741824\n')
            raw = self.meta(c)
            if not self.valid(raw):
                if 'hang_meta' in self.flaws:
                    time.sleep(2)  # stays open and silent past the payload's wait
                elif 'rst_meta' in self.flaws:
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                return
            self.handle(c, raw)
        except (EOFError, ValueError, OSError, KeyError):
            pass
        finally:
            c.close()

    def reply(self, c, q, status=None, discovery=None):
        v = {'version': 2, 'request_sha256': hashlib.sha256(json.dumps(q, sort_keys=True).encode()).hexdigest(), 'accepted': True}
        if status is not None:
            v['status'] = status
        if discovery is not None:
            v['discovery'] = discovery
        self.send(c, v)

    def handle(self, c, q):
        op = q['operation']
        if op == 'discover':
            d = dict(q['discovery'], guest_boot_id='', agent_epoch='')
            self.reply(c, q, discovery={'version': 2, 'discovery': d, 'request_sha256': 'x' * 64, 'guest_boot_id': GUEST_BOOT, 'agent_epoch': EPOCH})
            return
        cmd = q['command']
        tid = cmd['transfer_id']
        t = self.transfers.get(tid)
        desc = {'version': 2, 'transfer_id': tid, 'command_sha256': hashlib.sha256(json.dumps(cmd, sort_keys=True).encode()).hexdigest(),
                'size': cmd['size'], 'content_sha256': cmd['content_sha256']}
        if op == 'prepare':
            # The real engine admits no new transfer while another is neither released nor committed.
            if any(v['state'] not in ('released', 'committed') for v in self.transfers.values()) and 'capacity' not in self.flaws:
                return
            self.transfers[tid] = {'state': 'intent', 'cmd': cmd}
            self.reply(c, q, status={'command': cmd, 'state': 'reserved', 'descriptor': desc})
        elif op == 'lookup':
            self.reply(c, q, status={'command': cmd, 'state': t['state'] if t else 'absent'})
        elif op == 'release':
            if t is None:
                return
            t['state'] = 'released'
            self.reply(c, q, status={'command': cmd, 'state': 'released'})
        elif op == 'commit':
            if t is None or (t['state'] != 'prepared' and 'commit' not in self.flaws):
                return
            t['state'] = 'committed'
            self.published[cmd['name']] = cmd['size']
            self.reply(c, q, status={'command': cmd, 'state': 'committed', 'descriptor': desc,
                                     'receipt': {'state': 'committed'}})
        elif op == 'write':
            if t is None:
                return
            self.reply(c, q)
            t['state'] = 'allocated'
            if self.receive(c, q['descriptor']):
                t['state'] = 'prepared'
                self.send(c, {'command': cmd, 'state': 'prepared', 'descriptor': q['descriptor']})
            elif 'rst' in self.flaws:
                # Refuse with a reset (unread bytes pending), as a Linux guest's close does.
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))

    def receive(self, c, d):
        h, off = hashlib.sha256(), 0
        while True:
            try:
                seq, size = struct.unpack('>QI', self.exact(c, 12))
            except EOFError:
                return 'eof' in self.flaws and off == d['size'] and h.hexdigest() == d['content_sha256']
            if (seq != off and 'offset' not in self.flaws) or (size > CHUNK and 'chunk' not in self.flaws) or \
                    (size > d['size'] - off and 'overrun' not in self.flaws):
                return False
            if size == 0:
                return (off == d['size'] or 'short' in self.flaws) and (h.hexdigest() == d['content_sha256'] or 'digest' in self.flaws)
            b = self.exact(c, size)
            h.update(b)
            off += size


class P1Text(unittest.TestCase):
    def test_parses(self):
        self.assertEqual(subprocess.run([BASH, '-n', str(DIR / 'p1-guest-parser.sh')]).returncode, 0)

    def test_refuses_bad_values_before_anything_runs(self):
        good = {'BOOT_ID': BOOT, 'RUN': RUN, 'VM': VM, 'LAB_CONFIRM': '--lab-confirm=p1:%s:%s' % (VM, RUN)}
        bad = [('BOOT_ID', BOOT.upper()), ('BOOT_ID', ''), ('RUN', 'lw7-20261201-t1'), ('RUN', RUN + '-x'), ('RUN', 'lw2-20261201-'),
               ('VM', VM.upper()), ('VM', VM[:-1]), ('LAB_CONFIRM', '--lab-confirm=p1:%s:%s ' % (VM, RUN)),
               ('LAB_CONFIRM', '--lab-confirm=n1:%s:%s' % (VM, RUN)), ('LAB_CONFIRM', '')]
        for key, value in bad:
            r = plain('p1-guest-parser.sh', dict(good, **{key: value}))
            self.assertEqual(r.returncode, 2, (key, value))
            self.assertTrue(r.stdout.startswith('refused: ' + key), (key, value, r.stdout))
        r = plain('p1-guest-parser.sh', good)  # the Mac is not lab02, or not root
        self.assertEqual(r.returncode, 2)
        self.assertRegex(r.stdout, r'^refused: (run as root|not lab02)')

    def test_never_sends_to_another_socket(self):
        body = text('p1-guest-parser.sh')
        self.assertEqual(body.count('s.connect('), 1)
        self.assertIn("SOCK = '/proc/%d/root/vsock.sock' % vmms[0]", body)
        for word in ('subprocess', 'os.system', 'cookie', 'password', 'O_TRUNC'):
            self.assertNotIn(word, body)


class P1Run(unittest.TestCase):
    def setUp(self):
        self.r = Root(self)
        H = self.r.root / 'sys/fs/cgroup/system.slice/agents-cloud-helper.service'
        write(H / 'persistent' / VM / 'cgroup.procs', '4242\n4243\n')
        write(self.r.root / 'proc/4242/comm', 'firecracker\n')
        write(self.r.root / 'proc/4243/comm', 'fc_vcpu 0\n')
        (self.r.root / 'proc/4242/root').mkdir(parents=True)
        self.sock = self.r.root / 'proc/4242/root/vsock.sock'
        self.values = {'BOOT_ID': BOOT, 'RUN': RUN, 'VM': VM, 'LAB_CONFIRM': '--lab-confirm=p1:%s:%s' % (VM, RUN)}

    def bridge(self, flaws=()):
        b = FakeBridge(self.sock, flaws)
        self.addCleanup(b.close)
        return b

    def test_strict_guest_refuses_every_case(self):
        b = self.bridge()
        code, out, err = self.r.run('p1-guest-parser.sh', self.values)
        d = doc_of(out)
        self.assertEqual((code, d['verdict']), (0, 'guest_refused'), (out, err))
        self.assertEqual(d['cases_total'], 16)
        self.assertEqual(d['cases_ok'], 16)
        self.assertTrue(d['control']['committed'])
        self.assertEqual(list(b.published), ['lw2-p1-t1-control'])
        names = [c['case'] for c in d['cases']]
        self.assertEqual(len(set(names)), 16)
        for c in d['cases']:
            if c['case'].startswith('stream_'):
                self.assertEqual((c['commit_reply'], c['release']), ('none', 'released'), c)
        self.assertTrue((self.r.root / 'run/agents-cloud-lab/lw2-p1' / RUN / 'started.json').exists())
        # Never twice for one RUN.
        code, out, _ = self.r.run('p1-guest-parser.sh', self.values)
        self.assertEqual((code, doc_of(out)['verdict']), (2, 'refused'))

    def test_a_reset_is_a_refusal_and_every_transfer_is_released(self):
        b = self.bridge({'rst'})
        code, out, err = self.r.run('p1-guest-parser.sh', self.values)
        d = doc_of(out)
        self.assertEqual((code, d['verdict'], d['cases_ok']), (0, 'guest_refused', 16), (out, err))
        self.assertTrue(all(v['state'] in ('released', 'committed') for v in b.transfers.values()))

    def test_a_transport_error_mid_case_still_releases(self):
        b = self.bridge()

        def lookup_breaks(c, q, orig=b.handle):
            if q['operation'] == 'lookup' and q['command']['name'].endswith('offset-gap'):
                c.sendall(struct.pack('>I', META_MAX + 1))
                return
            orig(c, q)
        b.handle = lookup_breaks
        code, out, _ = self.r.run('p1-guest-parser.sh', self.values)
        d = doc_of(out)
        self.assertEqual((code, d['verdict']), (3, 'check_FAILED'))
        bad = [c for c in d['cases'] if not c['ok']]
        self.assertEqual([(c['case'], c['release']) for c in bad], [('stream_offset_gap', 'released')])
        self.assertEqual(d['cases_ok'], 15)

    def test_a_guest_that_accepts_malformed_bytes_is_reported(self):
        for flaws, case in (({'digest'}, 'stream_wrong_digest'), ({'short', 'digest'}, 'stream_truncated'),
                            ({'eof'}, 'stream_missing_terminal'), ({'offset'}, 'stream_offset_gap'), ({'chunk'}, 'stream_oversize_chunk'),
                            ({'overrun', 'short', 'digest'}, 'stream_overrun'), ({'commit'}, 'stream_truncated')):
            with self.subTest(flaws=sorted(flaws)):
                shutil.rmtree(str(self.r.root / 'run'), True)
                if self.sock.exists():
                    self.sock.unlink()
                b = self.bridge(flaws)
                code, out, err = self.r.run('p1-guest-parser.sh', self.values)
                d = doc_of(out)
                self.assertEqual((code, d['verdict']), (3, 'UNEXPECTED_ACCEPT'), (flaws, out, err))
                bad = [c['case'] for c in d['cases'] if not c['ok']]
                self.assertIn(case, bad)
                b.close()

    def test_a_guest_that_answers_malformed_metadata_is_reported(self):
        for flaw, case in (('unknown', 'meta_unknown_field'), ('expired', 'meta_expired_request'),
                           ('descriptor', 'stream_descriptor_mismatch')):
            with self.subTest(flaw=flaw):
                shutil.rmtree(str(self.r.root / 'run'), True)
                if self.sock.exists():
                    self.sock.unlink()
                b = self.bridge({flaw})
                code, out, err = self.r.run('p1-guest-parser.sh', self.values)
                d = doc_of(out)
                self.assertEqual(code, 3, (flaw, out, err))
                self.assertIn(case, [c['case'] for c in d['cases'] if not c['ok']])
                b.close()

    def test_target_must_be_exactly_one_vmm_with_a_socket(self):
        code, out, _ = self.r.run('p1-guest-parser.sh', self.values)  # no socket yet
        self.assertEqual((code, doc_of(out)['refused']), (2, 'the jail root has no vsock socket'))
        write(self.r.root / 'proc/4243/comm', 'firecracker\n')
        self.bridge()
        code, out, _ = self.r.run('p1-guest-parser.sh', self.values)
        self.assertEqual(code, 2)
        self.assertIn('2 firecracker processes', doc_of(out)['refused'])
        other = dict(self.values, VM='b' * 32, LAB_CONFIRM='--lab-confirm=p1:%s:%s' % ('b' * 32, RUN))
        code, out, _ = self.r.run('p1-guest-parser.sh', other)
        self.assertEqual((code, doc_of(out)['refused']), (2, 'no runtime leaf %s under persistent' % ('b' * 32)))
        self.assertFalse((self.r.root / 'run').exists())

    def test_wrong_boot_or_host_is_refused(self):
        for path, value, why in (('proc/sys/kernel/random/boot_id', '1' * 8 + BOOT[8:] + '\n', 'not the boot'),
                                 ('etc/hostname', 'lab01\n', 'not lab02 (hostname)'),
                                 ('sys/class/dmi/id/product_uuid', 'CB9D447F-0000-4E42-9358-4DB0D7925D83\n', 'not lab02 (SMBIOS UUID)')):
            r = Root(self)
            write(r.root / path, value)
            code, out, _ = r.run('p1-guest-parser.sh', self.values)
            self.assertEqual(code, 2)
            self.assertTrue(out.startswith('refused: ' + why), out)
        code, out, _ = Root(self).run('p1-guest-parser.sh', self.values, extra={'FAKE_UID': '1000'})
        self.assertEqual((code, out.strip()), (2, 'refused: run as root'))

    def test_a_malformed_discovery_answer_stops_before_any_upload(self):
        for answer in ({'version': 2, 'accepted': True, 'request_sha256': 'x'}, {'version': 2, 'accepted': False, 'request_sha256': 'x',
                       'discovery': {'guest_boot_id': GUEST_BOOT, 'agent_epoch': EPOCH}},
                       {'version': 2, 'accepted': True, 'request_sha256': 'x', 'discovery': {'guest_boot_id': 'nope', 'agent_epoch': EPOCH}}):
            with self.subTest(answer=answer):
                shutil.rmtree(str(self.r.root / 'run'), True)
                if self.sock.exists():
                    self.sock.unlink()
                b = self.bridge()

                def bad_discover(c, q, orig=b.handle, answer=answer):
                    if q['operation'] == 'discover':
                        b.send(c, answer)
                        return
                    orig(c, q)
                b.handle = bad_discover
                code, out, _ = self.r.run('p1-guest-parser.sh', self.values)
                d = doc_of(out)
                self.assertEqual((code, d['verdict']), (4, 'setup_FAILED'))
                self.assertEqual((b.transfers, d['cases']), ({}, []))
                b.close()

    def test_an_oversized_guest_frame_is_a_transport_failure(self):
        b = self.bridge()

        def huge(c, q, orig=b.handle):
            if q['operation'] == 'discover':
                c.sendall(struct.pack('>I', META_MAX + 1) + b'{' * 10)
                return
            orig(c, q)
        b.handle = huge
        code, out, _ = self.r.run('p1-guest-parser.sh', self.values)
        self.assertEqual((code, doc_of(out)['verdict']), (4, 'setup_FAILED'))

    def test_control_failure_sends_nothing_else(self):
        b = self.bridge({'nocontrol'})
        b.handle_orig = b.handle

        def no_commit(c, q, orig=b.handle):
            if q['operation'] == 'commit':
                return
            orig(c, q)
        b.handle = no_commit
        code, out, _ = self.r.run('p1-guest-parser.sh', self.values)
        d = doc_of(out)
        self.assertEqual((code, d['verdict']), (4, 'control_FAILED'))
        self.assertEqual(d['cases'], [])
        # The reserved control transfer is released, or it would block every
        # later file stream on the guest (one open transfer per guest).
        self.assertEqual(d['control']['release'], 'released')
        self.assertEqual([v['state'] for v in b.transfers.values()], ['released'])

    def test_control_write_failure_releases_the_control_transfer(self):
        for broken in ('write', 'prepared'):
            with self.subTest(broken=broken):
                shutil.rmtree(str(self.r.root / 'run'), True)
                if self.sock.exists():
                    self.sock.unlink()
                b = self.bridge()

                def bad_write(c, q, orig=b.handle, broken=broken):
                    if q['operation'] == 'write' and broken == 'write':
                        return  # no header reply: the write is refused
                    if q['operation'] == 'write':
                        b.reply(c, q)  # header accepted, then no final status
                        return
                    orig(c, q)
                b.handle = bad_write
                code, out, _ = self.r.run('p1-guest-parser.sh', self.values)
                d = doc_of(out)
                self.assertEqual((code, d['verdict']), (4, 'control_FAILED'), out)
                self.assertEqual(d['control']['failed'], 'control write did not reach prepared')
                self.assertEqual(d['control']['release'], 'released')
                self.assertEqual([v['state'] for v in b.transfers.values()], ['released'])
                self.assertEqual(b.published, {})
                b.close()

    def run_quick(self):
        # The payload waits WAIT_S (8 s) for a close; shorten it for the silent-guest cases.
        p = subprocess.Popen([BASH, '-c', self.r.compose('p1-guest-parser.sh', self.values).replace('WAIT_S = 8.0', 'WAIT_S = 0.5')],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self.r.env)
        out, err = p.communicate(timeout=120)
        return p.returncode, out, err

    def fresh(self, flaws=()):
        shutil.rmtree(str(self.r.root / 'run'), True)
        if self.sock.exists():
            self.sock.unlink()
        b = self.bridge(flaws)
        return b

    def test_a_silent_open_guest_is_not_a_refusal(self):
        b = self.fresh({'hang_meta'})
        code, out, err = self.run_quick()
        d = doc_of(out)
        self.assertEqual((code, d['verdict']), (3, 'check_FAILED'), (out, err))
        meta = [c for c in d['cases'] if c['case'].startswith('meta_')]
        self.assertEqual(len(meta), 8)
        # The fake hangs only on frames that parse but fail the request check.
        hung = {'meta_unknown_field', 'meta_unknown_operation', 'meta_wrong_version', 'meta_expired_request'}
        self.assertEqual({c['case'] for c in meta if not c['ok'] and c['reply'] == 'bytes_or_open'}, hung, meta)
        b.close()

    def test_a_reset_after_malformed_metadata_is_a_refusal(self):
        b = self.fresh({'rst_meta'})
        code, out, err = self.run_quick()
        d = doc_of(out)
        self.assertEqual((code, d['verdict'], d['cases_ok']), (0, 'guest_refused', 16), (out, err))
        b.close()

    def test_acceptance_seen_only_by_lookup_or_only_by_the_final_frame(self):
        for only in ('lookup', 'final'):
            with self.subTest(only=only):
                b = self.fresh({'digest'})

                def one_signal(c, q, orig=b.handle, only=only):
                    name = (q.get('command') or {}).get('name', '')
                    if not name.endswith('wrong-digest'):
                        return orig(c, q)
                    if q['operation'] == 'commit':
                        return  # never a commit reply: the commit alone must not carry the verdict
                    if q['operation'] == 'lookup' and only == 'final':
                        return b.reply(c, q, status={'command': q['command'], 'state': 'absent'})
                    if q['operation'] == 'write' and only == 'lookup':
                        t = b.transfers[q['command']['transfer_id']]
                        b.reply(c, q)
                        if b.receive(c, q['descriptor']):
                            t['state'] = 'prepared'  # accepted, but no final frame is sent
                        return
                    return orig(c, q)
                b.handle = one_signal
                code, out, err = self.r.run('p1-guest-parser.sh', self.values)
                d = doc_of(out)
                self.assertEqual((code, d['verdict']), (3, 'UNEXPECTED_ACCEPT'), (only, out, err))
                case = [c for c in d['cases'] if c['case'] == 'stream_wrong_digest'][0]
                self.assertEqual((case['accepted_malformed'], case['commit_reply'], case['release']), (True, 'none', 'released'))
                self.assertEqual(case['final'] if only == 'final' else case['lookup'], 'prepared')
                self.assertEqual(case['lookup'] if only == 'final' else case['final'], 'absent' if only == 'final' else 'none')
                b.close()

    def test_a_reserved_prepare_without_a_descriptor_is_released(self):
        for target in ('control', 'stream-truncated'):
            with self.subTest(target=target):
                b = self.fresh()

                def bare(c, q, orig=b.handle, target=target):
                    if q['operation'] == 'prepare' and q['command']['name'].endswith(target):
                        b.transfers[q['command']['transfer_id']] = {'state': 'intent', 'cmd': q['command']}
                        return b.reply(c, q, status={'command': q['command'], 'state': 'reserved'})
                    return orig(c, q)
                b.handle = bare
                code, out, err = self.r.run('p1-guest-parser.sh', self.values)
                d = doc_of(out)
                if target == 'control':
                    self.assertEqual((code, d['verdict'], d['control']), (4, 'control_FAILED', {'failed': 'control prepare: reserved', 'release': 'released'}),
                                     (out, err))
                else:
                    self.assertEqual((code, d['verdict']), (3, 'check_FAILED'), (out, err))
                    case = [c for c in d['cases'] if c['case'] == 'stream_truncated'][0]
                    self.assertEqual((case['ok'], case['error'], case['release']), (False, 'prepare reserved', 'released'))
                    self.assertEqual(d['cases_ok'], 15)
                self.assertTrue(all(v['state'] in ('released', 'committed') for v in b.transfers.values()), b.transfers)
                b.close()

    def test_a_case_whose_connection_fails_is_not_ok(self):
        # Connections: discover 1, control 2-5, metadata cases 6-13, lookup control 14.
        for n, case in ((6, 'meta_zero_length'), (14, 'lookup_without_fault')):
            with self.subTest(case=case):
                b = self.fresh()
                b.refuse_connections = (n,)
                code, out, err = self.r.run('p1-guest-parser.sh', self.values)
                d = doc_of(out)
                self.assertEqual((code, d['verdict']), (3, 'check_FAILED'), (out, err))
                self.assertEqual([c['case'] for c in d['cases'] if not c['ok']], [case])
                b.close()

    def test_the_lookup_control_must_answer_absent(self):
        b = self.fresh()

        def present(c, q, orig=b.handle):
            if q['operation'] == 'lookup' and q['command']['name'].endswith('-lookup'):
                return b.reply(c, q, status={'command': q['command'], 'state': 'prepared'})
            return orig(c, q)
        b.handle = present
        code, out, err = self.r.run('p1-guest-parser.sh', self.values)
        d = doc_of(out)
        self.assertEqual((code, d['verdict']), (3, 'check_FAILED'), (out, err))
        self.assertEqual([(c['case'], c['state']) for c in d['cases'] if not c['ok']], [('lookup_without_fault', 'prepared')])

    def test_control_prepare_refused_sends_no_release(self):
        b = self.bridge()

        def no_prepare(c, q, orig=b.handle):
            if q['operation'] in ('prepare', 'release'):
                b.calls = getattr(b, 'calls', []) + [q['operation']]
            if q['operation'] == 'prepare':
                return
            orig(c, q)
        b.handle = no_prepare
        code, out, _ = self.r.run('p1-guest-parser.sh', self.values)
        d = doc_of(out)
        self.assertEqual((code, d['verdict']), (4, 'control_FAILED'))
        self.assertEqual(d['control'], {'failed': 'control prepare: None'})
        self.assertEqual(b.calls, ['prepare'])


# ------------------------------------------------------------------ N1
FAKE_NFT = r'''#!/usr/bin/python3
import json, os, sys
fake = os.environ['FAKE']
st = os.path.join(fake, 'table.json')
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('nft ' + ' '.join(sys.argv[1:]) + '\n')
a = sys.argv[1:]
if a == ['-f', '-']:
    text = sys.stdin.read()
    open(os.path.join(fake, 'ruleset.txt'), 'w').write(text)
    if os.environ.get('NFT_FAIL_ADD'):
        sys.exit(1)
    if os.environ.get('NFT_FAIL_ADD_KEEP'):  # a non-zero exit although the table was created
        json.dump({'packets': 0}, open(st, 'w')); sys.exit(1)
    json.dump({'packets': 0}, open(st, 'w')); sys.exit(0)
if a[:3] == ['-j', 'list', 'table'] and a[3:] == ['inet', 'agents_cloud_drill']:
    if os.path.exists(os.path.join(fake, 'garbled')):
        print('{not json'); sys.exit(0)
    if not os.path.exists(st):
        sys.stderr.write('Error: No such file or directory\n'); sys.exit(1)
    s = json.load(open(st)); s['packets'] += 3; json.dump(s, open(st, 'w'))
    rule = {'rule': {'family': 'inet', 'table': 'agents_cloud_drill', 'chain': 'node_to_cp', 'expr': [
            {'match': {}}, {'counter': {'packets': s['packets'], 'bytes': 60 * s['packets']}}, {'drop': None}]}}
    extra = [rule] if os.environ.get('NFT_EXTRA_RULE') else []
    print(json.dumps({'nftables': [{'metainfo': {}}, {'table': {'family': 'inet', 'name': 'agents_cloud_drill'}}, rule] + extra}))
    sys.exit(0)
if a == ['delete', 'table', 'inet', 'agents_cloud_drill']:
    if os.environ.get('NFT_FAIL_DELETE'):
        sys.exit(1)
    if os.environ.get('NFT_GARBLE_AFTER_DELETE'):  # the listing that should verify the removal is unreadable
        open(os.path.join(fake, 'garbled'), 'w').close()
    os.unlink(st); sys.exit(0)
sys.stderr.write('unexpected nft call\n'); sys.exit(9)
'''

FAKE_SYSTEMCTL = r'''#!/bin/sh
echo "$*" >> "$FAKE/calls.log"
if [ "$1" = stop ]; then
  touch "$FAKE/stopped"
  [ -n "${SYSTEMCTL_STOP_FAIL-}" ] && exit 5
  exit 0
fi
# SIGNAL_AFTER_STOP: the first status read after the dead-man timer is stopped signals the payload.
if [ -n "${SIGNAL_AFTER_STOP-}" ] && [ -e "$FAKE/stopped" ] && [ ! -e "$FAKE/signalled" ]; then
  touch "$FAKE/signalled"; kill -TERM "$PPID"
fi
printf 'MainPID=%s\nActiveState=%s\nSubState=%s\nNRestarts=0\n' "${NODE_PID:-700}" "${NODE_STATE:-active}" "${NODE_SUB:-running}"
'''

FAKE_SYSTEMD_RUN = r'''#!/bin/sh
echo "systemd-run $*" >> "$FAKE/calls.log"
[ -n "${SYSTEMD_RUN_FAIL-}" ] && { echo 'Failed to start transient timer unit' >&2; exit 1; }
exit 0
'''

FAKE_SS = r'''#!/bin/sh
echo "ss $*" >> "$FAKE/calls.log"
printf '0 0 127.0.0.1:41000 %s:%s users:(("node-agent",pid=%s,fd=9))\n' "${SS_PEER:-127.0.0.1}" "${SS_PORT:-18443}" "${NODE_PID:-700}"
# Another process's connection to the CP address and an unparsable peer of the node agent never count.
printf '0 0 127.0.0.1:41002 127.0.0.1:%s users:(("curl",pid=4321,fd=3))\n' "${SS_PORT:-18443}"
printf '0 0 127.0.0.1:41003 *:%s users:(("node-agent",pid=%s,fd=11))\n' "${SS_PORT:-18443}" "${NODE_PID:-700}"
# The node agent also talks to another service on the same port: never in the rule.
printf '0 0 10.0.0.5:41001 198.51.100.7:%s users:(("node-agent",pid=%s,fd=10))\n' "${SS_PORT:-18443}" "${NODE_PID:-700}"
printf '0 0 127.0.0.1:22 192.0.2.9:50000 users:(("sshd",pid=88,fd=3))\n'
'''


class N1(unittest.TestCase):
    def setUp(self):
        self.r = Root(self)
        write(self.r.bin / 'nft', FAKE_NFT, 0o755)
        write(self.r.bin / 'systemctl', FAKE_SYSTEMCTL, 0o755)
        write(self.r.bin / 'ss', FAKE_SS, 0o755)
        write(self.r.bin / 'systemd-run', FAKE_SYSTEMD_RUN, 0o755)
        self.proc(700, 61002, 'agents-cloud-node.service')
        self.proc(701, 61002, 'agents-cloud-node.service/child')
        self.proc(88, 0, 'ssh.service')
        self.values = {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'drop', 'NODE_UID': '61002', 'CP_ADDR': '127.0.0.1', 'CP_PORT': '18443',
                       'HOLD_S': '30', 'LAB_CONFIRM': '--lab-confirm=n1:61002:127.0.0.1:18443:%s' % RUN}

    def at(self, addr, values=None):
        v = dict(values or self.values, CP_ADDR=addr)
        v['LAB_CONFIRM'] = '--lab-confirm=n1:%s:%s:%s:%s' % (v['NODE_UID'], addr, v['CP_PORT'], v['RUN'])
        return v

    def removing(self, values=None):
        rm = dict(values or self.values, MODE='remove')
        del rm['HOLD_S']
        return rm

    def recorded(self, **kw):
        drop = dict({'node_uid': 61002, 'cp_addr': '127.0.0.1', 'cp_port': 18443}, **kw)
        write(self.r.root / 'run/agents-cloud-lab/lw2-n1' / RUN / 'drop.json', json.dumps(drop))

    def proc(self, pid, uid, unit):
        write(self.r.root / ('proc/%d/status' % pid), 'Name:\tx\nUid:\t%d\t%d\t%d\t%d\n' % (uid, uid, uid, uid))
        write(self.r.root / ('proc/%d/cgroup' % pid), '0::/system.slice/%s\n' % unit)

    def calls(self):
        return (self.r.fake / 'calls.log').read_text().splitlines()

    def fast(self, values=None, extra=None):
        # The hold is real time; shorten it for the test by patching the payload text.
        p = self.r.compose('n1-node-partition.sh', values or self.values).replace('SAMPLE_S = 5', 'SAMPLE_S = 0.05')
        p = p.replace("if time.monotonic() - t0 >= hold_s:", "if time.monotonic() - t0 >= hold_s / 100.0:")
        return subprocess.Popen([BASH, '-c', p], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=dict(self.r.env, **(extra or {})))

    def test_parses_and_refuses_bad_values(self):
        self.assertEqual(subprocess.run([BASH, '-n', str(DIR / 'n1-node-partition.sh')]).returncode, 0)
        bad = [('BOOT_ID', BOOT.upper()), ('NODE_UID', '0'), ('NODE_UID', '-1'), ('CP_PORT', '22'), ('CP_PORT', '70000'), ('CP_PORT', '0'), ('HOLD_S', '29'),
               ('HOLD_S', '301'), ('MODE', 'add'), ('RUN', 'lw2-2026-x'), ('LAB_CONFIRM', '--lab-confirm=n1:61002:127.0.0.1:18443:lw2-20261201-t2'),
               ('LAB_CONFIRM', '--lab-confirm=n1:61002:18443:%s' % RUN), ('LAB_CONFIRM', '--lab-confirm=n1:61002:127.0.0.2:18443:%s' % RUN),
               ('CP_ADDR', ''), ('CP_ADDR', 'cp.example'), ('CP_ADDR', '::FFFF:7f00:1'), ('CP_ADDR', '::ffff:127.0.0.1'),
               ('CP_ADDR', '127.0.0.1/8'), ('CP_ADDR', '127.0.0.1 ')]
        for key, value in bad:
            r = plain('n1-node-partition.sh', dict(self.values, **{key: value}))
            self.assertEqual(r.returncode, 2, (key, value, r.stdout))
            self.assertTrue(r.stdout.startswith('refused: ' + key), (key, value, r.stdout))
        r = plain('n1-node-partition.sh', dict(self.values, MODE='remove'))
        self.assertEqual(r.returncode, 2)
        self.assertIn('HOLD_S is only for MODE=drop', r.stdout)

    def test_cp_addr_must_be_a_canonical_unicast_address(self):
        for addr, why in (('0.0.0.0', 'canonical unicast'), ('224.0.0.1', 'canonical unicast'), ('fe80::1', 'canonical unicast'),
                          ('240.0.0.1', 'canonical unicast'), ('::', 'canonical unicast'), ('0:0:0:0:0:0:0:1', 'canonical unicast'),
                          ('127.0.0.01', 'not an IP address'), ('300.1.1.1', 'not an IP address')):
            with self.subTest(addr=addr):
                p = self.fast(self.at(addr))
                out, _ = p.communicate(timeout=60)
                self.assertEqual(p.returncode, 2, out)
                self.assertIn(why, doc_of(out)['refused'])
                self.assertFalse((self.r.fake / 'calls.log').exists())
                self.assertFalse((self.r.root / 'run').exists())

    def test_the_rule_names_only_the_node_uid_and_port(self):
        body = text('n1-node-partition.sh')
        self.assertIn("'    meta skuid %d %s daddr %s tcp dport %d counter drop\\n  }\\n}\\n') % (", body)
        self.assertIn("FAMILY, TABLE, uid, 'ip' if cp_addr.version == 4 else 'ip6', cp_addr, port)", body)
        self.assertIn("FAMILY, TABLE = 'inet', 'agents_cloud_drill'", body)
        for word in ('flush ruleset', "'flush'", 'iptables', 'sysctl', 'policy drop', 'hook input', 'hook forward'):
            self.assertNotIn(word, body)

    def test_drop_holds_then_removes(self):
        p = self.fast()
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['verdict'], d['removed']), (0, 'removed', 'verified'), (out, err))
        rules = (self.r.fake / 'ruleset.txt').read_text()
        self.assertIn('    meta skuid 61002 ip daddr 127.0.0.1 tcp dport 18443 counter drop\n', rules)
        self.assertEqual(rules.count('counter drop'), 1)
        self.assertIn('hook output', rules)
        self.assertFalse((self.r.fake / 'table.json').exists())
        self.assertGreater(d['dropped_packets'], 0)
        self.assertEqual((d['node_connections_before'], d['node_connections_elsewhere_before']), (1, 2))
        self.assertEqual((d['samples'][0]['node_connections'], d['samples'][0]['node_connections_elsewhere']), (1, 2))
        self.assertEqual(sum(1 for c in self.calls() if c.startswith('nft -f')), 1)
        # The dead-man timer is armed before the table exists and disarmed only after it is verified gone.
        calls = self.calls()
        arm = [i for i, c in enumerate(calls) if c.startswith('systemd-run ')]
        add = calls.index('nft -f -')
        delete = calls.index('nft delete table inet agents_cloud_drill')
        stop = calls.index('stop agents-cloud-drill-n1-%s.timer' % RUN)
        self.assertEqual(len(arm), 1)
        self.assertLess(arm[0], add)
        self.assertLess(delete, stop)
        self.assertEqual(calls[arm[0]], 'systemd-run --unit=agents-cloud-drill-n1-%s --collect --quiet --on-active=150s '
                         '--timer-property=AccuracySec=1s %s delete table inet agents_cloud_drill' % (RUN, self.r.bin / 'nft'))
        self.assertEqual(d['deadman'], {'unit': 'agents-cloud-drill-n1-%s.timer' % RUN, 'after_s': 150, 'arm_exit': 0})
        self.assertEqual(d['deadman_disarm_exit'], 0)
        self.assertEqual(json.loads((self.r.root / 'run/agents-cloud-lab/lw2-n1' / RUN / 'drop.json').read_text())['cp_addr'], '127.0.0.1')
        p = self.fast()
        out, _ = p.communicate(timeout=60)
        self.assertEqual((p.returncode, doc_of(out)['verdict']), (2, 'refused'))
        self.assertIn('already recorded', doc_of(out)['refused'])

    def test_refusals_write_nothing(self):
        cases = [({'NODE_PID': '0'}, 'not active/running'), ({'NODE_STATE': 'inactive'}, 'not active/running'),
                 ({'NODE_SUB': 'reloading'}, 'not active/running'), ({'NODE_PID': '7x'}, 'not active/running'),
                 ({'SS_PORT': '9999'}, 'no established connection'), ({'SS_PEER': '127.0.0.2'}, 'no established connection'),
                 ({}, 'outside the node unit')]
        for i, (extra, why) in enumerate(cases):
            with self.subTest(why=why):
                if i == 6:
                    self.proc(900, 61002, 'user@1000.service')
                p = self.fast(extra=extra)
                out, _ = p.communicate(timeout=60)
                self.assertEqual(p.returncode, 2, out)
                self.assertIn(why, doc_of(out)['refused'])
                self.assertFalse([c for c in self.calls() if c.startswith('nft -f') or c.startswith('systemd-run')])
                self.assertFalse((self.r.root / 'run').exists())
        p = self.fast(dict(self.values, NODE_UID='61003', LAB_CONFIRM='--lab-confirm=n1:61003:127.0.0.1:18443:%s' % RUN))
        out, _ = p.communicate(timeout=60)
        self.assertIn('not the real UID', doc_of(out)['refused'])

    def test_wrong_host_boot_or_user_is_refused(self):
        for path, value, why in (('proc/sys/kernel/random/boot_id', '1' * 8 + BOOT[8:] + '\n', 'not the boot'),
                                 ('etc/hostname', 'lab01\n', 'not lab02 (hostname)'),
                                 ('sys/class/dmi/id/product_uuid', 'CB9D447F-0000-4E42-9358-4DB0D7925D83\n', 'not lab02 (SMBIOS UUID)')):
            with self.subTest(why=why):
                old = (self.r.root / path).read_text()
                write(self.r.root / path, value)
                code, out, _ = self.r.run('n1-node-partition.sh', self.values)
                self.assertEqual((code, out.strip()), (2, 'refused: ' + why if why != 'not the boot' else out.strip()))
                self.assertIn(why, out)
                write(self.r.root / path, old)
        code, out, _ = self.r.run('n1-node-partition.sh', self.values, extra={'FAKE_UID': '1000'})
        self.assertEqual((code, out.strip()), (2, 'refused: run as root'))
        self.assertFalse((self.r.fake / 'calls.log').exists())

    def test_ipv6_and_ipv4_mapped_peers(self):
        p = self.fast(self.at('::1'), extra={'SS_PEER': '[::1]'})
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['verdict'], d['node_connections_before']), (0, 'removed', 1), (out, err))
        self.assertIn('    meta skuid 61002 ip6 daddr ::1 tcp dport 18443 counter drop\n', (self.r.fake / 'ruleset.txt').read_text())
        r = Root(self)
        self.r = r
        self.setUp_fakes()
        p = self.fast(extra={'SS_PEER': '[::ffff:127.0.0.1]'})
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['node_connections_before']), (0, 1), (out, err))
        self.assertIn('ip daddr 127.0.0.1 ', (self.r.fake / 'ruleset.txt').read_text())

    def setUp_fakes(self):
        write(self.r.bin / 'nft', FAKE_NFT, 0o755)
        write(self.r.bin / 'systemctl', FAKE_SYSTEMCTL, 0o755)
        write(self.r.bin / 'ss', FAKE_SS, 0o755)
        write(self.r.bin / 'systemd-run', FAKE_SYSTEMD_RUN, 0o755)
        self.proc(700, 61002, 'agents-cloud-node.service')
        self.proc(701, 61002, 'agents-cloud-node.service/child')
        self.proc(88, 0, 'ssh.service')

    def test_deadman_that_cannot_be_armed_adds_nothing(self):
        p = self.fast(extra={'SYSTEMD_RUN_FAIL': '1'})
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['verdict'], d['deadman']['arm_exit']), (4, 'deadman_FAILED', 1), (out, err))
        self.assertIn('transient timer', d['deadman']['error'])
        self.assertFalse([c for c in self.calls() if c.startswith('nft -f') or c.startswith('nft delete')])
        self.assertFalse((self.r.fake / 'table.json').exists())
        self.assertTrue((self.r.root / 'run/agents-cloud-lab/lw2-n1' / RUN / 'drop.json').exists())

    def test_a_signal_after_removal_still_prints_the_receipt(self):
        p = self.fast(extra={'SIGNAL_AFTER_STOP': '1'})
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertTrue((self.r.fake / 'signalled').exists())
        self.assertEqual((p.returncode, d['verdict'], d['removed'], d['outcome'], d['signal']), (0, 'removed', 'verified', 'held', 'SIGTERM'),
                         (out, err))
        self.assertTrue((self.r.root / 'run/agents-cloud-lab/lw2-n1' / RUN / 'result.json').exists())

    def test_a_failed_disarm_is_not_a_failed_removal(self):
        p = self.fast(extra={'SYSTEMCTL_STOP_FAIL': '1'})
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['verdict'], d['removed'], d['deadman_disarm_exit']), (0, 'removed', 'verified', 5), (out, err))

    def test_a_second_rule_in_the_table_is_a_failed_add(self):
        p = self.fast(extra={'NFT_EXTRA_RULE': '1'})
        out, _ = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['verdict'], d['removed']), (4, 'add_FAILED', 'verified'))
        self.assertFalse((self.r.fake / 'table.json').exists())

    def test_existing_table_is_refused(self):
        (self.r.fake / 'table.json').write_text('{"packets": 0}')
        p = self.fast()
        out, _ = p.communicate(timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn('already exists', doc_of(out)['refused'])
        self.assertTrue((self.r.fake / 'table.json').exists())

    def test_failed_add_still_removes(self):
        for flag in ('NFT_FAIL_ADD', 'NFT_FAIL_ADD_KEEP'):
            with self.subTest(flag=flag):
                shutil.rmtree(str(self.r.root / 'run'), True)
                p = self.fast(extra={flag: '1'})
                out, _ = p.communicate(timeout=60)
                d = doc_of(out)
                self.assertEqual((p.returncode, d['verdict'], d['removed'], d['add']), (4, 'add_FAILED', 'verified', 'add_failed'), out)
                self.assertFalse((self.r.fake / 'table.json').exists())

    def test_signal_during_hold_removes_and_exits_4(self):
        p = self.r.popen('n1-node-partition.sh', self.values)
        for _ in range(200):
            if (self.r.fake / 'table.json').exists():
                break
            time.sleep(0.05)
        time.sleep(0.3)
        py = [l.split()[0] for l in subprocess.run(['ps', '-o', 'pid=,ppid=', '-A'], capture_output=True, text=True).stdout.splitlines()
              if l.split()[1:2] == [str(p.pid)]]
        for pid in py:
            os.kill(int(pid), signal.SIGTERM)
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['verdict'], d['removed']), (4, 'hold_FAILED', 'verified'), (out, err))
        self.assertEqual(d['signal'], 'SIGTERM')
        self.assertFalse((self.r.fake / 'table.json').exists())

    def test_remove_mode_once_per_run(self):
        rm = self.removing()
        code, out, _ = self.r.run('n1-node-partition.sh', rm)
        self.assertEqual(code, 2)
        self.assertIn('no N1 drop recorded', doc_of(out)['refused'])
        self.recorded()
        (self.r.fake / 'table.json').write_text('{"packets": 7}')
        code, out, _ = self.r.run('n1-node-partition.sh', rm)
        self.assertEqual((code, doc_of(out)['verdict']), (0, 'removed'))
        self.assertFalse((self.r.fake / 'table.json').exists())
        self.assertIn('stop agents-cloud-drill-n1-%s.timer' % RUN, self.calls())
        self.assertFalse([c for c in self.calls() if c.startswith('systemd-run') or c.startswith('nft -f')])
        code, out, _ = self.r.run('n1-node-partition.sh', rm)
        self.assertEqual(code, 2)
        self.assertIn('already ran', doc_of(out)['refused'])
        for other in (dict(rm, CP_PORT='8443', LAB_CONFIRM='--lab-confirm=n1:61002:127.0.0.1:8443:%s' % RUN),
                      self.at('127.0.0.2', rm),
                      dict(rm, NODE_UID='61003', LAB_CONFIRM='--lab-confirm=n1:61003:127.0.0.1:18443:%s' % RUN)):
            code, out, _ = self.r.run('n1-node-partition.sh', other)
            self.assertIn('another UID, address or port', doc_of(out)['refused'])

    def test_remove_mode_refuses_a_drop_recorded_for_another_address(self):
        self.recorded(cp_addr='127.0.0.2')
        (self.r.fake / 'table.json').write_text('{"packets": 7}')
        code, out, _ = self.r.run('n1-node-partition.sh', self.removing())
        self.assertEqual(code, 2)
        self.assertIn('another UID, address or port', doc_of(out)['refused'])
        self.assertTrue((self.r.fake / 'table.json').exists())

    def test_an_unreadable_listing_after_delete_is_a_failed_removal(self):
        self.recorded()
        (self.r.fake / 'table.json').write_text('{"packets": 7}')
        code, out, _ = self.r.run('n1-node-partition.sh', self.removing(), extra={'NFT_GARBLE_AFTER_DELETE': '1'})
        d = doc_of(out)
        self.assertEqual((code, d['verdict'], d['removed']), (4, 'remove_FAILED', 'remove_failed JSONDecodeError'))
        self.assertNotIn('deadman_disarm_exit', d)

    def test_failed_delete_is_a_stop_and_keeps_the_deadman(self):
        self.recorded()
        (self.r.fake / 'table.json').write_text('{"packets": 7}')
        code, out, _ = self.r.run('n1-node-partition.sh', self.removing(), extra={'NFT_FAIL_DELETE': '1'})
        self.assertEqual((code, doc_of(out)['verdict'], doc_of(out)['removed']), (4, 'remove_FAILED', 'still_present'))
        self.assertNotIn('deadman_disarm_exit', doc_of(out))
        self.assertFalse([c for c in self.calls() if c.startswith('stop ')])

    def test_failed_delete_during_drop_keeps_the_deadman(self):
        p = self.fast(extra={'NFT_FAIL_DELETE': '1'})
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['verdict'], d['removed']), (4, 'remove_FAILED', 'still_present'), (out, err))
        self.assertFalse([c for c in self.calls() if c.startswith('stop ')])
        self.assertTrue((self.r.fake / 'table.json').exists())


if __name__ == '__main__':
    unittest.main()

import contextlib
from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

import archive_failed_network_witness as archive
import observe_network_d03_endpoint as observer
import plan_network_d03_retirement as p
from network_endpoint_transition import STATE, TRANSITIONS, digest

NOW = datetime(2026, 11, 17, 19, tzinfo=timezone.utc)
KEY = b'd' * 64 + b'\n'
UNIT = b'fixture unit\n'
PID = 45134


class Fake(observer.ObserverHost):
    def __init__(self, root):
        super().__init__(root.resolve(), os.geteuid(), os.getegid())
        self.active = True; self.history = None; self.ticks = '15902706'; self.calls = []
        self.unit = UNIT
    def unit_and_binary(self, pins):
        archive.check(pins['endpoint']['unit_sha256'] == p.ENDPOINT_UNIT)
        if self.unit is None: raise RuntimeError('unit differs from pin')
        return self.unit
    def runtime(self):
        self.calls.append('runtime')
        return dict(active=self.active, pid=PID if self.active else 0, start_ticks=self.ticks, binary_path=self.binary, binary_sha256=p.ENDPOINT_BINARY)
    def cgroup_identity(self): return archive.CGROUP
    def no_pending_transition(self, parent):
        archive.check(parent == self.path(TRANSITIONS)); self.calls.append('history')
        if self.history: raise RuntimeError(self.history)
    def control(self, action): raise AssertionError('observer must never control the service')


def sign(value, key=KEY):
    value = dict(value, mac='')
    value['mac'] = hmac.new(bytes.fromhex(key.decode().strip()), b'agents-cloud-lab-network-journal-v1\n' + json.dumps(value, separators=(',', ':')).encode(), hashlib.sha256).hexdigest()
    return json.dumps(value, separators=(',', ':')).encode()


def fixture(root, sequence=8249):
    host = Fake(root); state = host.path(STATE); state.mkdir(parents=True, mode=0o700); state.parent.chmod(0o700)
    lock = state / 'owner.lock'; lock.touch(mode=0o600); info = lock.stat()
    credential = host.path(host.credential); credential.parent.mkdir(parents=True); credential.write_bytes(KEY); credential.chmod(0o600)
    (state / 'state.json').write_bytes(sign(dict(lock_device=info.st_dev, lock_inode=info.st_ino, version=1, run_id=p.RUN, payload_bytes=32768, max_sequence=200000,
                                               sequence=sequence, payload_sha256=archive.payload_hash(p.RUN, sequence, 'request'),
                                               response_sha256=archive.payload_hash(p.RUN, sequence, 'response'), committed_at='2026-11-17T12:00:00.1Z')))
    (state / 'state.json').chmod(0o600)
    etc = host.path('/etc'); etc.mkdir(exist_ok=True); (etc / 'machine-id').write_text(p.MACHINE + '\n')
    host.path(TRANSITIONS).mkdir(parents=True, mode=0o700)
    locks = host.path('/proc/locks'); locks.parent.mkdir(parents=True)
    locks.write_text('1: POSIX  ADVISORY  WRITE 1011 fd:01:77 0 EOF\n2: FLOCK  ADVISORY  WRITE %d %02x:%02x:%d 0 EOF\n' % (PID, os.major(info.st_dev), os.minor(info.st_dev), info.st_ino))
    return host


@contextlib.contextmanager
def read_only_checks():
    # Ancestor ownership is root-only on the endpoint; temporary trees are not.
    # The fixture unit stands in for the pinned unit bytes.
    with patch.object(archive, 'checked_parent'), patch.object(p, 'ENDPOINT_UNIT', digest(UNIT)):
        yield


class EndpointObservationTests(unittest.TestCase):
    def observe(self, host):
        with read_only_checks(), patch.object(observer, 'read_file', side_effect=lambda path, limit, uid=None: archive.read_file(path, limit, None)):
            return host.observe(NOW)

    def test_emits_exactly_the_failed_endpoint_schema_without_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            host = fixture(Path(d)); value = self.observe(host)
            self.assertEqual(value['unit_sha256'], digest(UNIT))
            raw = json.dumps(value)
            self.assertEqual(set(value), {'version', 'scope', 'observed_at', 'run_id', 'machine_id', 'binary_sha256', 'unit_sha256', 'journal_sha256', 'sequence', 'payload_bytes',
                                          'max_sequence', 'journal_authenticated', 'lock_binding_verified', 'state_entries', 'service_active', 'service_pid',
                                          'service_start_ticks', 'credential_path'})
            self.assertEqual((value['sequence'], value['service_pid'], value['service_start_ticks']), (8249, PID, 15902706))
            self.assertEqual(value['journal_sha256'], digest((host.path(STATE) / 'state.json').read_bytes()))
            self.assertEqual(value['credential_path'], '/etc/agents-cloud-network-witness/runs/' + p.RUN + '/credential')
            for secret in (KEY.decode().strip(), digest(KEY), json.loads((host.path(STATE) / 'state.json').read_bytes())['mac']):
                self.assertNotIn(secret, raw)
            self.assertIn('history', host.calls)
            with patch.object(p, 'ENDPOINT_UNIT', digest(UNIT)): p.legacy.validate_endpoint(value, p, NOW)
            # The planner accepts it beside a terminal from the collector test fixture.
            from test_network_d03_retirement import D03Tests
            r, t, _, _ = D03Tests().fixture()
            t = dict(t, observed_at=value['observed_at']); t['typed_receipts'] = dict(t['typed_receipts'])
            with patch.object(p, 'REPORT_SHA', p.digest(r)), patch.object(p, 'ENDPOINT_UNIT', digest(UNIT)):
                plan = p.plan(r, json.dumps(t).encode(), json.dumps(value).encode(), NOW)
            self.assertEqual(plan['endpoint'], value); self.assertFalse(plan['execution_allowed'])

    def test_each_missing_or_changed_condition_refuses(self):
        def tamper_mac(h):
            j = h.path(STATE) / 'state.json'; v = json.loads(j.read_bytes()); v['mac'] = '0' * 64; j.write_bytes(json.dumps(v, separators=(',', ':')).encode())
        def lock_binding(h):
            j = h.path(STATE) / 'state.json'; v = json.loads(j.read_bytes()); v['lock_inode'] += 1; v.pop('mac'); j.write_bytes(sign(v))
        def holder(text): return lambda h: h.path('/proc/locks').write_text(text)
        cases = {
            'sequence_below_minimum': lambda d: fixture(d, sequence=8248),
            'mac': lambda d: (lambda h: (tamper_mac(h), h)[1])(fixture(d)),
            'lock_binding': lambda d: (lambda h: (lock_binding(h), h)[1])(fixture(d)),
            'lock_not_held': lambda d: (lambda h: (holder('1: POSIX  ADVISORY  WRITE 1011 fd:01:77 0 EOF\n')(h), h)[1])(fixture(d)),
            'lock_held_by_other': lambda d: (lambda h: (h.path('/proc/locks').write_text(h.path('/proc/locks').read_text().replace(str(PID), '4242')), h)[1])(fixture(d)),
            'second_holder': lambda d: (lambda h: (h.path('/proc/locks').write_text(h.path('/proc/locks').read_text() + h.path('/proc/locks').read_text().splitlines()[1].replace('2: FLOCK', '3: POSIX').replace(str(PID), '4242') + '\n'), h)[1])(fixture(d)),
            'shared_lock': lambda d: (lambda h: (h.path('/proc/locks').write_text(h.path('/proc/locks').read_text().replace('FLOCK  ADVISORY  WRITE', 'FLOCK  ADVISORY  READ')), h)[1])(fixture(d)),
            'lock_waiter_only': lambda d: (lambda h: (h.path('/proc/locks').write_text(h.path('/proc/locks').read_text().replace('2: FLOCK', '2: -> FLOCK')), h)[1])(fixture(d)),
            'extra_state_entry': lambda d: (lambda h: ((h.path(STATE) / 'state.next').touch(), h)[1])(fixture(d)),
            'foreign_key': lambda d: (lambda h: (h.path(h.credential).write_bytes(b'e' * 64 + b'\n'), h)[1])(fixture(d)),
            'machine': lambda d: (lambda h: (h.path('/etc/machine-id').write_text('0' * 32 + '\n'), h)[1])(fixture(d)),
            'unit_pin': lambda d: (lambda h: (setattr(h, 'unit', None), h)[1])(fixture(d)),
            'inactive': lambda d: (lambda h: (setattr(h, 'active', False), h)[1])(fixture(d)),
            'history': lambda d: (lambda h: (setattr(h, 'history', 'changed historical bytes'), h)[1])(fixture(d)),
            'failed_target_exists': lambda d: (lambda h: ((h.path(TRANSITIONS) / ('failed-' + p.RUN)).mkdir(), h)[1])(fixture(d)),
        }
        for name, make in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                host = make(Path(d))
                with self.assertRaises((RuntimeError, ValueError)): self.observe(host)

    def test_unstable_snapshot_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            host = fixture(Path(d)); runtime = host.runtime; ticks = iter(['15902706', '1'])
            host.runtime = lambda: dict(runtime(), start_ticks=next(ticks))
            with self.assertRaises(RuntimeError): self.observe(host)

    def test_proc_locks_parser(self):
        dev = os.makedev(8, 17)
        raw = b'1: FLOCK  ADVISORY  WRITE 7 08:11:99 0 EOF\n1: -> FLOCK  ADVISORY  WRITE 8 08:11:99 0 EOF\n2: POSIX ADVISORY READ 9 08:11:99 0 EOF\n3: FLOCK ADVISORY WRITE 6 08:12:99 0 EOF\nbad\n'
        self.assertEqual(observer.flock_holders(raw, dev, 99), [('FLOCK', 'WRITE', 7), ('POSIX', 'READ', 9)])
        self.assertEqual(observer.flock_holders(raw, dev, 98), [])
        # /proc/locks prints the kernel MAJOR:MINOR in hex; st_dev is the userspace
        # encoding. Anonymous devices and minors above 255 must still match exactly.
        # (Linux dev_t carries 12-bit majors and 20-bit minors; macOS test hosts fewer.)
        cases = [(0, 0x2a), (0, 300), (8, 0x10001), (7, 1)] + ([(259, 0xfffff), (4095, 1)] if sys.platform.startswith('linux') else [])
        for major, minor in cases:
            dev = os.makedev(major, minor); line = ('1: FLOCK  ADVISORY  WRITE 7 %02x:%02x:99 0 EOF\n' % (major, minor)).encode()
            with self.subTest(major=major, minor=minor):
                self.assertEqual(observer.flock_holders(line, dev, 99), [('FLOCK', 'WRITE', 7)])
                self.assertEqual(observer.flock_holders(line, os.makedev(major, minor + 1), 99), [])
                self.assertEqual(observer.flock_holders(line, os.makedev(major + 1, minor), 99), [])


class EndpointMainTests(unittest.TestCase):
    def test_requires_root_and_writes_one_exclusive_private_file(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); out = root / 'out'; out.mkdir(mode=0o700); host = fixture(root / 'endpoint')
            with patch.object(observer, 'is_root', return_value=False), self.assertRaises(RuntimeError):  # refusal even when the runner is root
                observer.main(['--output', str(out / 'endpoint.json')], host)
            self.assertEqual(list(out.iterdir()), [])
            quiet = io.StringIO()
            with patch.object(observer, 'is_root', return_value=True), read_only_checks(), contextlib.redirect_stdout(quiet), \
                 patch.object(observer, 'read_file', side_effect=lambda path, limit, uid=None: archive.read_file(path, limit, None)), \
                 patch.object(observer, 'datetime', type('Clock', (datetime,), {'now': classmethod(lambda cls, tz=None: NOW)})):
                self.assertEqual(observer.main(['--output', str(out / 'endpoint.json')], host), 0)
                data = (out / 'endpoint.json').read_bytes()
                with self.assertRaises(RuntimeError): observer.main(['--output', str(out / 'endpoint.json')], host)
                shared = root / 'shared'; shared.mkdir(); shared.chmod(0o755)
                with self.assertRaises(RuntimeError): observer.main(['--output', str(shared / 'endpoint.json')], host)
            self.assertEqual((out / 'endpoint.json').read_bytes(), data)
            self.assertEqual(stat.S_IMODE((out / 'endpoint.json').stat().st_mode), 0o600)
            self.assertEqual([x.name for x in out.iterdir()], ['endpoint.json']); self.assertEqual(list(shared.iterdir()), [])
            summary = json.loads(quiet.getvalue().splitlines()[0])
            self.assertEqual(summary['endpoint_observation_sha256'], digest(data)); self.assertNotIn(KEY.decode().strip(), quiet.getvalue())
            from plan_failed_network_witness_retirement import private_input
            self.assertEqual(private_input(out / 'endpoint.json', 65536), data)


if __name__ == '__main__': unittest.main()

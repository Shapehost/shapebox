"""Private temporary files and a mocked psql process. No database or listener."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_qualification_capture as tool


def line(record):
    return json.dumps(record).encode() + b'\n'


class Capture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        self.sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(self.sock.close)
        self.sock.bind(str(home / '.s.PGSQL.5432'))
        self.request = home / 'request.json'
        self.capture = home / 'capture.json'
        self.args = ['--request', str(self.request), '--capture', str(self.capture), '--psql', '/usr/bin/psql']
        self.cfg = dict(socket=str(home), port=5432, database='private_db', user='private_user',
                        schema='private_schema', node='b'*32)
        self.request.write_bytes(line(self.cfg))
        self.request.chmod(0o600)
        self.row = dict(node='b'*32, owner='b'*32, pool='lab-android', active=True, current=True,
                        observed=150000000, accepted=149999000, heartbeat=30000001,
                        issued=120000000, expires=420000000,
                        deadline=1049999000, valid_until=1049999000, receipt_sha256='e'*64,
                        qualification='c'*32, challenge='c'*32, epoch=1, challenge_epoch=1,
                        generation='d'*64, challenge_generation='d'*64,
                        receipt=dict(secret='private_receipt', operation_id='c'*32, generation_sha256='d'*64))

    def invoke(self, raw=None, code=0, success=False, effect=None):
        out, err = io.StringIO(), io.StringIO()
        if raw is None:
            raw = line(self.row)
        with patch.object(tool.subprocess, 'run', side_effect=effect,
                          return_value=subprocess.CompletedProcess([], code, raw)) as proc, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = tool.main(self.args)
        if success:
            self.assertEqual((status, err.getvalue()), (0, ''))
            self.assertEqual(json.loads(out.getvalue()), {'capture_sha256': hashlib.sha256(raw).hexdigest()})
            self.assertEqual(self.capture.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(self.capture.stat().st_mode), 0o600)
        else:
            self.assertEqual((status, out.getvalue(), err.getvalue()),
                             (2, '', 'Android qualification capture refused\n'))
        return proc

    def test_one_private_row_and_clean_session(self):
        with patch.dict(os.environ, {'PGHOSTADDR': '192.0.2.1', 'PGSERVICE': 'foreign',
                                     'PGPASSWORD': 'foreign', 'PGOPTIONS': 'foreign'}):
            proc = self.invoke(success=True)
        proc.assert_called_once()
        self.assertEqual(proc.call_args.args[0],
                         [Path('/usr/bin/psql'), '-X', '-q', '-A', '-t', '-w', '-v', 'ON_ERROR_STOP=1'])
        opts = proc.call_args.kwargs
        env = opts['env']
        for k in ('PGHOSTADDR', 'PGSERVICE', 'PGPASSWORD'):
            self.assertNotIn(k, env)
        self.assertEqual(env['PGHOST'], self.cfg['socket'])
        self.assertEqual(env['PGDATABASE'], self.cfg['database'])
        self.assertEqual(env['PGUSER'], self.cfg['user'])
        self.assertIn('default_transaction_read_only=on', env['PGOPTIONS'])
        self.assertEqual(env['PGPASSFILE'], '/dev/null')
        self.assertNotIn(self.cfg['node'], str(env))
        self.assertEqual(opts['stderr'], subprocess.DEVNULL)
        self.assertEqual(opts['input'], (r'\set node ' + self.cfg['node'] + '\nBEGIN READ ONLY;\n'
                                        'SET LOCAL search_path TO pg_catalog, "private_schema", pg_temp;\n'
                                        ).encode() + tool.QUERY.read_bytes() + b'\nROLLBACK;\n')

    def test_connection_overrides_and_invalid_private_requests(self):
        for key, value in [('socket', '127.0.0.1'), ('socket', self.cfg['socket'] + ',host'),
                           ('port', 5433), ('port', True), ('port', 65536), ('user', 'x\ny'),
                           ('schema', 'x";SELECT 1'), ('schema', 'pg_temp'), ('database', 'host=x'),
                           ('database', 'postgres://example.org/db'), ('password', 'secret'),
                           ('node', 'a'*32 + '\n\\q'), ('node', 'a'*31)]:
            with self.subTest(key=key, value=value):
                self.request.write_bytes(line({**self.cfg, key: value}))
                self.invoke().assert_not_called()
        self.request.write_bytes(b'{"port":5432,' + line(self.cfg)[1:])
        self.invoke().assert_not_called()

    def test_protected_files_and_exclusive_output(self):
        self.request.chmod(0o640)
        self.invoke().assert_not_called()
        self.request.chmod(0o600)
        os.link(self.request, self.request.with_suffix('.copy'))
        self.invoke().assert_not_called()
        self.request.with_suffix('.copy').unlink()
        self.request.parent.chmod(0o750)
        self.invoke().assert_not_called()
        self.request.parent.chmod(0o700)
        self.capture.symlink_to(self.request)
        self.invoke().assert_not_called()
        self.capture.unlink()

        def race(*args, **kwargs):
            self.capture.write_bytes(b'earlier evidence')
            return subprocess.CompletedProcess([], 0, line(self.row))

        self.invoke(effect=race).assert_called_once()
        self.invoke().assert_not_called()
        self.assertEqual(self.capture.read_bytes(), b'earlier evidence')

    def test_replaced_request_during_query(self):
        def replace(*args, **kwargs):
            other = self.request.with_suffix('.copy')
            other.write_bytes(self.request.read_bytes())
            other.chmod(0o600)
            other.replace(self.request)
            return subprocess.CompletedProcess([], 0, line(self.row))

        self.invoke(effect=replace).assert_called_once()
        self.assertFalse(self.capture.exists())

    def test_replaced_destination_during_query(self):
        dest = self.capture.parent / 'output'
        dest.mkdir(mode=0o700)
        self.capture = dest / 'capture.json'
        self.args[3] = str(self.capture)
        moved = dest.with_name('previous')

        def replace(*args, **kwargs):
            dest.rename(moved)
            dest.mkdir(mode=0o700)
            return subprocess.CompletedProcess([], 0, line(self.row))

        self.invoke(effect=replace).assert_called_once()
        self.assertFalse(self.capture.exists())
        self.assertFalse((moved / self.capture.name).exists())

    def test_sync_and_exact_large_readback(self):
        calls = []
        sync = os.fsync

        def record(fd):
            calls.append(stat.S_ISDIR(os.fstat(fd).st_mode))
            sync(fd)

        with patch.object(tool.os, 'fsync', side_effect=record):
            self.invoke(raw=line(dict(self.row, extra='a'*8192)), success=True)
        self.assertEqual(calls, [False, True])

    def test_no_digest_after_sync_failure_or_changed_evidence(self):
        sync = os.fsync

        def change(fd):
            sync(fd)
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                return
            if scenario == 'error':
                raise OSError('private directory')
            if scenario == 'truncate':
                self.capture.write_bytes(b'partial')
            elif scenario == 'replace':
                other = self.capture.with_suffix('.copy')
                other.write_bytes(line(self.row))
                other.chmod(0o600)
                other.replace(self.capture)
            else:
                self.request.chmod(0o640)

        for scenario in ('error', 'truncate', 'replace', 'permissions'):
            with self.subTest(scenario=scenario), patch.object(tool.os, 'fsync', side_effect=change):
                self.invoke().assert_called_once()
                self.assertEqual(self.capture.read_bytes(), b'partial' if scenario == 'truncate' else line(self.row))
                self.capture.unlink()

    def test_short_write_retains_partial_file(self):
        write = os.write
        with patch.object(tool.os, 'write', side_effect=lambda fd, data: write(fd, data[:7])):
            self.invoke().assert_called_once()
        self.assertEqual(self.capture.read_bytes(), line(self.row)[:7])

    def test_psql_error_timeout_or_wrong_framing(self):
        raw = line(self.row)
        for data in (b'', raw+raw, raw.rstrip(), b'\xff\n', b'[]\n', b' '*65536+raw,
                     b'{"active":true,'+raw[1:], raw.replace(b'"secret":', b'"secret":1,"secret":')):
            self.invoke(raw=data)
        self.invoke(code=1)
        self.invoke(effect=subprocess.TimeoutExpired('private_command', 20))
        with patch.object(tool, 'QUERY_SHA256', 'a'*64):
            self.invoke().assert_not_called()
        self.assertFalse(self.capture.exists())

    def test_database_times_and_paired_clock_samples(self):
        for key in ('issued', 'expires', 'heartbeat', 'observed', 'accepted', 'deadline', 'valid_until'):
            without = self.row.copy()
            del without[key]
            self.invoke(raw=line(without))
            for invalid in (False, None, 0, 253402300800000000):
                self.invoke(raw=line(dict(self.row, **{key: invalid})))
        for delta in (-1000001, 1000001, 1 << 60):
            self.invoke(raw=line(dict(self.row, expires=self.row['expires'] + delta)))
            end = self.row['valid_until'] + delta
            self.invoke(raw=line(dict(self.row, deadline=end, valid_until=end)))
        self.assertFalse(self.capture.exists())
        for delta in (-1000000, 1000000):
            end = self.row['valid_until'] + delta
            self.invoke(raw=line(dict(self.row, expires=self.row['expires'] + delta,
                                      deadline=end, valid_until=end)), success=True)
            self.capture.unlink()

    def test_upper_bound_with_unchanged_lifetimes(self):
        for extra in (0, 1):
            shift = 253402300799999999 + extra - self.row['valid_until']
            row = {k: v + shift if type(v) is int else v for k, v in self.row.items()}
            self.invoke(raw=line(row), success=extra == 0)
            self.capture.unlink(missing_ok=True)

    def test_impossible_capture_order(self):
        for issued in (self.row['accepted'], self.row['accepted'] + 1):
            self.invoke(raw=line(dict(self.row, issued=issued, expires=issued + 300000000)))
        self.assertFalse(self.capture.exists())

    def test_node_challenge_and_receipt_must_agree_before_capture(self):
        for key, wrong in [('qualification', 'f'*32), ('challenge', 'f'*32),
                           ('generation', 'f'*64), ('challenge_generation', 'f'*64),
                           ('epoch', 2), ('challenge_epoch', 2), ('epoch', True),
                           ('challenge_epoch', True)]:
            with self.subTest(field=key, wrong=wrong):
                self.invoke(raw=line(dict(self.row, **{key: wrong})))
                self.invoke(raw=line({k: v for k, v in self.row.items() if k != key}))
        for key, wrong in [('operation_id', 'f'*32), ('generation_sha256', 'f'*64)]:
            receipt = self.row['receipt'].copy()
            receipt[key] = wrong
            self.invoke(raw=line(dict(self.row, receipt=receipt)))
            del receipt[key]
            self.invoke(raw=line(dict(self.row, receipt=receipt)))
        self.assertFalse(self.capture.exists())

    def test_matching_invalid_bindings_and_bigint_boundary(self):
        for epoch in (0, -1, 2**63, True, None, '1'):
            self.invoke(raw=line(dict(self.row, epoch=epoch, challenge_epoch=epoch)))
        for challenge, generation in [('A'*32, 'd'*64), ('c'*32, 'd'*63), (None, None)]:
            receipt = dict(self.row['receipt'], operation_id=challenge, generation_sha256=generation)
            self.invoke(raw=line(dict(self.row, qualification=challenge, challenge=challenge,
                                      generation=generation, challenge_generation=generation, receipt=receipt)))
        self.assertFalse(self.capture.exists())
        self.invoke(raw=line(dict(self.row, epoch=2**63-1, challenge_epoch=2**63-1)), success=True)

    def test_stale_foreign_or_unaccepted(self):
        for key, value in [('node', 'c'*32), ('owner', 'd'*32), ('pool', 'other'), ('active', 1),
                           ('current', False), ('receipt', None), ('receipt_sha256', 'missing'),
                           ('accepted', None), ('accepted', 150000001), ('heartbeat', 30000000),
                           ('heartbeat', 150000001), ('valid_until', 1049999001), ('observed', True)]:
            with self.subTest(key=key):
                self.invoke(raw=line({**self.row, key: value}))
        self.invoke(raw=line(dict(self.row, deadline=150000000, valid_until=150000000)))
        self.assertFalse(self.capture.exists())


if __name__ == '__main__':
    unittest.main()

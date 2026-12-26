#!/usr/bin/env python3
"""Read one private Android qualification over a local PostgreSQL socket."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

QUERY = Path(__file__).resolve().parent / 'android-qualification-review' / 'capture.sql'
QUERY_SHA256 = '890bc09d231e5f13f6fc4754013688e66e4ad73becee58a995d2ce08bbf1b90d'


def require(condition):
    if not condition:
        raise ValueError('capture refused')


def unique(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs))
    return fields


def reject_number(_):
    raise ValueError('unexpected JSON number')


def parse(raw):
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                     parse_constant=reject_number, parse_float=reject_number)
    require(isinstance(obj, dict))
    return obj


def check_parent(path, fd):
    st = os.fstat(fd)
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
            and stat.S_IMODE(st.st_mode) == 0o700 and os.path.samestat(st, path.lstat()))


def open_parent(stack, path):
    require(path.is_absolute() and '..' not in path.parts)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    check_parent(path.parent, fd)
    return fd


def stamp(st, limit):
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
            and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1
            and 0 < st.st_size <= limit)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def read_private(path, fd, limit):
    before = stamp(os.fstat(fd), limit)
    data = os.pread(fd, limit + 1, 0)
    require(len(data) == before[2] and before == stamp(os.fstat(fd), limit)
            and before == stamp(path.lstat(), limit))
    return before, data


def request(data):
    cfg = parse(data)
    require(cfg.keys() == {'socket', 'port', 'database', 'user', 'schema', 'node'})
    # Reject connection strings, libpq host lists and psql metacommands.
    require(all(isinstance(cfg[k], str) and re.fullmatch('[a-zA-Z_][a-zA-Z_0-9-]{0,62}', cfg[k])
                for k in ('database', 'user', 'schema')))
    require(not cfg['schema'].lower().startswith('pg_'))
    require(isinstance(cfg['node'], str) and re.fullmatch('[a-f0-9]{32}', cfg['node']))
    require(type(cfg['port']) is int and 1 <= cfg['port'] <= 65535)
    host = cfg['socket']
    require(isinstance(host, str) and re.fullmatch('/[a-zA-Z0-9._/-]+', host)
            and not host.startswith('//') and '..' not in Path(host).parts and str(Path(host)) == host)
    require(stat.S_ISSOCK((Path(host) / ('.s.PGSQL.%d' % cfg['port'])).lstat().st_mode))
    return cfg


def read_row(psql, cfg):
    sql = QUERY.read_bytes()
    require(hashlib.sha256(sql).hexdigest() == QUERY_SHA256)
    prefix = ('\\set node ' + cfg['node'] + '\nBEGIN READ ONLY;\n'
              'SET LOCAL search_path TO pg_catalog, "' + cfg['schema'] + '", pg_temp;\n')
    env = dict(PATH='/usr/bin:/bin', LC_ALL='C', PGCLIENTENCODING='UTF8',
               PGHOST=cfg['socket'], PGPORT=str(cfg['port']), PGDATABASE=cfg['database'],
               PGUSER=cfg['user'], PGPASSFILE='/dev/null', PGCONNECT_TIMEOUT='5',
               PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=10000')
    result = subprocess.run([psql, '-X', '-q', '-A', '-t', '-w', '-v', 'ON_ERROR_STOP=1'],
                            input=prefix.encode() + sql + b'\nROLLBACK;\n', env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    raw = result.stdout
    require(result.returncode == 0 and 0 < len(raw) <= 65536
            and raw.endswith(b'\n') and raw.count(b'\n') == 1)
    row = parse(raw)
    require(row.get('node') == row.get('owner') == cfg['node'] and row.get('pool') == 'lab-android'
            and row.get('active') is True and row.get('current') is True
            and isinstance(row.get('receipt'), dict) and row['receipt']
            and isinstance(row.get('receipt_sha256'), str)
            and re.fullmatch('[0-9a-f]{64}', row['receipt_sha256']))
    # Reject mismatched observations before saving the capture. The offline
    # Go review still verifies the receipt, its digest and installed profile.
    challenge, generation = row.get('challenge'), row.get('generation')
    require(isinstance(challenge, str) and re.fullmatch('[0-9a-f]{32}', challenge)
            and challenge == row.get('qualification') == row['receipt'].get('operation_id'))
    require(type(row.get('epoch')) is int and type(row.get('challenge_epoch')) is int
            and 0 < row['epoch'] == row['challenge_epoch'] < 2**63)
    require(isinstance(generation, str) and re.fullmatch('[0-9a-f]{64}', generation)
            and generation == row.get('challenge_generation') == row['receipt'].get('generation_sha256'))
    require(all(type(row.get(k)) is int and 0 < row[k] <= 253402300799999999
                for k in ('issued', 'expires', 'heartbeat', 'observed', 'accepted', 'deadline', 'valid_until')))
    # Each pair uses separate clock_timestamp() calls. The one-second
    # tolerance is local to this drill. It never extends the age limits.
    require(abs(row['expires'] - row['issued'] - 300_000_000) <= 1_000_000
            and abs(row['valid_until'] - row['accepted'] - 900_000_000) <= 1_000_000)
    require(row['issued'] < row['accepted'] < min(row['expires'], row['issued'] + 300_000_000)
            and row['observed'] - 120_000_000 < row['heartbeat'] <= row['observed']
            and row['accepted'] <= row['observed'] < row['deadline'] == row['valid_until']
            and row['observed'] - row['accepted'] < 900_000_000)
    return raw


def capture(args):
    with ExitStack() as stack:
        src = open_parent(stack, args.request)
        dst = open_parent(stack, args.capture)
        require(args.psql.is_absolute() and not os.path.lexists(args.capture))
        initial = stamp(args.request.lstat(), 4096)
        fd = os.open(args.request.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=src)
        stack.callback(os.close, fd)
        snapshot = read_private(args.request, fd, 4096)
        require(snapshot[0] == initial)
        raw = read_row(args.psql, request(snapshot[1]))

        def check_inputs():
            check_parent(args.request.parent, src)
            check_parent(args.capture.parent, dst)
            require(read_private(args.request, fd, 4096) == snapshot)

        check_inputs()
        # Leave partial evidence in place on any error. Never retry a capture.
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW
        out = os.open(args.capture.name, flags, 0o600, dir_fd=dst)
        stack.callback(os.close, out)
        os.fchmod(out, 0o600)
        require(os.write(out, raw) == len(raw))
        written = stamp(os.fstat(out), 65536)
        os.fsync(out)
        os.fsync(dst)
        check_inputs()
        saved, data = read_private(args.capture, out, 65536)
        require(saved == written and data == raw)
    return hashlib.sha256(data).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('request', 'capture', 'psql'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        digest = capture(args)
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
        print('Android qualification capture refused', file=sys.stderr)
        return 2
    print(json.dumps({'capture_sha256': digest}))
    return 0


if __name__ == '__main__':
    sys.exit(main())

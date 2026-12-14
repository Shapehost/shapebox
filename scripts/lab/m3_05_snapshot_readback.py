#!/usr/bin/env python3
"""M3-05 installed offline snapshot and fork readback (docs/runbooks/m3-05-offline-snapshot-readback.md).

Against ONE running fixture machine of an installed release, through the ordinary
user CLI only (`vmctl user ...`; no SQL, no service control, no host access):

  1. write known content: in the guest, a marker and two files on the root disk
     (/var/lib/agents-cloud-m305/<RUN>) and on the data disk (/data/m305-<RUN>):
     `durable.bin`, fsynced, then `visible.bin`, written last with no fsync;
     the guest's SHA-256 of each file is the expected value;
  2. stop the machine with the ordinary stop and wait for observed `stopped`;
  3. snapshot it (`snapshot-create`). The control plane admits a snapshot only
     for a stopped machine whose stop receipt carries an unforced
     `guest_shutdown_observed` proof with both filesystems
     (internal/machines/snapshot.go snapshotStopped), so a `ready` snapshot is
     the clean-shutdown proof; its manifest must say `offline` / `local_ready`;
  4. fork it (`snapshot-restore`) into a new machine and wait for it to run;
  5. read the content back from the fork and compare every hash and the marker;
  6. record the comparison in receipt.json (and the source machine's state).

It refuses (exit 2) unless the argument is exactly --lab-confirm=m305:<machine>:<run>, the run
and boot IDs have their forms, vmctl has the pinned SHA-256, the state directory
and CA are protected, the work directory is a new 0700 directory, and the source
machine runs. It never retries a mutating step with a new request name, prints
no credential, and cleans nothing up: the fork, the snapshot and the source stay
for the runbook's teardown. Exit 0: every value read back equal; 3: a value
differs (readback_DIFFERS); 4: a step failed (its stage is recorded).
Python 3.9, standard library only; run with `python3 -I`.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from pathlib import Path

HEX = re.compile(r'^[0-9a-f]{32}$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')
RUN = re.compile(r'^lw2-20[0-9]{6}-[a-z0-9]{1,12}$')
BOOT = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
FILES = ('marker', 'durable.bin', 'visible.bin')
DURABLE_BYTES, VISIBLE_BYTES = 4 << 20, 1 << 20
POLL_S = 2


class Refused(Exception):
    pass


class Failed(Exception):
    pass


def require(ok, why, exc=Failed):
    if not ok:
        raise exc(why)


def protected(path, directory=False):
    p = Path(path)
    require(p.is_absolute() and p.resolve() == p, 'path must be absolute without symlink components', Refused)
    s = p.lstat()
    mode = 0o700 if directory else 0o600
    require(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == mode, 'protected path ownership/mode differs', Refused)
    require(stat.S_ISDIR(s.st_mode) if directory else (stat.S_ISREG(s.st_mode) and s.st_nlink == 1), 'protected path type differs', Refused)
    return p


def binary(path, expected):
    p = Path(path)
    require(p.is_absolute() and p.resolve() == p and DIGEST.fullmatch(expected or ''), 'invalid vmctl binding', Refused)
    s = p.lstat()
    require(stat.S_ISREG(s.st_mode) and not s.st_mode & 0o022 and s.st_mode & 0o111, 'unsafe vmctl', Refused)
    require(hashlib.sha256(p.read_bytes()).hexdigest() == expected, 'vmctl digest differs', Refused)
    return p


def parse(argv):
    a = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    for name in ('origin', 'ca-file', 'state-dir', 'vmctl', 'vmctl-sha256', 'project', 'machine', 'run', 'boot-id', 'lab-confirm', 'work'):
        a.add_argument('--' + name, required=True)
    a.add_argument('--deadline-seconds', type=int, default=1800)
    o = a.parse_args(argv)
    require(RUN.fullmatch(o.run) and BOOT.fullmatch(o.boot_id), 'run or boot ID malformed', Refused)
    require(HEX.fullmatch(o.project) and HEX.fullmatch(o.machine), 'project or machine ID malformed', Refused)
    require(o.lab_confirm == 'm305:%s:%s' % (o.machine, o.run), 'the confirmation must be exactly --lab-confirm=m305:<machine>:<run>', Refused)
    require(re.fullmatch(r'https://127\.0\.0\.1:[1-9][0-9]{0,4}', o.origin), 'origin must be the tunnelled loopback origin', Refused)
    require(300 <= o.deadline_seconds <= 3600, 'deadline must be 300..3600 s', Refused)
    protected(o.ca_file)
    protected(o.state_dir, True)
    protected(str(Path(o.state_dir) / 'session.json'))
    binary(o.vmctl, o.vmctl_sha256)
    protected(o.work, True)
    require(not any(Path(o.work).iterdir()), 'the work directory must be new and empty', Refused)
    return o


def save(path, value):
    data = (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()
    tmp = path.with_name('.' + path.name + '-' + secrets.token_hex(8))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp), str(path))
    finally:
        if tmp.exists():
            tmp.unlink()


GUEST_DIRS = ('/data/m305-{run}', '/var/lib/agents-cloud-m305/{run}')

# The qualified Linux image uses whole virtio disks. Directory names alone
# cannot distinguish a mounted data disk from an empty directory on root.
DEVICES = r'''set -eu
root=$(stat -c %r /dev/vda)
data=$(stat -c %r /dev/vdb)
test "$root" -gt 0
test "$data" -gt 0
test "$root" != "$data"
test "$(stat -c %d /)" = "$root"
test "$(stat -c %d /data)" = "$data"
check_dirs() {
  test "$(stat -c %d "$1")" = "$data"
  test "$(stat -c %d "$2")" = "$root"
}
'''

HASHES = r'''check_dirs "$@"
for d in "$@"; do
  device=$(stat -c %d "$d")
  for f in marker durable.bin visible.bin; do
    test -f "$d/$f"
    test ! -L "$d/$f"
    test "$(stat -c %d "$d/$f")" = "$device"
    sha256sum "$d/$f"
  done
done
printf 'devices %s %s\n' "$root" "$data"
'''

WRITE = DEVICES + r'''umask 077
for d in "$@"; do test ! -e "$d"; done
mkdir -p "$@"
check_dirs "$@"
for d in "$@"; do
  printf '%s\n' "$M305_MARKER" > "$d/marker"
  head -c {durable} /dev/urandom > "$d/durable.bin"
  sync "$d/marker" "$d/durable.bin"
done
for d in "$@"; do head -c {visible} /dev/urandom > "$d/visible.bin"; done
'''.replace('{durable}', str(DURABLE_BYTES)).replace('{visible}', str(VISIBLE_BYTES)) + HASHES + 'cat /proc/sys/kernel/random/boot_id\n'

READ = DEVICES + HASHES + r'''for d in "$@"; do cat "$d/marker"; done
cat /proc/sys/kernel/random/boot_id
'''


def parse_hashes(text, dirs):
    """Exactly one `<sha256>  <dir>/<file>` line per directory and file, then the device numbers and remaining lines."""
    lines = text.splitlines()
    want = ['%s/%s' % (d, f) for d in dirs for f in FILES]
    require(len(lines) >= len(want) + 1, 'guest output is short')
    out = {}
    for line, path in zip(lines, want):
        m = re.fullmatch(r'([0-9a-f]{64})  (\S+)', line)
        require(m and m.group(2) == path, 'unexpected guest hash line')
        out[path] = m.group(1)
    devices = re.fullmatch(r'devices ([1-9][0-9]{0,19}) ([1-9][0-9]{0,19})', lines[len(want)])
    require(devices and devices[1] != devices[2], 'missing or invalid guest disk identities')
    return out, {'root': int(devices[1]), 'data': int(devices[2])}, lines[len(want) + 1:]


class Driver:
    def __init__(self, o):
        self.o = o
        self.work = Path(o.work)
        self.end = time.monotonic() + o.deadline_seconds
        self.dirs = [d.format(run=o.run) for d in GUEST_DIRS]
        self.receipt = {'driver': 'm3-05-snapshot-readback', 'version': 1, 'run': o.run, 'boot_id': o.boot_id,
                        'project': o.project, 'source_machine': o.machine, 'stage': 'preflight', 'steps': [],
                        'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                        'vmctl_sha256': o.vmctl_sha256, 'guest_dirs': self.dirs,
                        'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        self.path = self.work / 'receipt.json'

    def stage(self, name):
        self.receipt['stage'] = name
        save(self.path, self.receipt)

    def seconds(self, cap=120):
        left = self.end - time.monotonic()
        require(left > 0, 'deadline exceeded')
        return min(cap, max(1, int(left)))

    def request(self, suffix):
        return '%s-m305-%s' % (self.o.run, suffix)

    def cli(self, action, args, payload=None):
        binary(self.o.vmctl, self.o.vmctl_sha256)
        t = self.seconds()
        argv = [self.o.vmctl, 'user', action, '--origin', self.o.origin, '--ca-file', self.o.ca_file, '--state-dir',
                self.o.state_dir, '--timeout', '%ds' % t, '--project', self.o.project] + list(args)
        try:
            r = subprocess.run(argv, input=None if payload is None else json.dumps(payload).encode(), capture_output=True,
                               timeout=t + 5, stdin=None if payload is not None else subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise Failed('vmctl %s timed out' % action)
        self.receipt['steps'].append({'action': action, 'exit_code': r.returncode})
        save(self.path, self.receipt)
        require(r.returncode == 0, 'vmctl %s failed' % action)
        require(len(r.stdout) <= 1 << 20, 'vmctl output exceeds bound')
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise Failed('vmctl %s printed no JSON' % action)

    def machine(self, mid):
        rows = self.cli('machines', []).get('machines')
        require(isinstance(rows, list), 'machine list malformed')
        for v in rows:
            if isinstance(v, dict) and v.get('id') == mid:
                return v
        return None

    def wait_machine(self, mid, state):
        while True:
            v = self.machine(mid)
            if v and v.get('observed_state') == state and (state != 'running' or v.get('runtime_current') is True):
                return v
            require(v is None or v.get('observed_state') not in ('failed', 'deleted'), 'machine %s failed' % mid)
            time.sleep(min(POLL_S, self.seconds()))

    def execute(self, mid, script, suffix, env=()):
        payload = {'argv': ['/bin/sh', '-c', script, 'm305'] + self.dirs, 'env': ['PATH=/usr/sbin:/usr/bin:/sbin:/bin'] + list(env),
                   'cwd': '/', 'timeout_ms': 30000,
                   'max_output_bytes': 16384}
        v = self.cli('exec', ['--machine', mid, '--request', self.request(suffix), '--command-stdin', '--wait=true', '--interval', '1s'], payload)
        r = v.get('result') or {}
        require(v.get('status') == 'completed' and r.get('exit_code') == 0 and r.get('timed_out') is False and r.get('truncated') is False,
                'guest command %s incomplete' % suffix)
        return base64.b64decode(r.get('stdout', ''), validate=True).decode()

    def run(self):
        o, rec = self.o, self.receipt
        self.stage('source_running')
        src = self.machine(o.machine)
        require(src is not None and src.get('observed_state') == 'running' and src.get('runtime_current') is True,
                'the source machine is not running', Refused)
        node, generation = src.get('node_id'), src.get('generation')
        require(src.get('project_id') == o.project and isinstance(node, str) and node and
                type(generation) is int and generation > 0, 'invalid source identity', Refused)
        rec['source_generation'] = generation
        rec['source_node'] = node

        def same_source(row):
            return (row is not None and row.get('project_id') == o.project and row.get('node_id') == node and
                    type(row.get('generation')) is int and row['generation'] == generation)

        self.stage('write')
        marker = 'm305-%s-%s' % (o.run, secrets.token_hex(16))
        out = self.execute(o.machine, WRITE, 'write', env=['M305_MARKER=' + marker])
        expected, rec['source_devices'], rest = parse_hashes(out, self.dirs)
        require(len(rest) == 1 and BOOT.fullmatch(rest[0]), 'source boot ID missing')
        want_marker = hashlib.sha256((marker + '\n').encode()).hexdigest()
        for d in self.dirs:
            require(expected[d + '/marker'] == want_marker, 'the guest wrote another marker')
        rec['expected'], rec['source_guest_boot_id'], rec['marker_sha256'] = expected, rest[0], want_marker

        self.stage('stop')
        stop = self.cli('stop', ['--machine', o.machine, '--request', self.request('stop')]).get('stop') or {}
        require(stop.get('machine_id') == o.machine and stop.get('node_id') == node and
                HEX.fullmatch(stop.get('operation_id', '')), 'stop admission malformed')
        rec['stop_operation'] = stop['operation_id']
        require(same_source(self.wait_machine(o.machine, 'stopped')), 'source changed during stop')

        self.stage('snapshot')
        snap = self.cli('snapshot-create', ['--machine', o.machine, '--request', self.request('snapshot')]).get('snapshot') or {}
        require(HEX.fullmatch(snap.get('id', '')) and snap.get('source_machine_id') == o.machine and
                snap.get('project_id') == o.project and snap.get('node_id') == node, 'snapshot admission malformed')
        rec['snapshot'] = snap['id']
        while True:
            s = self.cli('snapshot', ['--snapshot', snap['id']])
            require(all(s.get(k) == snap[k] for k in ('id', 'source_machine_id', 'project_id', 'node_id')),
                    'snapshot identity changed')
            if s.get('state') == 'ready':
                break
            require(s.get('state') == 'capturing', 'snapshot state %s' % s.get('state'))
            time.sleep(min(POLL_S, self.seconds()))
        m = s.get('manifest') or {}
        require(m.get('consistency') == 'offline' and m.get('durability') == 'local_ready', 'snapshot manifest is not offline/local_ready')
        cmd = m.get('command')
        require(isinstance(cmd, dict), 'snapshot command malformed')
        require(cmd.get('project_id') == o.project and cmd.get('snapshot_id') == snap['id'] and
                cmd.get('source_machine_id') == o.machine and cmd.get('source_node_id') == node and
                type(cmd.get('source_generation')) is int and cmd['source_generation'] == generation and
                cmd.get('stop_operation_id') == rec['stop_operation'], 'snapshot does not match the observed stop')
        require(isinstance(s.get('manifest_sha256'), str) and DIGEST.fullmatch(s['manifest_sha256']),
                'snapshot manifest digest malformed')
        for role in ('root', 'data'):
            require(DIGEST.fullmatch((m.get(role) or {}).get('sha256', '')), 'snapshot %s digest malformed' % role)
        rec['manifest_source'] = {k: cmd[k] for k in ('project_id', 'source_machine_id', 'source_generation',
                                                       'source_node_id', 'snapshot_id', 'stop_operation_id')}
        rec['manifest'] = {'consistency': m['consistency'], 'durability': m['durability'], 'sha256': s.get('manifest_sha256'),
                           'root_sha256': m['root']['sha256'], 'data_sha256': m['data']['sha256']}
        rec['clean_shutdown_proof'] = 'snapshot admitted: unforced guest_shutdown_observed with both filesystems (snapshot.go snapshotStopped)'

        self.stage('fork')
        fork = self.cli('snapshot-restore', ['--snapshot', snap['id'], '--request', self.request('fork')]).get('machine') or {}
        require(HEX.fullmatch(fork.get('id', '')) and fork['id'] != o.machine, 'fork admission malformed')
        rec['fork_machine'] = fork['id']
        require(fork.get('project_id') == o.project and fork.get('node_id') == node, 'fork placement differs')
        running = self.wait_machine(fork['id'], 'running')
        require(running.get('project_id') == o.project and running.get('node_id') == node, 'running fork placement differs')

        self.stage('readback')
        out = self.execute(fork['id'], READ, 'readback')
        got, rec['fork_devices'], rest = parse_hashes(out, self.dirs)
        require(len(rest) == len(self.dirs) + 1 and BOOT.fullmatch(rest[-1]), 'fork readback output malformed')
        markers = rest[:-1]
        comparison = [{'path': p, 'expected': expected[p], 'fork': got[p], 'equal': expected[p] == got[p]} for p in sorted(expected)]
        comparison += [{'path': '%s/marker (text)' % d, 'expected': want_marker, 'fork': hashlib.sha256((t + '\n').encode()).hexdigest(),
                        'equal': t == marker} for d, t in zip(self.dirs, markers)]
        rec['comparison'], rec['fork_guest_boot_id'] = comparison, rest[-1]
        rec['fork_boot_differs'] = rest[-1] != rec['source_guest_boot_id']

        self.stage('source_after')
        after = self.machine(o.machine)
        rec['source_after'] = {'observed_state': (after or {}).get('observed_state'), 'generation': (after or {}).get('generation')}
        rec['source_after']['same_identity'] = same_source(after)
        equal = (all(c['equal'] for c in comparison) and rec['fork_boot_differs'] and
                 rec['source_after']['observed_state'] == 'stopped' and rec['source_after']['same_identity'])
        rec['verdict'] = 'readback_equal' if equal else 'readback_DIFFERS'
        rec['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        self.stage('complete')
        return 0 if equal else 3


def main(argv):
    try:
        o = parse(argv)
    except (Refused, OSError) as e:
        print(json.dumps({'verdict': 'refused', 'refused': str(e) if isinstance(e, Refused) else type(e).__name__}))
        return 2
    d = Driver(o)
    try:
        code = d.run()
    except Refused as e:
        d.receipt.update(verdict='refused', refused=str(e))
        code = 2
    except (Failed, OSError, ValueError) as e:
        d.receipt.update(verdict='step_FAILED', failed=str(e) if isinstance(e, Failed) else type(e).__name__)
        code = 4
    save(d.path, d.receipt)
    print(json.dumps({k: d.receipt.get(k) for k in ('verdict', 'stage', 'snapshot', 'fork_machine', 'refused', 'failed')}, sort_keys=True))
    return code


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

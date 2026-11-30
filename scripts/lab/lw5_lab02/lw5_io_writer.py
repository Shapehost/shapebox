#!/usr/bin/env python3
"""LW5 G1 exec adapter: the reviewed two-disk I/O writer through `vmctl user exec`.

docs/runbooks/checkpoint-fault-gates.md K5 and K6 run under the sustained
writer of scripts/lab/checkpoint_io_reliability_fixture.py. This adapter sends
that fixture's own texts to an installed host's guest through the pinned
`vmctl user exec`; it never holds a copy of them:
  - start      the fixture's transient-unit start command, taken from the
               fixture itself (reviewed_start_argv below drives the fixture's
               first-cycle code with a recording executor and keeps the exact
               argv it sends), after read-only checks, then two probes 1 s apart
               and the fixture's `continuity` between them;
  - probe      the fixture's PROBE_SCRIPT, checked by the fixture's
               `observation` (the acknowledged prefix of both logs against
               `expected_digest`);
  - continuity the fixture's `continuity` between two recorded probes (no call);
  - stop       `systemctl stop agents-cloud-checkpoint-io` in the guest (the
               runbook's teardown), nothing else.

Run on the Mac (Python 3.9+, standard library only):
  env <values below> /usr/bin/python3 -I scripts/lab/lw5_lab02/lw5_io_writer.py

Values (environment, all validated before anything runs; an unknown LW5_ name
is refused):
  LW5_RUN=lw5-<YYYYMMDD>-<1..12 [a-z0-9]>  the window's run ID
  LW5_ACTION=start|probe|continuity|stop
  LW5_PROJECT, LW5_MACHINE=<32 hex>        the fixture machine
  LW5_GUEST_BOOT_ID=<lowercase UUID>       the guest boot the writer runs in
  LAB_CONFIRM=--lab-confirm=<ACTION>:<MACHINE>:<RUN>
  LW5_EVIDENCE=<absolute dir>              an existing owner-only (0700) directory
  LW5_LABEL=<[a-z0-9][a-z0-9-]{0,31}>      probe only: the record's name
  LW5_BEFORE, LW5_AFTER=<label>            continuity only: two recorded probes
  start, probe and stop also need:
  LW5_VMCTL=<absolute path>, LW5_VMCTL_SHA256=<64 hex>   the pinned CLI binary
  LW5_ORIGIN=https://<host>[:port], LW5_STATE_DIR=<absolute dir>
  LW5_CA_FILE=<absolute file>              optional, passed as --ca-file

It records every step under <LW5_EVIDENCE>/io-writer/<MACHINE>/ with O_EXCL,
so no step repeats: start.json, probe-<LABEL>.json,
continuity-<BEFORE>--<AFTER>.json, stop.json (and <step>.intent.json before
the one guest-changing call of start and stop). Each record holds the exact
exec JSON sent, its SHA-256, the vmctl exit and the exec status.
Output: one JSON line. Exit 0: done and verified; 2: refused (nothing sent
that changes the guest); 4: a stop condition (a guest boot that changed, a
probe digest mismatch, a failed continuity, a failed call after the intent).
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
if str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))
import checkpoint_io_reliability_fixture as fixture  # noqa: E402  the reviewed texts

ACTIONS = ('start', 'probe', 'continuity', 'stop')
HEX32 = re.compile(r'[0-9a-f]{32}')
HEX64 = re.compile(r'[0-9a-f]{64}')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
RUN = re.compile(r'lw5-20[0-9]{6}-[a-z0-9]{1,12}')
LABEL = re.compile(r'[a-z0-9][a-z0-9-]{0,31}')
ORIGIN = re.compile(r'https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?')
COMMON = ('LW5_RUN', 'LW5_ACTION', 'LW5_PROJECT', 'LW5_MACHINE', 'LW5_GUEST_BOOT_ID', 'LW5_EVIDENCE')
CALLING = ('LW5_VMCTL', 'LW5_VMCTL_SHA256', 'LW5_ORIGIN', 'LW5_STATE_DIR')
EXTRA = {'start': (), 'probe': ('LW5_LABEL',), 'continuity': ('LW5_BEFORE', 'LW5_AFTER'), 'stop': ()}
UNIT = 'agents-cloud-checkpoint-io'
STOP_ARGV = ['/bin/systemctl', 'stop', UNIT]
BOOT_ARGV = ['/bin/cat', '/proc/sys/kernel/random/boot_id']
STAT_ARGV = ['/usr/bin/stat', '-c', '%d', '/var/lib', '/data']
ABSENT_ARGV = ['/bin/sh', '-c', 'if test -e /run/agents-cloud-io.pid || test -e /run/agents-cloud-io.sh; then echo present; else echo absent; fi']
EXEC_TIMEOUT_MS, MAX_OUTPUT = 30000, 16384
CALL_TIMEOUT_S = 150


class Refused(Exception):
    pass


class Stop(Exception):
    pass


class _Recorded(Exception):
    pass


def reviewed_start_argv():
    """The exact argv the fixture sends to start the writer, from the fixture's own code.

    CheckpointIOCycles.suspend(cycle 0) sends a stat, then the start command,
    then its first probe. A recording executor answers the stat with two
    distinct devices, keeps the second argv and stops the fixture at the probe.
    """
    sent = []

    def execute(argv):
        sent.append(list(argv))
        if len(sent) == 1:
            return '2049\n2065\n'
        if len(sent) == 2:
            return ''
        raise _Recorded()

    cycles = fixture.CheckpointIOCycles(cycles=1, execute=execute, progress={})
    try:
        cycles.suspend(0, None, None)
    except _Recorded:
        pass
    if len(sent) != 3 or sent[0] != STAT_ARGV or sent[2] != ['/bin/sh', '-c', fixture.PROBE_SCRIPT]:
        raise AssertionError('the fixture no longer sends stat, start, probe in that order')
    start = sent[1]
    if start[:2] != ['/bin/sh', '-c'] or fixture.WRITER_SCRIPT not in start[2] or '--unit=' + UNIT + ' ' not in start[2]:
        raise AssertionError('the fixture start command changed shape')
    return start


def exec_input(argv):
    return {'argv': list(argv), 'env': ['PATH=/usr/sbin:/usr/bin:/sbin:/bin'], 'cwd': '/', 'timeout_ms': EXEC_TIMEOUT_MS,
            'max_output_bytes': MAX_OUTPUT}


def values(env):
    action = env.get('LW5_ACTION', '')
    if action not in ACTIONS:
        raise Refused('LW5_ACTION must be start, probe, continuity or stop')
    allowed = set(COMMON) | set(EXTRA[action]) | (set(CALLING) | {'LW5_CA_FILE'} if action != 'continuity' else set())
    unknown = sorted(k for k in env if k.startswith('LW5_') and k not in allowed)
    if unknown:
        raise Refused('unknown or misplaced values for %s: %s' % (action, ','.join(unknown)[:200]))
    v = {k: env.get(k, '') for k in allowed}
    if not RUN.fullmatch(v['LW5_RUN']):
        raise Refused('LW5_RUN must be lw5-<YYYYMMDD>-<1..12 [a-z0-9]>')
    for k in ('LW5_PROJECT', 'LW5_MACHINE'):
        if not HEX32.fullmatch(v[k]):
            raise Refused('%s must be 32 lowercase hex' % k)
    if not UUID.fullmatch(v['LW5_GUEST_BOOT_ID']):
        raise Refused('LW5_GUEST_BOOT_ID must be the lowercase guest boot UUID')
    if env.get('LAB_CONFIRM', '') != '--lab-confirm=%s:%s:%s' % (action, v['LW5_MACHINE'], v['LW5_RUN']):
        raise Refused('LAB_CONFIRM must be exactly --lab-confirm=<ACTION>:<MACHINE>:<RUN>')
    for k in EXTRA[action]:
        if not LABEL.fullmatch(v[k]):
            raise Refused('%s must match [a-z0-9][a-z0-9-]{0,31}' % k)
    if action == 'continuity' and v['LW5_BEFORE'] == v['LW5_AFTER']:
        raise Refused('LW5_BEFORE and LW5_AFTER must differ')
    ev = v['LW5_EVIDENCE']
    if not os.path.isabs(ev) or os.path.normpath(ev) != ev:
        raise Refused('LW5_EVIDENCE must be a normalized absolute path')
    try:
        st = os.lstat(ev)
    except OSError:
        raise Refused('LW5_EVIDENCE must exist')
    if not (os.path.isdir(ev) and not os.path.islink(ev)) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Refused('LW5_EVIDENCE must be a directory owned by this user with mode 0700')
    if action != 'continuity':
        for k in ('LW5_VMCTL', 'LW5_STATE_DIR'):
            if not os.path.isabs(v[k]) or os.path.normpath(v[k]) != v[k]:
                raise Refused('%s must be a normalized absolute path' % k)
        if v['LW5_CA_FILE'] and (not os.path.isabs(v['LW5_CA_FILE']) or not os.path.isfile(v['LW5_CA_FILE'])):
            raise Refused('LW5_CA_FILE must be an absolute path to a file')
        if not HEX64.fullmatch(v['LW5_VMCTL_SHA256']):
            raise Refused('LW5_VMCTL_SHA256 must be 64 lowercase hex')
        if not ORIGIN.fullmatch(v['LW5_ORIGIN']):
            raise Refused('LW5_ORIGIN must be https://<host>[:port]')
        try:
            with open(v['LW5_VMCTL'], 'rb') as f:
                digest = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            raise Refused('LW5_VMCTL is unreadable')
        if digest != v['LW5_VMCTL_SHA256']:
            raise Refused('LW5_VMCTL does not match LW5_VMCTL_SHA256')
        if not os.access(v['LW5_VMCTL'], os.X_OK):
            raise Refused('LW5_VMCTL is not executable')
    v['action'] = action
    return v


class Adapter:
    def __init__(self, v, doc):
        self.v, self.doc, self.calls = v, doc, 0
        self.dir = Path(v['LW5_EVIDENCE']) / 'io-writer' / v['LW5_MACHINE']

    def record(self, name, content):
        """Create <dir>/<name> exactly once (O_EXCL); False if it exists."""
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(str(self.dir / name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            return False
        try:
            os.write(fd, (json.dumps(content, sort_keys=True) + '\n').encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        return True

    def exists(self, name):
        return os.path.lexists(str(self.dir / name))

    def load(self, name):
        with open(str(self.dir / name)) as f:
            return json.load(f)

    def exec(self, argv, purpose):
        """One `vmctl user exec` of argv; returns the guest stdout text, or raises Stop."""
        v = self.v
        self.calls += 1
        body = json.dumps(exec_input(argv), sort_keys=True, separators=(',', ':'))
        # vmctl binds a request name to its machine and input and replays the
        # first result for the same name, so every step's name is unique: the
        # machine, and the probe's label (a probe record is O_EXCL per label).
        step = 'probe-' + v['LW5_LABEL'] if v['action'] == 'probe' else v['action']
        request = '%s-%s-%s-%s-%d' % (v['LW5_RUN'], v['LW5_MACHINE'], step, purpose, self.calls)
        cmd = [v['LW5_VMCTL'], 'user', 'exec', '--command-stdin', '--origin', v['LW5_ORIGIN'], '--state-dir', v['LW5_STATE_DIR'],
               '--project', v['LW5_PROJECT'], '--machine', v['LW5_MACHINE'], '--request', request, '--timeout', '2m']
        if v['LW5_CA_FILE']:
            cmd += ['--ca-file', v['LW5_CA_FILE']]
        entry = {'purpose': purpose, 'request': request, 'exec_json': body,
                 'exec_json_sha256': hashlib.sha256(body.encode()).hexdigest(),
                 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        self.doc.setdefault('calls', []).append(entry)
        try:
            r = subprocess.run(cmd, input=body.encode(), capture_output=True, timeout=CALL_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            entry['vmctl'] = 'timeout'
            raise Stop('vmctl exec timed out (%s)' % purpose)
        entry['vmctl_exit'] = r.returncode
        if r.returncode != 0:
            entry['vmctl_stderr'] = r.stderr.decode('utf-8', 'replace')[-400:]
            raise Stop('vmctl exec failed (%s)' % purpose)
        try:
            rec = json.loads(r.stdout.decode('utf-8'))
            result = rec['result']
            out = base64.b64decode(result.get('stdout') or '', validate=True).decode('utf-8')
        except Exception:
            entry['vmctl_stdout'] = r.stdout.decode('utf-8', 'replace')[:400]
            raise Stop('vmctl exec printed no exec result (%s)' % purpose)
        entry.update(exec_id=rec.get('id'), exec_status=rec.get('status'), result_status=result.get('status'),
                     exit_code=result.get('exit_code'), truncated=result.get('truncated'), timed_out=result.get('timed_out'))
        if rec.get('status') != 'completed' or result.get('status') != 'completed' or result.get('exit_code') != 0 \
                or result.get('truncated') or result.get('timed_out'):
            entry['stdout_tail'] = out[-400:]
            raise Stop('guest command did not complete with exit 0 (%s)' % purpose)
        return out

    def probe(self):
        start = time.time()
        out = self.exec(['/bin/sh', '-c', fixture.PROBE_SCRIPT], 'probe')
        end = time.time()
        try:
            o = fixture.observation(out)
        except RuntimeError as e:
            self.doc['probe_output'] = out.strip().splitlines()[:7]
            raise Stop('probe FAILED: %s' % e)
        o.update(host_before=start, host_after=end, clock_in_bracket=start - 3 <= o['unix_time'] <= end + 3)
        if o['boot_id'] != self.v['LW5_GUEST_BOOT_ID']:
            self.doc['observation'] = o
            raise Stop('the guest boot ID changed (cold boot): %s' % o['boot_id'])
        return o


def run(env):
    doc = {'payload': 'lw5-io-writer', 'version': 1, 'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    try:
        v = values(env)
    except Refused as e:
        doc.update(verdict='refused', refused=str(e), exit=2)
        return doc
    doc.update(run=v['LW5_RUN'], action=v['action'], project=v['LW5_PROJECT'], machine=v['LW5_MACHINE'],
               guest_boot_id=v['LW5_GUEST_BOOT_ID'])
    a = Adapter(v, doc)
    action = v['action']
    name = {'start': 'start.json', 'probe': 'probe-%s.json' % v.get('LW5_LABEL'), 'stop': 'stop.json',
            'continuity': 'continuity-%s--%s.json' % (v.get('LW5_BEFORE'), v.get('LW5_AFTER'))}[action]
    doc['record'] = str(a.dir / name)
    if a.exists(name) or a.exists(name.replace('.json', '.intent.json')):
        doc.update(verdict='refused', refused='%s is already recorded (never repeat a step)' % name, exit=2)
        return doc
    try:
        if action == 'continuity':
            try:
                before, after = a.load('probe-%s.json' % v['LW5_BEFORE']), a.load('probe-%s.json' % v['LW5_AFTER'])
            except (OSError, ValueError):
                raise Refused('both probes must be recorded first')
            if before.get('verdict') != 'verified' or after.get('verdict') != 'verified':
                raise Refused('both probes must be verified records')
            doc['before'], doc['after'] = before['observation'], after['observation']
            try:
                fixture.continuity(doc['before'], doc['after'])
            except RuntimeError as e:
                raise Stop('continuity FAILED: %s' % e)
            doc['verdict'] = 'continuity_verified'
        elif action == 'probe':
            doc['observation'] = a.probe()
            doc['verdict'] = 'verified'
        elif action == 'stop':
            boot = a.exec(BOOT_ARGV, 'boot').strip()
            if boot != v['LW5_GUEST_BOOT_ID']:
                raise Refused('the guest boot is %s, not LW5_GUEST_BOOT_ID' % boot[:40])
            if not a.record('stop.intent.json', {'run': v['LW5_RUN'], 'machine': v['LW5_MACHINE'], 'argv': STOP_ARGV}):
                raise Refused('stop is already recorded')
            a.exec(STOP_ARGV, 'stop')
            doc['verdict'] = 'stopped'
        else:
            start_argv = reviewed_start_argv()
            doc['start_argv_sha256'] = hashlib.sha256(json.dumps(start_argv).encode()).hexdigest()
            boot = a.exec(BOOT_ARGV, 'boot').strip()
            if boot != v['LW5_GUEST_BOOT_ID']:
                raise Refused('the guest boot is %s, not LW5_GUEST_BOOT_ID' % boot[:40])
            devices = a.exec(STAT_ARGV, 'stat').strip().splitlines()
            if len(devices) != 2 or not all(d.isdigit() for d in devices) or devices[0] == devices[1]:
                raise Refused('the writer needs distinct root and data filesystems (stat: %r)' % devices[:2])
            doc['filesystem_devices'] = {'root': int(devices[0]), 'data': int(devices[1])}
            if a.exec(ABSENT_ARGV, 'absent').strip() != 'absent':
                raise Refused('a writer was already started in this guest')
            if not a.record('start.intent.json', {'run': v['LW5_RUN'], 'machine': v['LW5_MACHINE'], 'start_argv_sha256': doc['start_argv_sha256']}):
                raise Refused('start is already recorded')
            a.exec(start_argv, 'start')
            first = a.probe()
            time.sleep(1)
            second = a.probe()
            try:
                fixture.continuity(first, second)
            except RuntimeError as e:
                doc['observations'] = [first, second]
                raise Stop('the started writer is not advancing: %s' % e)
            doc['observations'] = [first, second]
            doc['observation'] = second
            doc['verdict'] = 'started'
        doc['exit'] = 0
    except Refused as e:
        doc.update(verdict='refused', refused=str(e), exit=2)
    except Stop as e:
        doc.update(verdict='STOP', stop=str(e), exit=4)
    if doc['verdict'] != 'refused':
        doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        a.record(name, doc)
    return doc


def main():
    doc = run(dict(os.environ))
    doc.setdefault('utc_end', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    return doc['exit']


if __name__ == '__main__':
    sys.exit(main())

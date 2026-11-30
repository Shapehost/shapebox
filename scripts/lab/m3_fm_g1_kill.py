#!/usr/bin/env python3
"""M3 installed fault matrix G1: guest-agent kill with the still-attached reader.

docs/runbooks/m3-installed-fault-matrix.md, case G1 (BRW-14). Run on the Mac
(Python 3.9+, standard library only) as `python3 -I m3_fm_g1_kill.py`, with
configuration in the environment only:

  RUN=lw2-<YYYYMMDD>-<1..12 [a-z0-9]>   the window's run ID
  PROJECT, MACHINE=<32 hex>              the fresh fixture machine (operator's project)
  GENERATION=<n>                         its current generation
  BOOT_ID=<lowercase UUID>               the guest's boot ID, read before the case
  AGENT_SHA256=<64 hex>                  release N's guest agent
  ORIGIN=https://127.0.0.1:<port>        the tunnel origin
  CA_FILE, STATE_DIR                     the operator's CA and CLI profile
  VMCTL, VMCTL_SHA256                    the release-N vmctl and its digest
  READER, READER_SHA256                  scripts/lab/stream-close-client built for
                                         this window, and its digest
  RECEIPT_DIR                            an existing owner-only (0700) directory
  LAB_CONFIRM=--lab-confirm=G1:<MACHINE>:<RUN>

It refuses (exit 2, nothing sent) unless every value matches its form, both
binaries match their digests and no receipt exists for RUN. Then:

1. It starts the reader (CASE=G1), which creates this run's own terminal
   (`<RUN>-g1-old`), attaches it, writes the shell's PID to a fresh
   /data/guest-crash-<32 hex>.pid probe and keeps the socket attached.
2. It asks the reader for a quiet window (no frame in flight), snapshots the
   guest agent with the fixture's SNAPSHOT script through `vmctl user exec`
   (request `<RUN>-g1-before`) and requires BOOT_ID, a live probed shell, a
   reader still running and silent, and at most KILL_BY_S (20 s) spent of
   the quiet window; otherwise it stops without the kill.
3. It sends the fixture's KILL script exactly once (request `<RUN>-g1-kill`),
   as the runbook's payload {"argv":["/bin/sh","-c",KILL,"sh",PID,STARTTIME],
   "env":[],"cwd":"/","timeout_ms":30000,"max_output_bytes":16384}, with PID
   and STARTTIME from the parsed snapshot. The answer must be `completed` or
   `unknown`; it is never retried, and any other answer is a stop (exit 4).
4. It snapshots again (read-only; `<RUN>-g1-after-<n>`, at most 20 tries)
   until a new agent process runs, and checks the fixture's expectations:
   NRestarts +1, the same boot ID and unit, the old shell gone.
5. Only then it tells the reader `killed`: the reader sends input, read and
   resize on the still-attached socket (each must answer `rejected` with
   `stale_epoch` for the old session and epoch), reattaches with a fresh
   ticket (close 4422 `session_unavailable`) and proves an explicitly created
   new terminal works.

The receipt `<RECEIPT_DIR>/g1-<RUN>.json` (0600, created exclusively, then
replaced at each stage) records every request name and exit code, both
snapshots' parsed identities, the kill answer, the checks and the reader's
observation. It never records a cookie, ticket, command output or the
scripts' text. Exit codes: 0 passed; 1 a check failed; 2 refused; 4 stop
(uncertain kill outcome, no new agent, reader protocol failure).
"""
import base64
import hashlib
import importlib.util
import json
import os
import queue
import re
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HEX32 = re.compile(r'[0-9a-f]{32}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
RUN_FORM = re.compile(r'lw2-20[0-9]{6}-[a-z0-9]{1,12}\Z')
ORIGIN_FORM = re.compile(r'https://(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})\Z')
# Timing. The reader's quiet window is 50 s; the agent restarts after 1 s.
# The kill is sent only within KILL_BY_S of the quiet acknowledgement, which
# leaves the rest of the window for its answer, the pause and the snapshots.
ARMED_S, QUIET_ACK_S, OBSERVED_S, EXIT_S, KILL_BY_S = 180, 15, 240, 30, 20
RESTART_PAUSE_S, AFTER_TRIES, AFTER_GAP_S = 2, 20, 1.5


class Refused(Exception):
    pass


class Stop(Exception):
    pass


def fixture():
    """The reviewed crash fixture, loaded by path (python3 -I adds no script directory)."""
    spec = importlib.util.spec_from_file_location('guest_agent_crash_fixture', str(HERE / 'guest_agent_crash_fixture.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_env(env):
    """Validate the environment; a refusal names the variable, never its value."""
    c = {k: env.get(k, '') for k in ('RUN', 'PROJECT', 'MACHINE', 'GENERATION', 'BOOT_ID', 'AGENT_SHA256', 'ORIGIN', 'CA_FILE', 'STATE_DIR',
                                     'VMCTL', 'VMCTL_SHA256', 'READER', 'READER_SHA256', 'RECEIPT_DIR', 'LAB_CONFIRM')}

    def need(ok, name, form):
        if not ok:
            raise Refused('%s must be %s' % (name, form))
    need(RUN_FORM.match(c['RUN']), 'RUN', 'lw2-<YYYYMMDD>-<1..12 [a-z0-9]>')
    need(HEX32.match(c['PROJECT']), 'PROJECT', '32 lowercase hex')
    need(HEX32.match(c['MACHINE']), 'MACHINE', '32 lowercase hex')
    need(re.fullmatch(r'[1-9][0-9]{0,17}', c['GENERATION']), 'GENERATION', 'the machine generation, a positive decimal')
    need(UUID.match(c['BOOT_ID']), 'BOOT_ID', "the guest's lowercase boot UUID")
    need(DIGEST.match(c['AGENT_SHA256']), 'AGENT_SHA256', '64 lowercase hex')
    m = ORIGIN_FORM.match(c['ORIGIN'])
    need(m and int(m.group(2)) <= 65535, 'ORIGIN', 'https://127.0.0.1:<port> or https://[::1]:<port>')
    for name in ('CA_FILE', 'STATE_DIR', 'VMCTL', 'READER', 'RECEIPT_DIR'):
        p = c[name]
        need(p.startswith('/') and os.path.normpath(p) == p and '\n' not in p and ',' not in p, name, 'an absolute clean path')
    for name in ('VMCTL_SHA256', 'READER_SHA256'):
        need(DIGEST.match(c[name]), name, '64 lowercase hex')
    need(c['LAB_CONFIRM'] == '--lab-confirm=G1:%s:%s' % (c['MACHINE'], c['RUN']), 'LAB_CONFIRM', 'exactly --lab-confirm=G1:<MACHINE>:<RUN>')
    return c


def binary(path, expected, name):
    p = Path(path)
    try:
        s = p.lstat()
    except OSError:
        raise Refused('%s must be an existing executable' % name)
    if not stat.S_ISREG(s.st_mode) or s.st_uid not in (0, os.geteuid()) or s.st_mode & 0o022 or not s.st_mode & 0o111 or p.resolve() != p:
        raise Refused('%s must be a regular executable, not writable by others' % name)
    if hashlib.sha256(p.read_bytes()).hexdigest() != expected:
        raise Refused('%s does not match %s_SHA256' % (name, name))


def receipt_dir(path):
    try:
        s = os.lstat(path)
    except OSError:
        raise Refused('RECEIPT_DIR must be an existing owner-only directory')
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o700:
        raise Refused('RECEIPT_DIR must be an existing owner-only directory')


class Receipt:
    """Created exclusively once; each update replaces it atomically."""

    def __init__(self, directory, name, value):
        self.path = Path(directory) / name
        fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        self.value = value
        self.save()

    def save(self):
        data = (json.dumps(self.value, indent=2, sort_keys=True) + '\n').encode()
        tmp = self.path.with_name('.' + self.path.name + '-' + secrets.token_hex(8))
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(str(tmp), str(self.path))
        finally:
            if tmp.exists():
                tmp.unlink()


def process(argv, payload, timeout):
    """Run one bounded command; output is kept in memory only."""
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, env={'PATH': '/usr/bin:/bin'})
    try:
        out, _ = child.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        child.communicate()
        return None, b''
    return child.returncode, out[:2 * 1024 * 1024]


class Reader:
    """The stream close client in CASE=G1, driven over its stdin and stdout."""

    def __init__(self, c):
        env = {k: c[k] for k in ('RUN', 'ORIGIN', 'CA_FILE', 'STATE_DIR', 'PROJECT', 'MACHINE', 'GENERATION', 'RECEIPT_DIR', 'LAB_CONFIRM')}
        env['CASE'] = 'G1'
        self.child = subprocess.Popen([c['READER']], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True, env=env)
        self.lines = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for raw in iter(lambda: self.child.stdout.readline(65537), b''):
            if len(raw) > 65536:
                break
            try:
                self.lines.put(json.loads(raw))
            except ValueError:
                self.lines.put({'stage': 'malformed'})
        self.lines.put(None)

    def next(self, timeout):
        try:
            return self.lines.get(timeout=timeout)
        except queue.Empty:
            return None

    def alive(self):
        """Still running and silent since the quiet acknowledgement: any later
        line (a failure or an observation) means the reader is no longer holding
        the old socket quietly."""
        return self.child.poll() is None and self.lines.empty()

    def send(self, word):
        try:
            self.child.stdin.write(word.encode() + b'\n')
            self.child.stdin.flush()
        except OSError:
            pass

    def finish(self):
        try:
            self.child.stdin.close()
        except OSError:
            pass
        try:
            return self.child.wait(timeout=EXIT_S)
        except subprocess.TimeoutExpired:
            os.killpg(self.child.pid, signal.SIGKILL)
            self.child.wait()
            return None
        finally:
            self.child.stdout.close()


def summary(s):
    """The parsed identity of one snapshot; never the raw output."""
    return {'pid': s['pid'], 'starttime': s['identity'][1], 'restarts': s['restarts'], 'boot': s['boot'], 'unit_hash': s['unit_hash'],
            'shell_pid': s['shell_pid'], 'shell_alive': s['shell_identity'] is not None}


class G1:
    def __init__(self, c, fx, sleep=time.sleep):
        self.c, self.fx, self.sleep = c, fx, sleep
        self.receipt = None

    def record(self, **values):
        self.receipt.value.update(values)
        self.receipt.save()

    def guest(self, argv, request, step):
        """One `vmctl user exec` in the runbook's payload shape. Returns (exit code, record)."""
        c = self.c
        payload = json.dumps({'argv': argv, 'env': [], 'cwd': '/', 'timeout_ms': 30000, 'max_output_bytes': 16384}).encode()
        cmd = [c['VMCTL'], 'user', 'exec', '--origin', c['ORIGIN'], '--ca-file', c['CA_FILE'], '--state-dir', c['STATE_DIR'], '--timeout', '90s',
               '--project', c['PROJECT'], '--machine', c['MACHINE'], '--request', request, '--command-stdin', '--wait=true', '--interval', '1s']
        code, out = process(cmd, payload, 100)
        rec = None
        if code == 0:
            try:
                rec = json.loads(out)
            except ValueError:
                rec = None
        status = rec.get('status') if isinstance(rec, dict) else None
        self.receipt.value['steps'].append({'step': step, 'request': request, 'exit_code': code, 'status': status})
        self.receipt.save()
        return code, rec if isinstance(rec, dict) else None

    def snapshot(self, probe, request, step):
        code, rec = self.guest(['/bin/sh', '-c', self.fx.SNAPSHOT, 'sh', probe, self.c['AGENT_SHA256']], request, step)
        r = (rec or {}).get('result') or {}
        if code != 0 or rec is None or rec.get('status') != 'completed' or r.get('exit_code') != 0 or r.get('timed_out') is not False or r.get('truncated') is not False:
            return None
        try:
            return self.fx.parse_snapshot(base64.b64decode(r.get('stdout', ''), validate=True).decode())
        except (ValueError, RuntimeError, KeyError, IndexError):
            return None

    def run(self, reader):
        c, fx, run = self.c, self.fx, self.c['RUN']
        armed = reader.next(ARMED_S)
        if not (isinstance(armed, dict) and armed.get('stage') == 'armed' and HEX32.match(str(armed.get('terminal_id'))) and HEX32.match(str(armed.get('agent_epoch')))
                and isinstance(armed.get('probe_path'), str) and fx.PROBE.fullmatch(armed['probe_path']) and armed.get('generation') == int(c['GENERATION'])):
            self.record(reader_failure=(armed or {}).get('error') if isinstance(armed, dict) else 'no_armed_line')
            raise Stop('reader not armed')
        probe = armed['probe_path']
        self.record(stage='armed', old_terminal_id=armed['terminal_id'], old_agent_epoch=armed['agent_epoch'])
        reader.send('quiet')
        ack = reader.next(QUIET_ACK_S)
        if not (isinstance(ack, dict) and ack.get('stage') == 'quiet'):
            raise Stop('reader quiet window not acknowledged')
        kill_by = time.monotonic() + KILL_BY_S
        before = self.snapshot(probe, run + '-g1-before', 'snapshot_before')
        if before is None:
            raise Stop('snapshot before the kill failed')
        self.record(stage='before', before=summary(before))
        if before['boot'] != c['BOOT_ID']:
            raise Stop('guest boot differs from BOOT_ID')
        if before['shell_identity'] is None:
            raise Stop('probed shell already absent')
        # The reader's socket is the case's observer: never kill without it.
        if time.monotonic() > kill_by:
            raise Stop('quiet window spent before the kill; kill not sent')
        if not reader.alive():
            raise Stop('reader not holding the old terminal; kill not sent')
        # The one injection. It loses its own transport by design: never retried.
        argv = ['/bin/sh', '-c', fx.KILL, 'sh', str(before['pid']), str(before['identity'][1])]
        self.record(stage='kill_sent', kill={'request': run + '-g1-kill', 'sent': True, 'retried': False})
        code, rec = self.guest(argv, run + '-g1-kill', 'kill')
        status = rec.get('status') if rec else None
        self.receipt.value['kill'].update(exit_code=code, status=status)
        self.record(stage='kill_answered')
        if status not in ('completed', 'unknown'):
            raise Stop('kill outcome unexpected; not retried')
        self.sleep(RESTART_PAUSE_S)
        after = None
        for n in range(1, AFTER_TRIES + 1):
            after = self.snapshot(probe, '%s-g1-after-%d' % (run, n), 'snapshot_after')
            if after is not None and after['pid'] != before['pid']:
                break
            after = None
            self.sleep(AFTER_GAP_S)
        if after is None:
            raise Stop('no new guest agent observed')
        checks = {
            'new_agent_process': after['pid'] != before['pid'] and after['identity'] != before['identity'],
            'restarts_plus_one': after['restarts'] == before['restarts'] + 1,
            'same_boot': after['boot'] == before['boot'] == c['BOOT_ID'],
            'same_unit': after['unit_hash'] == before['unit_hash'],
            'old_shell_gone': after['shell_pid'] == before['shell_pid'] and after['shell_identity'] != before['shell_identity'],
        }
        self.record(stage='after', after=summary(after), guest_checks=checks)
        reader.send('killed')
        observed = None
        deadline = time.monotonic() + OBSERVED_S
        while time.monotonic() < deadline:
            line = reader.next(max(0.1, deadline - time.monotonic()))
            if line is None or (isinstance(line, dict) and line.get('stage') == 'observed'):
                observed = line
                break
        if not isinstance(observed, dict):
            raise Stop('reader observation missing')
        observed = {k: v for k, v in observed.items() if k in ('passed', 'error', 'old', 'still_attached', 'reattach_ticket_statuses', 'reattach_close', 'reattach_error', 'new', 'new_error', 'finished_at')}
        self.record(stage='observed', reader=observed)
        return all(checks.values()) and observed.get('passed') is True


def main(env=None, sleep=time.sleep):
    env = os.environ if env is None else env
    try:
        c = load_env(env)
        receipt_dir(c['RECEIPT_DIR'])
        if (Path(c['RECEIPT_DIR']) / ('g1-%s.json' % c['RUN'])).exists():
            raise Refused('a receipt for this RUN exists')
        binary(c['VMCTL'], c['VMCTL_SHA256'], 'VMCTL')
        binary(c['READER'], c['READER_SHA256'], 'READER')
        fx = fixture()
    except Refused as e:
        print('refused: %s' % e)
        return 2
    g = G1(c, fx, sleep)
    g.receipt = Receipt(c['RECEIPT_DIR'], 'g1-%s.json' % c['RUN'], {
        'case': 'G1', 'run': c['RUN'], 'project_id': c['PROJECT'], 'machine_id': c['MACHINE'], 'generation': int(c['GENERATION']),
        'boot_id': c['BOOT_ID'], 'agent_sha256': c['AGENT_SHA256'], 'vmctl_sha256': c['VMCTL_SHA256'], 'reader_sha256': c['READER_SHA256'],
        'fixture_sha256': hashlib.sha256((HERE / 'guest_agent_crash_fixture.py').read_bytes()).hexdigest(),
        'stage': 'started', 'steps': [], 'kill': {'sent': False}, 'passed': False})
    reader = Reader(c)
    code = 1
    try:
        passed = g.run(reader)
        code = 0 if passed else 1
    except Stop as e:
        g.receipt.value['stop'] = str(e)
        reader.send('abort')
        code = 4
    finally:
        g.receipt.value['reader_exit_code'] = reader.finish()
        g.receipt.value['passed'] = code == 0
        g.receipt.value['finished_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        g.receipt.save()
    print(json.dumps({'case': 'G1', 'run': c['RUN'], 'passed': code == 0, 'stage': g.receipt.value.get('stage'), 'stop': g.receipt.value.get('stop'), 'receipt': str(g.receipt.path)}))
    return code


if __name__ == '__main__':
    sys.exit(main())

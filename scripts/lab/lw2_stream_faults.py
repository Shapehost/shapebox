#!/usr/bin/env python3
"""Drivers for the installed M3 fault matrix cases B1, L3, U1 and J2 (LW2).

docs/runbooks/m3-installed-fault-matrix.md defines the cases; this file is the
committed, pinned driver each row names. It runs on the Mac, through the
owned SSH tunnel, as the operator. It never runs a command on lab02 itself.

  B1  kill the Chromium browser process the M3 executor drives, once, while
      its desktop stream is open (stage desktop_renewal), then probe desktop
      attaches until one is admitted (4409 attachment_busy before that).
  L3  PTY lost response: send one marker input, SIGKILL the client before it
      reads the reply, reattach and send the same frame once; one side effect.
  U1  deterministic PTY UNKNOWN: a raw tty with no reader blocks the guest's
      write; the answer is UNKNOWN, final, and the shell is not replaced.
  J2  file-stream journal: stage a PUT to "prepared", write one malformed
      record (a truncated commit.json) in the guest's journal through guest
      exec, then Commit once: a typed refusal, no file is published, the
      record is quarantined with evidence (BRW-80), Release answers released
      and a new PUT on the same machine commits.

Every input is an environment variable, validated before anything runs. A
refusal prints "refused: <reason>" and exits 2 having done nothing. The run is
one-shot: <EVIDENCE>/<CASE>-<RUN>.started is created with O_EXCL before the
first network call, and the receipt <EVIDENCE>/<CASE>-<RUN>.json is written
with O_EXCL at the end, whatever happened. Never rerun a case; record and stop.

Exit codes: 0 pass; 1 the observation differs from the expected row (a stop
condition); 2 refused, nothing done; 3 not run (a precondition failed after
reservation, nothing injected); 4 error after or during the injection (the
outcome is uncertain: record it, never retry).

Secrets: the driver never reads the CLI state directory's files; the Go client
(scripts/lab/lw2-stream-fault-client) reads the session and keeps cookies,
CSRF tokens, tickets and terminal bytes in memory. Every line the client and
vmctl print is reduced to an allow-list of keys and safe scalar values before
it is kept. vmctl's standard error is never kept.

Python 3.9, standard library only; run with `python3 -I`.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

CASES = ('B1', 'L3', 'U1', 'J2')
HEX32 = r'[0-9a-f]{32}'
UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
RUN = r'[a-z0-9][a-z0-9-]{7,62}'
COMMON = {
    'CASE': r'B1|L3|U1|J2',
    'RUN': RUN,
    'LAB_CONFIRM': r'--lab-confirm=[A-Za-z0-9:-]{1,200}',
    'ORIGIN': r'https://127\.0\.0\.1:[1-9][0-9]{1,4}',
    'CA_FILE': r'/[A-Za-z0-9._/-]{1,240}',
    'STATE_DIR': r'/[A-Za-z0-9._/-]{1,240}',
    'PROJECT': HEX32,
    'MACHINE': HEX32,
    'CLIENT': r'/[A-Za-z0-9._/-]{1,240}',
    'CLIENT_SHA256': r'[0-9a-f]{64}',
    'EVIDENCE': r'/[A-Za-z0-9._/-]{1,240}',
}
GUEST = {'GUEST_BOOT_ID': UUID, 'VMCTL': r'/[A-Za-z0-9._/-]{1,240}', 'VMCTL_SHA256': r'[0-9a-f]{64}'}
BROWSER = {'DOCKER': r'/[A-Za-z0-9._/-]{1,240}', 'CONTAINER': r'ac-m3-executor-[0-9a-f]{32}',
           'WORK_DIR': r'/[A-Za-z0-9._/-]{1,240}', 'PHASE': r'initial|cold_restart'}  # persistent_workflow_browser.mjs:22
SPECIFIC = {'B1': BROWSER, 'L3': GUEST, 'U1': GUEST, 'J2': GUEST}

# B1 timing. The probe window covers the gateway's 60 s idle bound plus the
# 30 s attachment lease with margin; the interval keeps at most two refused
# desktop tickets live (30 s each).
B1_STAGE = 'desktop_renewal'
B1_STAGE_WAIT_S = 1800
B1_PROBE_DEADLINE = '180s'
B1_PROBE_INTERVAL = '16s'
L3_HOLD_S = 3.0

SAFE = re.compile(r'[A-Za-z0-9_.:/+=-]{0,128}')
STAGE_KEYS = {
    'stage', 'last_stage', 'error', 'terminal_id', 'agent_epoch', 'sequence', 'marker', 'next_sequence',
    'executed_before_replay', 'busy_retries', 'outcome', 'error_code', 'replay_next_sequence', 'marker_count',
    'terminal_status', 'close', 'frames_accepted', 'status', 'same_session', 'same_epoch', 'sequence_consumed',
    'desktop_id', 'n', 'at', 'after_start_ms', 'close_code', 'close_reason', 'http_status', 'attached', 'attempts',
    'probe_session_revoked', 'transfer_id', 'phase', 'size', 'content_sha256', 'guest_state', 'refused', 'code',
    'receipt_state',
}

# Fixed guest-exec job bodies (run as guest UID 0, internal/guestexec/command.go:25).
BOOT_ARGV = ['/bin/cat', '/proc/sys/kernel/random/boot_id']

# J2 writer: refuses unless the transfer's journal holds exactly a prepared PUT
# and the target is absent, and is the machine's only transfer, then creates
# commit.json once (noclobber) as a private root file whose body is a truncated
# JSON object. The engine classifies it as provably incomplete
# (internal/guestfilestream/recovery_linux.go, tornPrefix), writes evidence,
# moves it to the quarantine and refuses to advance the transfer (Commit is a
# typed refusal); Release still frees it and the machine takes new transfers
# (BRW-80). J2 runs on its own fixture machine, deleted afterwards.
J2_WRITE = r'''set -eu
umask 077
case "$1" in *[!0-9a-f]*) echo 'refused: transfer'; exit 2;; esac
[ "${#1}" -eq 32 ] || { echo 'refused: transfer'; exit 2; }
case "$2" in lw2-j2-*) ;; *) echo 'refused: name'; exit 2;; esac
case "$2" in *[!a-z0-9-]*) echo 'refused: name'; exit 2;; esac
[ "$(id -u)" = 0 ] || { echo 'refused: uid'; exit 2; }
D=/data/.agents-cloud-file-stream/$1
W=/data/workspace/$2
[ -d "$D" ] && [ ! -L "$D" ] || { echo 'refused: journal directory'; exit 2; }
[ "$(stat -c '%u %a' "$D")" = '0 700' ] || { echo 'refused: journal mode'; exit 2; }
[ "$(ls -A /data/.agents-cloud-file-stream | wc -l)" = 1 ] || { echo 'refused: other transfers'; exit 2; }
names=$(cd "$D" && ls -A | LC_ALL=C sort | tr '\n' ' ')
[ "$names" = 'allocated.json intent.json payload prepared.json ' ] || { echo 'refused: journal state'; exit 2; }
[ ! -e "$W" ] && [ ! -L "$W" ] || { echo 'refused: target exists'; exit 2; }
set -C
printf '%s' '{"command":' > "$D/commit.json"
sync "$D/commit.json" "$D"
echo 'written=commit.json'
'''
# J2 observer: read-only; names, sizes, modes and owners, never contents.
J2_OBSERVE = r'''set -eu
case "$1" in *[!0-9a-f]*) echo 'refused: transfer'; exit 2;; esac
[ "${#1}" -eq 32 ] || { echo 'refused: transfer'; exit 2; }
case "$2" in lw2-j2-*) ;; *) echo 'refused: name'; exit 2;; esac
case "$2" in *[!a-z0-9-]*) echo 'refused: name'; exit 2;; esac
D=/data/.agents-cloud-file-stream/$1
Q=/data/.agents-cloud-file-stream-quarantine/$1
if [ -e /data/workspace/$2 ] || [ -L /data/workspace/$2 ]; then echo 'target=present'; else echo 'target=absent'; fi
echo "names=$(cd "$D" && ls -A | LC_ALL=C sort | tr '\n' ' ')"
if [ -d "$Q" ] && [ ! -L "$Q" ]; then echo "quarantine=$(cd "$Q" && ls -A | LC_ALL=C sort | tr '\n' ' ')"; else echo 'quarantine='; fi
cd "$D" && for f in *; do echo "entry=$(stat -c '%n:%s:%a:%u:%h' -- "$f")"; done
'''
J2_NAMES_BEFORE = 'allocated.json intent.json payload prepared.json '
J2_NAMES_AFTER = 'allocated.json commit.json intent.json payload prepared.json '
J2_NAMES_RELEASED = 'allocated.json intent.json prepared.json release.json released.json '
J2_NAMES_RECOVERED = 'allocated.json commit.json committed.json intent.json prepared.json '
# The quarantine of the first transfer after Commit: the moved record and its
# evidence, named torn_record.commit.json.<first 16 hex of its SHA-256>.
J2_QUARANTINE = r'torn_record\.commit\.json\.([0-9a-f]{16})'

# B1 container reads. SNAP lists the Chromium browser main process(es): an
# executable named chrome, chromium or headless_shell whose command line has
# no --type= switch (renderers, GPU and utility children all carry one).
B1_SNAP = r'''for d in /proc/[0-9]*; do
p=${d#/proc/}
e=$(readlink "$d/exe" 2>/dev/null) || continue
case "${e##*/}" in chrome|chromium|headless_shell) ;; *) continue;; esac
# Chromium can rewrite argv as one space-separated process title.
args=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null) || exit 2
case " $args" in ' ') exit 2;; *' --type='*) continue;; esac
s=$(cat "$d/stat" 2>/dev/null) || continue
s=${s##*) }
set -- $s
echo "browser=$p:${20}"
done
echo 'snapshot=complete'
'''
B1_KILL = r'''p=$1; t=$2
case "$p$t" in *[!0-9]*|'') echo 'refused: identity'; exit 2;; esac
e=$(readlink "/proc/$p/exe" 2>/dev/null) || { echo 'refused: gone'; exit 2; }
case "${e##*/}" in chrome|chromium|headless_shell) ;; *) echo 'refused: not a browser'; exit 2;; esac
s=$(cat "/proc/$p/stat") ; s=${s##*) }
set -- $s
[ "${20}" = "$t" ] || { echo 'refused: start time differs'; exit 2; }
args=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null) || exit 2
case " $args" in ' '|*' --type='*) echo 'refused: not a browser main process'; exit 2;; esac
kill -9 "$p" && echo 'killed'
'''


class Refused(Exception):
    pass


class NotRun(Exception):
    pass


def now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def load(environ):
    """Validated configuration, or Refused. Nothing is touched here but stat."""
    case = environ.get('CASE', '')
    if case not in CASES:
        raise Refused('CASE')
    wanted = dict(COMMON, **SPECIFIC[case])
    for other, keys in SPECIFIC.items():
        for key in keys:
            if key not in wanted and environ.get(key) is not None:
                raise Refused(key + ' belongs to another case')
    c = {}
    for key, pattern in wanted.items():
        value = environ.get(key)
        if value is None or re.fullmatch(pattern, value) is None:
            raise Refused(key)
        c[key] = value
    for key in ('CA_FILE', 'STATE_DIR', 'CLIENT', 'EVIDENCE', 'VMCTL', 'DOCKER', 'WORK_DIR'):
        if key in c and ('/../' in c[key] + '/' or '/./' in c[key] + '/' or '//' in c[key]):
            raise Refused(key)
    target = c['CONTAINER'] + ':' + c['MACHINE'] if case == 'B1' else c['MACHINE']
    if c['LAB_CONFIRM'] != '--lab-confirm=%s:%s:%s' % (case, target, c['RUN']):
        raise Refused('LAB_CONFIRM')
    private(c['EVIDENCE'], directory=True)
    private(c['STATE_DIR'], directory=True)
    private(c['CA_FILE'])
    if case == 'B1':
        private(c['WORK_DIR'], directory=True)
    return c


def private(path, directory=False):
    p = Path(path)
    try:
        s = p.lstat()
    except OSError:
        raise Refused('missing ' + path)
    kind = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    if not kind or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != (0o700 if directory else 0o600):
        raise Refused('not private ' + path)
    return p


def pinned(path, expected):
    p = Path(path)
    try:
        s = p.lstat()
    except OSError:
        raise Refused('missing ' + path)
    if not stat.S_ISREG(s.st_mode) or s.st_mode & 0o022 or hashlib.sha256(p.read_bytes()).hexdigest() != expected:
        raise Refused('binary differs from its pin: ' + path)


def process(argv, payload=None, timeout=120):
    """Run one bounded child in its own process group; kill the group on timeout."""
    child = subprocess.Popen(argv, stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        out, _ = child.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except OSError:
            pass
        child.communicate()
        return None, b''
    if len(out) > 1 << 20:
        return child.returncode, b''
    return child.returncode, out


def clean(value, depth=0):
    """Reduce one decoded record to allow-listed keys and safe scalars."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int) and abs(value) < 1 << 53:
        return value
    if isinstance(value, str):
        return value if SAFE.fullmatch(value) else '<unsafe>'
    if isinstance(value, dict) and depth < 2:
        return {k: clean(v, depth + 1) for k, v in value.items() if k in STAGE_KEYS}
    return '<unsafe>'


def stages(raw):
    out = []
    for line in raw.decode('utf-8', 'replace').splitlines()[:256]:
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            out.append(clean(value))
    return out


class Driver:
    def __init__(self, c, receipt):
        self.c = c
        self.r = receipt
        self.injected = False

    def client(self, mode, *extra, timeout=240):
        c = self.c
        argv = [c['CLIENT'], '--mode', mode, '--origin', c['ORIGIN'], '--ca-file', c['CA_FILE'], '--state-dir', c['STATE_DIR'],
                '--project', c['PROJECT'], '--machine', c['MACHINE'], *extra]
        code, out = process(argv, timeout=timeout)
        return code, stages(out)

    def exec_job(self, suffix, argv, timeout_ms=30000):
        """One guest exec through vmctl; returns (status, exit_code, stdout text)."""
        c = self.c
        request = 'lw2-%s-%s-%s' % (c['CASE'].lower(), c['RUN'], suffix)
        job = json.dumps({'argv': argv, 'env': [], 'cwd': '/', 'timeout_ms': timeout_ms, 'max_output_bytes': 16384}).encode()
        code, out = process([c['VMCTL'], 'user', 'exec', '--origin', c['ORIGIN'], '--ca-file', c['CA_FILE'], '--state-dir', c['STATE_DIR'],
                             '--timeout', '90s', '--project', c['PROJECT'], '--machine', c['MACHINE'], '--request', request,
                             '--command-stdin', '--wait=true', '--interval', '1s'], job, timeout=100)
        step = {'request': request, 'exit_code': code}
        self.r.setdefault('exec', []).append(step)
        if code != 0:
            return None, None, ''
        try:
            value = json.loads(out)
            result = value.get('result') or {}
            text = base64.b64decode(result.get('stdout', ''), validate=True).decode('utf-8', 'replace')
        except (ValueError, AttributeError, TypeError):
            return None, None, ''
        step.update(status=clean(value.get('status')), guest_exit=clean(result.get('exit_code')),
                    timed_out=result.get('timed_out') is True, truncated=result.get('truncated') is True)
        if result.get('timed_out') is not False or result.get('truncated') is not False:
            return value.get('status'), None, ''
        return value.get('status'), result.get('exit_code'), text

    def boot(self, when):
        status, code, text = self.exec_job('boot-' + when, BOOT_ARGV, 10000)
        boot = text.strip()
        ok = status == 'completed' and code == 0 and re.fullmatch(UUID, boot) is not None
        self.r['guest_boot_' + when] = boot if ok else None
        return ok and boot == self.c['GUEST_BOOT_ID']

    # ---- cases ----

    def l3(self):
        c = self.c
        argv = [c['CLIENT'], '--mode', 'l3-send', '--origin', c['ORIGIN'], '--ca-file', c['CA_FILE'], '--state-dir', c['STATE_DIR'],
                '--project', c['PROJECT'], '--machine', c['MACHINE'], '--run', c['RUN']]
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        pending, seen = None, []
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(child.stdout, selectors.EVENT_READ)
                end, buf = time.monotonic() + 90, b''
                while pending is None and time.monotonic() < end and len(buf) < 65536:
                    if not sel.select(min(1.0, max(0.0, end - time.monotonic()))):
                        continue
                    chunk = os.read(child.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    buf += chunk
                    seen = stages(buf.rpartition(b'\n')[0])
                    pending = next((s for s in seen if s.get('stage') == 'input_sent_unacknowledged'), None)
            self.r['send_stages'] = seen
            if pending is None:
                raise NotRun('the mutation was not sent') if not any(s.get('stage') == 'terminal_created' for s in seen) else RuntimeError('send failed after the terminal was created')
            self.injected = True
            self.r['input_sent_at'] = now()
            time.sleep(L3_HOLD_S)
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except OSError:
                pass  # already gone: send_exit records how it ended
            self.r['client_killed_at'] = now()
        finally:
            if 'client_killed_at' not in self.r and child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except OSError:
                    pass
            child.wait(timeout=10)
            child.stdin.close()
            child.stdout.close()
        self.r['send_exit'] = child.returncode
        code, replay = self.client('l3-replay', '--run', c['RUN'], '--terminal', pending['terminal_id'], '--epoch', pending['agent_epoch'],
                                   '--marker', pending['marker'], '--sequence', str(pending['sequence']))
        self.r['replay_exit'] = code
        self.r['replay_stages'] = replay
        return l3_verdict(self.r['send_exit'], code, pending, replay)

    def u1(self):
        self.injected = True
        code, out = self.client('u1', '--run', self.c['RUN'], timeout=300)
        self.r['client_exit'] = code
        self.r['stages'] = out
        return u1_verdict(code, out)

    def j2(self):
        c = self.c
        name = 'lw2-j2-' + secrets.token_hex(8)
        request = secrets.token_hex(16)
        payload = Path(c['EVIDENCE']) / ('J2-%s.input' % c['RUN'])
        fd = os.open(str(payload), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(secrets.token_bytes(65536))
        self.r.update(name=name, request=request, input_sha256=hashlib.sha256(payload.read_bytes()).hexdigest())
        code, staged = self.client('j2-stage', '--request', request, '--input', str(payload), '--name', name)
        self.r['stage_exit'] = code
        self.r['stage_stages'] = staged
        prepared = next((s for s in staged if s.get('stage') == 'prepared'), None)
        if code != 0 or prepared is None or re.fullmatch(HEX32, str(prepared.get('transfer_id'))) is None:
            raise NotRun('the transfer did not reach prepared')
        transfer = prepared['transfer_id']
        self.r['transfer_id'] = transfer
        self.r['teardown'] = 'delete this fixture machine (fault fixture hygiene; recovery needs no deletion)'
        self.injected = True
        self.r['write_at'] = now()
        status, exit_code, text = self.exec_job('j2-write', ['/bin/sh', '-c', J2_WRITE, 'sh', transfer, name])
        written = status == 'completed' and exit_code == 0 and text.splitlines() == ['written=commit.json']
        self.r['write'] = {'written': written, 'lines': [clean(l) for l in text.splitlines()[:8]]}
        commit, answer = None, []
        if written:
            commit, answer = self.client('j2-commit', '--transfer', transfer)
        self.r['commit_exit'] = commit
        self.r['commit'] = answer
        code, status_answer = self.client('j2-status', '--transfer', transfer)
        self.r['status_exit'] = code
        self.r['status'] = status_answer
        self.r['observe'] = self.j2_observe('j2-observe', transfer, name)
        release, recovery = None, {}
        if written and commit is not None:
            release = self.j2_recover(transfer)
            recovery = self.r['recovery']
        return j2_verdict(written, commit, answer, status_answer, self.r['observe'], release, recovery)

    def j2_observe(self, suffix, transfer, name):
        status, exit_code, text = self.exec_job(suffix, ['/bin/sh', '-c', J2_OBSERVE, 'sh', transfer, name])
        lines = text.splitlines()[:24]
        observed = dict(l.split('=', 1) for l in lines if '=' in l and l.split('=', 1)[0] in ('target', 'names', 'quarantine'))
        entries = [clean(l.split('=', 1)[1]) for l in lines if l.startswith('entry=')]
        return {'completed': status == 'completed' and exit_code == 0, 'target': clean(observed.get('target')),
                'names': [clean(n) for n in observed.get('names', '').split()][:16],
                'quarantine': [clean(n) for n in observed.get('quarantine', '').split()][:16], 'entries': entries}

    def j2_recover(self, transfer):
        """Release the damaged transfer, then stage and commit a new PUT."""
        c = self.c
        code, released = self.client('j2-release', '--transfer', transfer)
        self.r['release'] = {'exit': code, 'answer': released}
        rec = self.r['recovery'] = {}
        rec['observe_released'] = self.j2_observe('j2-released', transfer, self.r['name'])
        name = 'lw2-j2-' + secrets.token_hex(8)
        request = secrets.token_hex(16)
        payload = Path(c['EVIDENCE']) / ('J2-%s.recovery.input' % c['RUN'])
        fd = os.open(str(payload), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(secrets.token_bytes(4096))
        rec.update(name=name, request=request, input_sha256=hashlib.sha256(payload.read_bytes()).hexdigest())
        code, staged = self.client('j2-stage', '--request', request, '--input', str(payload), '--name', name)
        rec['stage_exit'] = code
        rec['stage'] = staged
        prepared = next((s for s in staged if s.get('stage') == 'prepared'), None)
        second = prepared.get('transfer_id') if prepared else None
        if code != 0 or re.fullmatch(HEX32, str(second)) is None or second == transfer:
            return self.r['release']
        rec['transfer_id'] = second
        rec['commit_exit'], rec['commit'] = self.client('j2-commit', '--transfer', second)
        rec['observe'] = self.j2_observe('j2-recovered', second, name)
        return self.r['release']

    def b1(self):
        c = self.c
        docker = c['DOCKER']
        code, out = process([docker, 'ps', '--filter', 'label=agents-cloud.m3.executor', '--format', '{{.Names}}'], timeout=20)
        names = out.decode('utf-8', 'replace').split()
        self.r['executor_containers'] = len(names)
        if code != 0 or names != [c['CONTAINER']]:
            raise NotRun('exactly the named executor container must be running')
        code, out = process([docker, 'inspect', '--type', 'container', c['CONTAINER']], timeout=20)
        try:
            v = json.loads(out)[0]
            ok = code == 0 and v['Name'] == '/' + c['CONTAINER'] and v['State']['Running'] is True and 'agents-cloud.m3.executor' in v['Config']['Labels'] and re.fullmatch('[0-9a-f]{64}', v['Id'])
        except (ValueError, KeyError, IndexError, TypeError):
            ok = False
        if not ok:
            raise NotRun('container identity')
        self.r['container_id'] = v['Id']
        progress = Path(c['WORK_DIR']) / ('%s-browser-progress.json' % c['PHASE'])
        end = time.monotonic() + B1_STAGE_WAIT_S
        stage = None
        while time.monotonic() < end:
            stage = read_small(progress)
            if stage and stage.get('phase') == c['PHASE'] and stage.get('stage') == B1_STAGE:
                break
            if stage and stage.get('stage') in ('failed', 'completed'):
                break
            time.sleep(0.5)
        self.r['progress_stage'] = clean((stage or {}).get('stage'))
        if not stage or stage.get('stage') != B1_STAGE or stage.get('phase') != c['PHASE']:
            raise NotRun('the browser did not reach ' + B1_STAGE)
        # The W1 run must be the one on PROJECT and MACHINE: the runner's
        # request for this phase names them (persistent_user_workflow.py:330-334)
        # and its receipt nonce is the one the adapter's progress reports.
        # Otherwise a probe on another machine attaches at once and reads as
        # release_path immediate.
        request = read_small(Path(c['WORK_DIR']) / ('%s-browser-request.json' % c['PHASE'])) or {}
        bound = (request.get('phase') == c['PHASE'] and request.get('project_id') == c['PROJECT'] and request.get('machine_id') == c['MACHINE']
                 and isinstance(request.get('receipt_id'), str) and re.fullmatch(HEX32, request['receipt_id']) is not None
                 and stage.get('receipt_id') == request['receipt_id'])
        self.r['run_bound'] = bound
        if not bound:
            raise NotRun('the W1 run is not bound to PROJECT and MACHINE')
        before = self.snapshot()
        self.r['browsers_before'] = len(before)
        if len(before) != 1:
            raise NotRun('exactly one browser process must run')
        pid, start = before[0]
        self.injected = True
        self.r['killed_at'] = now()
        code, out = process([docker, 'exec', self.r['container_id'], 'sh', '-c', B1_KILL, 'sh', pid, start], timeout=30)
        self.r['kill'] = {'exit_code': code, 'killed': out.decode('utf-8', 'replace').split() == ['killed']}
        code, probe = self.client('b1-probe', '--run', c['RUN'], '--deadline', B1_PROBE_DEADLINE, '--interval', B1_PROBE_INTERVAL, timeout=260)
        self.r['probe_exit'] = code
        self.r['probe'] = probe
        try:
            after = self.snapshot()
            self.r['browser_gone'] = (pid, start) not in after
        except NotRun:
            self.r['browser_gone'] = None  # container already gone: the executor ended
        failure = read_small(Path(c['WORK_DIR']) / ('%s-browser-failure.json' % c['PHASE'])) or {}
        self.r['adapter_failure'] = {k: clean(failure.get(k)) for k in ('stage', 'classification', 'renderer_crashes')}
        attempts = [a.get('outcome') for a in probe if a.get('stage') == 'attempt']
        self.r['release_path'] = ('immediate' if attempts[:1] == ['attached'] else 'after_busy' if 'attached' in attempts else 'none')
        return b1_verdict(self.r['kill'], code, probe, self.r['browser_gone'])

    def snapshot(self):
        code, out = process([self.c['DOCKER'], 'exec', self.r['container_id'], 'sh', '-c', B1_SNAP], timeout=30)
        lines = out.decode('utf-8', 'replace').splitlines()
        if code != 0 or not lines or lines[-1] != 'snapshot=complete':
            raise NotRun('browser snapshot incomplete')
        found = []
        for line in lines[:-1]:
            m = re.fullmatch(r'browser=([0-9]{1,9}):([0-9]{1,20})', line)
            if m is None:
                raise NotRun('browser snapshot malformed')
            found.append((m.group(1), m.group(2)))
        return found


def read_small(path):
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, 'rb') as f:
        raw = f.read(1 << 20)
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def find(stages_, name):
    return next((s for s in stages_ if s.get('stage') == name), None)


def closed(record, code, reason):
    k = (record or {}).get('close') or {}
    return k.get('close_code') == code and k.get('close_reason') == reason


def l3_verdict(send_exit, replay_exit, pending, replay):
    reasons = []
    if send_exit != -signal.SIGKILL:
        reasons.append('the send client was not ended by SIGKILL')
    re_ = find(replay, 'reattached')
    result = find(replay, 'l3_result')
    if replay_exit != 0 or re_ is None or result is None:
        reasons.append('replay incomplete')
    else:
        seq = pending['sequence']
        # The case is a lost response: the input ran and only its reply was
        # lost, so the reattach must already show the pending sequence
        # consumed. A reattach at the pending sequence means the first send
        # never ran, and the replay would be a first write, not a replay.
        if re_.get('next_sequence') == seq:
            reasons.append('the input did not run before the replay: no lost response')
        elif re_.get('next_sequence') != seq + 1:
            reasons.append('reattach sequence not recoverable')
        if result.get('outcome') != 'replayed':
            reasons.append('replay answered ' + str(result.get('outcome')))
        elif result.get('replay_next_sequence') != seq + 1 or result.get('marker_count') != 1:
            reasons.append('not exactly one side effect')
        if result.get('terminal_status') != 'closed' or not closed(result, 4000, 'session_ended'):
            reasons.append('terminal not closed with 4000 session_ended')
    return reasons


def u1_verdict(code, out):
    reasons = []
    a, r, x, z = (find(out, s) for s in ('unknown_answered', 'reattached', 'retry_answered', 'u1_closed'))
    if code != 0 or None in (a, r, x, z):
        return ['U1 sequence incomplete']
    if a.get('status') != 'unknown' or a.get('error_code') != 'outcome_unknown' or not closed(a, 4422, 'session_unavailable'):
        reasons.append('no explicit UNKNOWN with 4422 session_unavailable')
    if not isinstance(a.get('frames_accepted'), int) or a['frames_accepted'] < 1:
        reasons.append('the write was not in flight behind accepted input')
    if not (a.get('same_session') and a.get('same_epoch') and r.get('same_session') and r.get('same_epoch') and r.get('status') == 'running'):
        reasons.append('the shell or epoch was replaced')
    if r.get('sequence_consumed') is not True:
        reasons.append('the UNKNOWN sequence was not consumed')
    if x.get('status') != 'unknown' or x.get('error_code') != 'outcome_unknown' or not closed(x, 4422, 'session_unavailable') or not (x.get('same_session') and x.get('same_epoch')):
        reasons.append('the exact retry was not answered UNKNOWN again')
    if z.get('terminal_status') != 'closed' or not closed(z, 4000, 'session_ended'):
        reasons.append('terminal not closed with 4000 session_ended')
    return reasons


def j2_verdict(written, commit_exit, commit, status, observe, release, recovery):
    reasons = []
    if not written:
        return ['the malformed record was not written']
    a = find(commit, 'j2-commit')
    if commit_exit != 0 or a is None:
        reasons.append('commit answer missing')
    elif not (a.get('refused') is True and isinstance(a.get('http_status'), int) and 400 <= a['http_status'] <= 599 and a.get('code') not in (None, 'untyped', 'request_failed', '<unsafe>')):
        reasons.append('commit was not a typed refusal')
    s = find(status, 'j2-status')
    if s is None or s.get('phase') == 'committed' or s.get('receipt_state') == 'committed':
        reasons.append('the transfer reads committed or unreadable')
    if not observe.get('completed') or observe.get('target') != 'absent':
        reasons.append('a file was published or the guest read failed')
    q = observe.get('quarantine') or []
    m = [re.fullmatch(J2_QUARANTINE + r'(\.json)?', str(n)) for n in q]
    if observe.get('names') != J2_NAMES_BEFORE.split() or len(q) != 2 or not all(m) or m[0].group(1) != m[1].group(1) or [bool(x.group(2)) for x in m] != [False, True]:
        reasons.append('the malformed record was not quarantined with evidence')
    r = find((release or {}).get('answer', []), 'j2-release')
    released = (recovery or {}).get('observe_released') or {}
    if (release or {}).get('exit') != 0 or r is None or r.get('refused') is not False or r.get('phase') != 'released' \
            or released.get('target') != 'absent' or released.get('names') != J2_NAMES_RELEASED.split():
        reasons.append('release did not free the damaged transfer')
    rec = recovery or {}
    x = find(rec.get('commit', []), 'j2-commit')
    o = rec.get('observe') or {}
    if rec.get('stage_exit') != 0 or rec.get('commit_exit') != 0 or x is None or x.get('refused') is not False or x.get('phase') != 'committed' \
            or x.get('receipt_state') != 'committed' or not o.get('completed') or o.get('target') != 'present' or o.get('names') != J2_NAMES_RECOVERED.split():
        reasons.append('the machine did not take a new transfer')
    return reasons


def b1_verdict(kill, probe_exit, probe, gone):
    reasons = []
    if kill.get('exit_code') != 0 or kill.get('killed') is not True:
        reasons.append('the kill was not delivered')
    if gone is False:
        reasons.append('the browser process survived')
    attempts = [s for s in probe if s.get('stage') == 'attempt']
    done = find(probe, 'probe_done')
    if probe_exit != 0 or done is None:
        return reasons + ['probe incomplete']
    outcomes = [a.get('outcome') for a in attempts]
    if done.get('attached') is not True or 'attached' not in outcomes:
        reasons.append('no attach admitted within the probe window')
    else:
        first = outcomes.index('attached')
        if any(o != 'busy' for o in outcomes[:first]):
            reasons.append('a refusal other than 4409 attachment_busy before the attach')
    if done.get('probe_session_revoked') is not True:
        reasons.append('probe desktop session not revoked')
    return reasons


def reserve(c):
    path = Path(c['EVIDENCE']) / ('%s-%s.started' % (c['CASE'], c['RUN']))
    if (Path(c['EVIDENCE']) / ('%s-%s.json' % (c['CASE'], c['RUN']))).exists():
        raise Refused('receipt already exists: one shot per run')
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise Refused('already started: one shot per run')
    with os.fdopen(fd, 'w') as f:
        json.dump({'case': c['CASE'], 'run': c['RUN'], 'started_at': now()}, f)


def write_receipt(c, receipt):
    path = Path(c['EVIDENCE']) / ('%s-%s.json' % (c['CASE'], c['RUN']))
    raw = json.dumps(receipt, sort_keys=True, indent=1) + '\n'
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return raw


def main(environ=None):
    environ = os.environ if environ is None else environ
    try:
        c = load(environ)
        pinned(c['CLIENT'], c['CLIENT_SHA256'])
        if 'VMCTL' in c:
            pinned(c['VMCTL'], c['VMCTL_SHA256'])
        reserve(c)
    except Refused as e:
        print('refused: %s' % e, file=sys.stderr)
        return 2
    receipt = {'version': 1, 'case': c['CASE'], 'run': c['RUN'], 'project': c['PROJECT'], 'machine': c['MACHINE'],
               'client_sha256': c['CLIENT_SHA256'], 'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               'started_at': now()}
    if 'VMCTL_SHA256' in c:
        receipt['vmctl_sha256'] = c['VMCTL_SHA256']
    d = Driver(c, receipt)
    code = 4
    try:
        if c['CASE'] != 'B1' and not d.boot('before'):
            raise NotRun('guest boot ID differs from GUEST_BOOT_ID')
        reasons = {'B1': d.b1, 'L3': d.l3, 'U1': d.u1, 'J2': d.j2}[c['CASE']]()
        if c['CASE'] != 'B1' and not d.boot('after'):
            reasons.append('guest boot ID changed (stop condition)')
        receipt['reasons'] = reasons
        receipt['verdict'] = 'pass' if not reasons else 'fail'
        code = 0 if not reasons else 1
    except NotRun as e:
        receipt['verdict'] = 'not_run' if not d.injected else 'error'
        receipt['reasons'] = [str(e)]
        code = 3 if not d.injected else 4
    except Exception as e:  # recorded, never retried
        receipt['verdict'] = 'error'
        receipt['reasons'] = ['%s after injection=%s' % (type(e).__name__, d.injected)]
        code = 4
    receipt['injected'] = d.injected
    receipt['finished_at'] = now()
    sys.stdout.write(write_receipt(c, receipt))
    return code


if __name__ == '__main__':
    sys.exit(main())

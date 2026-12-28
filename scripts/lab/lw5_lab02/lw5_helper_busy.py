#!/usr/bin/env python3
"""LW5 K4 helper-busy injector: hold the machine's one file-stream slot, then release it.

docs/runbooks/checkpoint-fault-gates.md K4 (CKP-36). The helper runs one data
stream per machine: a second stream open, or a warm cleanup while a stream is
live, gets ErrBusy (internal/hostruntime/file_stream.go beginFileStream and
FileStreamOpen, internal/hostruntime/file_stream_warm.go). This injector makes
the helper busy through the product path only. It runs the reviewed lab client
scripts/lab/warm-file-client (`-mode hold`), which admits its OWN transfer,
opens its stream, sends one 64 KiB partial frame and holds the stream open,
then, on `cancel`, closes it and releases exactly that transfer. While it
holds, the operator sends the K4 target transfer and expects the typed busy
refusal; after the release, the retry with the same request must succeed.

Run on the Mac (Python 3.9+, standard library only):
  env <values below> /usr/bin/python3 -I scripts/lab/lw5_lab02/lw5_helper_busy.py

Values (environment, all validated before anything runs; an unknown LW5_ name
is refused):
  LW5_RUN=lw5-<YYYYMMDD>-<1..12 [a-z0-9]>  the window's run ID
  LW5_PROJECT, LW5_MACHINE=<32 hex>        the fixture machine
  LAB_CONFIRM=--lab-confirm=k4-busy:<MACHINE>:<RUN>
  LW5_EVIDENCE=<absolute dir>              an existing owner-only (0700) directory
  LW5_CLIENT=<absolute path>, LW5_CLIENT_SHA256=<64 hex>   the built warm-file-client
  LW5_ORIGIN=https://<loopback IP>:<port>  (the client accepts only a loopback origin)
  LW5_CA_FILE, LW5_STATE_DIR=<absolute>    as for vmctl
  LW5_HOLD_S=<10..150>                     how long the slot is held after the partial frame

Its own target, derived from the run and nothing else: the request ID
sha256("lw5-k4-busy:<RUN>:<MACHINE>")[:32] and the guest basename
lw5-busy-<RUN>. It releases only the transfer that its client admitted.
Output: one JSON line per client event while it runs ("busy_held" says the
slot is held, with the time), then one JSON document. Records, O_EXCL, under
<LW5_EVIDENCE>/k4/<MACHINE>/: busy.intent.json before the client starts and
busy.json at the end. Exit 0: held and released; 2: refused (nothing sent);
4: a stop (the stream closed early, the release failed, a signal).
"""
import hashlib
import json
import os
import re
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

HEX32 = re.compile(r'[0-9a-f]{32}')
HEX64 = re.compile(r'[0-9a-f]{64}')
RUN = re.compile(r'lw5-20[0-9]{6}-[a-z0-9]{1,12}')
ORIGIN = re.compile(r'https://(127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|\[::1\]):[0-9]{1,5}')
NAMES = ('LW5_RUN', 'LW5_PROJECT', 'LW5_MACHINE', 'LW5_EVIDENCE', 'LW5_CLIENT', 'LW5_CLIENT_SHA256', 'LW5_ORIGIN',
         'LW5_CA_FILE', 'LW5_STATE_DIR', 'LW5_HOLD_S')
OPEN_WAIT_S, RELEASE_WAIT_S = 60, 30


class Refused(Exception):
    pass


class Stop(Exception):
    pass


def own_target(run, machine):
    return hashlib.sha256(('lw5-k4-busy:%s:%s' % (run, machine)).encode()).hexdigest()[:32], 'lw5-busy-' + run


def values(env):
    unknown = sorted(k for k in env if k.startswith('LW5_') and k not in NAMES)
    if unknown:
        raise Refused('unknown values: %s' % ','.join(unknown)[:200])
    v = {k: env.get(k, '') for k in NAMES}
    if not RUN.fullmatch(v['LW5_RUN']):
        raise Refused('LW5_RUN must be lw5-<YYYYMMDD>-<1..12 [a-z0-9]>')
    for k in ('LW5_PROJECT', 'LW5_MACHINE'):
        if not HEX32.fullmatch(v[k]):
            raise Refused('%s must be 32 lowercase hex' % k)
    if env.get('LAB_CONFIRM', '') != '--lab-confirm=k4-busy:%s:%s' % (v['LW5_MACHINE'], v['LW5_RUN']):
        raise Refused('LAB_CONFIRM must be exactly --lab-confirm=k4-busy:<MACHINE>:<RUN>')
    if not ORIGIN.fullmatch(v['LW5_ORIGIN']):
        raise Refused('LW5_ORIGIN must be https://<loopback IP>:<port>')
    if not re.fullmatch(r'[1-9][0-9]{1,2}', v['LW5_HOLD_S']) or not 10 <= int(v['LW5_HOLD_S']) <= 150:
        raise Refused('LW5_HOLD_S must be 10..150')
    for k in ('LW5_EVIDENCE', 'LW5_CLIENT', 'LW5_CA_FILE', 'LW5_STATE_DIR'):
        if not os.path.isabs(v[k]) or os.path.normpath(v[k]) != v[k]:
            raise Refused('%s must be a normalized absolute path' % k)
    try:
        st = os.lstat(v['LW5_EVIDENCE'])
    except OSError:
        raise Refused('LW5_EVIDENCE must exist')
    if not os.path.isdir(v['LW5_EVIDENCE']) or os.path.islink(v['LW5_EVIDENCE']) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Refused('LW5_EVIDENCE must be a directory owned by this user with mode 0700')
    if not HEX64.fullmatch(v['LW5_CLIENT_SHA256']):
        raise Refused('LW5_CLIENT_SHA256 must be 64 lowercase hex')
    try:
        with open(v['LW5_CLIENT'], 'rb') as f:
            digest = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        raise Refused('LW5_CLIENT is unreadable')
    if digest != v['LW5_CLIENT_SHA256'] or not os.access(v['LW5_CLIENT'], os.X_OK):
        raise Refused('LW5_CLIENT does not match LW5_CLIENT_SHA256 or is not executable')
    if not os.path.isfile(v['LW5_CA_FILE']) or not os.path.isdir(v['LW5_STATE_DIR']):
        raise Refused('LW5_CA_FILE must be a file and LW5_STATE_DIR a directory')
    v['hold_s'] = int(v['LW5_HOLD_S'])
    return v


def client_event(line):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError('duplicate client field')
        return obj

    try:
        event = json.loads(line.decode('utf-8'), object_pairs_hook=unique)
        if isinstance(event, dict) and event.get('event') in ('admitted', 'partial_sent', 'released', 'stream_closed'):
            return event
    except (ValueError, RecursionError):
        pass
    return {'event': 'unparsable'}


def brief(transfer):
    """Record only checked identifiers and labels, never raw client output."""
    if not isinstance(transfer, dict):
        return None
    out = {}
    tid = transfer.get('id')
    if isinstance(tid, str) and HEX32.fullmatch(tid):
        out['id'] = tid
    if transfer.get('phase') in ('pending_discovery', 'ready', 'allocated', 'released'):
        out['phase'] = transfer['phase']
    receipt = transfer.get('receipt')
    if isinstance(receipt, dict) and receipt.get('state') == 'released':
        out['receipt_state'] = 'released'
    return out


def released(event, rc, tid, expected):
    if rc != 0 or not tid or not event or event.get('event') != 'released':
        return False
    t = event.get('transfer')
    if not isinstance(t, dict) or t.get('id') != tid or t.get('input') != expected or t.get('phase') != 'released':
        return False
    receipt = t.get('receipt')
    return (t.get('descriptor') is None and isinstance(receipt, dict) and receipt.get('transfer_id') == tid
            and receipt.get('state') == 'released' and 'descriptor_sha256' not in receipt)


class Client:
    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.buf = b''

    def event(self, timeout):
        """The next JSON event line, or None at EOF or timeout."""
        deadline = time.monotonic() + timeout
        while b'\n' not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            r, _, _ = select.select([self.p.stdout], [], [], min(left, 0.5))
            if r:
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    return None
                self.buf += chunk
        line, _, self.buf = self.buf.partition(b'\n')
        return client_event(line)

    def cancel(self):
        try:
            self.p.stdin.write(b'cancel\n')
            self.p.stdin.flush()
        except (BrokenPipeError, ValueError):
            return False
        return True

    def done(self, timeout):
        try:
            return self.p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
            return None


def emit(line):
    print(json.dumps(line, sort_keys=True, separators=(',', ':')), flush=True)


def run(env, interrupted):
    doc = {'payload': 'lw5-helper-busy', 'version': 1, 'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
           'injected_fault': 'LW5 lab fault injection: one own partial upload holds the machine file-stream slot'}
    try:
        v = values(env)
    except Refused as e:
        doc.update(verdict='refused', refused=str(e), exit=2)
        return doc, None
    request, name = own_target(v['LW5_RUN'], v['LW5_MACHINE'])
    doc.update(run=v['LW5_RUN'], project=v['LW5_PROJECT'], machine=v['LW5_MACHINE'], request=request, name=name,
               hold_s=v['hold_s'], client_sha256=v['LW5_CLIENT_SHA256'])
    rdir = Path(v['LW5_EVIDENCE']) / 'k4' / v['LW5_MACHINE']
    rdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(str(rdir / 'busy.intent.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        doc.update(verdict='refused', refused='busy.intent.json is already recorded for this machine (never repeat)', exit=2)
        return doc, None
    os.write(fd, (json.dumps({'run': v['LW5_RUN'], 'request': request, 'name': name}) + '\n').encode())
    os.fsync(fd)
    os.close(fd)
    common = ['-origin', v['LW5_ORIGIN'], '-ca-file', v['LW5_CA_FILE'], '-state-dir', v['LW5_STATE_DIR'],
              '-project', v['LW5_PROJECT'], '-machine', v['LW5_MACHINE']]
    events = doc.setdefault('events', [])
    c = Client([v['LW5_CLIENT'], '-mode', 'hold'] + common + ['-request', request, '-name', name])
    # Match the dedicated warm-file-client payload, including the guest basename.
    expected = {'action': 'put', 'name': name, 'size': 1 << 20, 'max_bytes': 0,
                'content_sha256': hashlib.sha256(b'A' * (1 << 20)).hexdigest()}
    tid = None
    try:
        t0 = time.monotonic()
        while True:
            e = c.event(max(0.1, OPEN_WAIT_S - (time.monotonic() - t0)))
            if e is None:
                raise Stop('the client did not open its stream within %d s' % OPEN_WAIT_S)
            t = e.get('transfer')
            summary = brief(t)
            events.append({'event': e['event'], 'transfer': summary, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})
            if not summary or 'id' not in summary or t.get('input') != expected:
                raise Stop('missing or unrelated transfer')
            if tid is None and e['event'] == 'admitted' and summary.get('phase') in ('pending_discovery', 'ready'):
                tid = summary['id']
                doc['transfer_id'] = tid
            elif (e['event'] == 'partial_sent' and summary['id'] == tid and summary.get('phase') == 'allocated'
                  and type(e.get('bytes')) is int and e['bytes'] == 65536
                  and e.get('sha256') == hashlib.sha256(b'A' * 65536).hexdigest()):
                break
            else:
                raise Stop('unexpected client event or mismatched partial frame')
            if interrupted['signal']:
                raise Stop('interrupted %s' % interrupted['signal'])
        if interrupted['signal']:
            raise Stop('interrupted %s' % interrupted['signal'])
        doc['held_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        emit({'event': 'busy_held', 'transfer_id': tid, 'utc': doc['held_utc'], 'hold_s': v['hold_s']})
        t1 = time.monotonic()
        while time.monotonic() - t1 < v['hold_s']:
            if interrupted['signal']:
                raise Stop('interrupted %s' % interrupted['signal'])
            if c.p.poll() is not None:
                raise Stop('the client exited while holding')
            r, _, _ = select.select([c.p.stdout], [], [], 0.2)
            if r or c.buf:
                e = c.event(1)
                events.append({'event': e and e.get('event'), 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})
                raise Stop('the stream closed while holding (%s)' % (e and e.get('event')))
        doc['held_s'] = round(time.monotonic() - t1, 1)
        c.cancel()
        e = c.event(RELEASE_WAIT_S)
        events.append({'event': e and e.get('event'), 'transfer': brief(e and e.get('transfer')), 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})
        rc = c.done(RELEASE_WAIT_S)
        if not released(e, rc, tid, expected):
            raise Stop('the own transfer was not released (client exit %r)' % rc)
        if interrupted['signal']:
            doc['released_on_stop'] = True
            raise Stop('interrupted %s' % interrupted['signal'])
        doc['released_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        emit({'event': 'busy_released', 'transfer_id': tid, 'utc': doc['released_utc']})
        doc.update(verdict='held_and_released', exit=0)
    except Stop as stop:
        doc.update(verdict='STOP', stop=str(stop), exit=4)
        if c.p.poll() is None or not events:
            c.cancel()
            # Timeout can precede the very first event. Only that first
            # admission can identify our transfer, even during cleanup.
            deadline = time.monotonic() + RELEASE_WAIT_S
            if not events:
                first = c.event(max(0, deadline - time.monotonic()))
                if first:
                    t = first.get('transfer')
                    summary = brief(t)
                    events.append({'event': first['event'], 'transfer': summary})
                    if (first['event'] == 'admitted' and summary and 'id' in summary
                            and summary.get('phase') in ('pending_discovery', 'ready') and t.get('input') == expected):
                        tid = summary['id']
                        doc['transfer_id'] = tid
            # Drain at most one queued partial frame and the terminal response.
            for _ in range(2):
                e = c.event(max(0, deadline - time.monotonic()))
                if not e:
                    break
                events.append({'event': e.get('event'), 'transfer': brief(e.get('transfer'))})
                if e['event'] != 'partial_sent':
                    break
            if released(e, c.done(max(0, deadline - time.monotonic())), tid, expected):
                doc['released_on_stop'] = True
        if tid and not doc.get('released_on_stop'):
            # Only the validated admission can supply the fallback target.
            try:
                r = subprocess.run([v['LW5_CLIENT'], '-mode', 'release'] + common + ['-transfer-id', tid],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=200)
                doc['release_after_stop'] = {'exit': r.returncode, 'verified': released(client_event(r.stdout), r.returncode, tid, expected)}
            except (OSError, subprocess.TimeoutExpired):
                doc['release_after_stop'] = {'exit': None, 'verified': False}
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    fd = os.open(str(rdir / 'busy.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.write(fd, (json.dumps(doc, sort_keys=True) + '\n').encode())
    os.fsync(fd)
    os.close(fd)
    return doc, c


def main():
    interrupted = {'signal': None}

    def on_signal(signum, _frame):
        interrupted['signal'] = signal.Signals(signum).name

    for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(s, on_signal)
    doc, _ = run(dict(os.environ), interrupted)
    doc.setdefault('utc_end', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    return doc['exit']


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""LW9 A8: delete during an admitted restore (Mac side, through vmctl user).

docs/runbooks/object-store-provider-acceptance.md, A8. It drives only the
control-plane API with release N's `vmctl user`, never lab02 or the store, and
writes one receipt. Strict environment (every value checked; nothing else read):

  VMCTL=/<path>           release N's vmctl binary (regular, executable)
  VMCTL_STATE=/<path>     the vmctl user state directory (--state-dir)
  EVIDENCE=/<path>        an existing private (0700) directory for the receipt
  RUN=lw9-<YYYYMMDD>-<1..12 [a-z0-9]>
  PROJECT=<project ID>
  PUBLICATION=<32 hex>    a verified fixture publication of PROJECT
  VARIANT=complete|held   complete: an ordinary publication, the restore runs
                          to `running`; held: the publication's chunk was
                          tampered with lw9-store.sh (A6), so the restore stays
                          `pending` and holds its reference
  PHASE=start|after-grace|release
  WAIT_S=<30..3600>       the bound of every wait in the phase
  LAB_CONFIRM=--lab-confirm=a8:<PUBLICATION>:<RUN>
  MACHINE=<id>            PHASE=release only: the R1 machine from the start receipt

PHASE=start: requires no live tombstone; R1 = publication-restore (request
  <RUN>-a8-r1, must answer a `pending` machine); D1 = publication-delete
  (request <RUN>-a8-d1); then reads R1's machine, which must still be
  `pending`, else `missed:restore_finished` (the tombstone did not land during
  the restore); R2 = a second publication-restore (request <RUN>-a8-r2) must be
  refused with `API request rejected: conflict` and add no machine; then
  complete: R1 reaches `running` within WAIT_S (the admitted restore kept its
  authority); held: R1 is still `pending` after min(WAIT_S, 120) s.
PHASE=after-grace (once grace_until has passed): complete: the tombstone is
  collected (collected_at) within WAIT_S; held: the tombstone shows
  deferred_reason=restore_reference and no collection_started_at.
PHASE=release (held only): publication-restore-abort of MACHINE (request
  <RUN>-a8-abort), then the tombstone is collected within WAIT_S.

Exit: 0 pass; 2 refused (nothing sent); 3 missed (the case did not happen as
designed; no finding); 4 fail (a finding or a stop: R2 admitted, R1 lost its
authority, collection while the reference was held). The receipt is
<EVIDENCE>/a8-<PHASE>-<RUN>.json (O_EXCL) and stdout. vmctl's stderr is kept
only up to 512 bytes; vmctl's session file is never read.
"""
import json
import os
import re
import stat
import subprocess
import sys
import time

FORMS = {
    'RUN': r'lw9-20[0-9]{6}-[a-z0-9]{1,12}',
    'PROJECT': r'[A-Za-z0-9_-]{1,128}',
    'PUBLICATION': r'[0-9a-f]{32}',
    'VARIANT': r'complete|held',
    'PHASE': r'start|after-grace|release',
    'WAIT_S': r'[1-9][0-9]{1,3}',
    'VMCTL': r'/[A-Za-z0-9._/-]{1,255}',
    'VMCTL_STATE': r'/[A-Za-z0-9._/-]{1,255}',
    'EVIDENCE': r'/[A-Za-z0-9._/-]{1,255}',
}
MACHINE_RE = r'[A-Za-z0-9_-]{1,128}'
CONFLICT = re.compile(r'API request rejected: conflict\b')
POLL_S = 5
HELD_OBSERVE_S = 120


class Done(Exception):
    def __init__(self, code, verdict):
        Exception.__init__(self, verdict)
        self.code, self.verdict = code, verdict


def env(environ):
    v = {}
    for k, form in FORMS.items():
        x = environ.get(k, '')
        if not re.fullmatch(form, x):
            raise ValueError('%s must match %s' % (k, form))
        v[k] = x
    for k in ('VMCTL', 'VMCTL_STATE', 'EVIDENCE'):
        if '..' in v[k] or v[k].endswith('/'):
            raise ValueError('%s must be a clean absolute path' % k)
    if not 30 <= int(v['WAIT_S']) <= 3600:
        raise ValueError('WAIT_S must be 30..3600')
    if environ.get('LAB_CONFIRM') != '--lab-confirm=a8:%s:%s' % (v['PUBLICATION'], v['RUN']):
        raise ValueError('LAB_CONFIRM must be exactly --lab-confirm=a8:<PUBLICATION>:<RUN>')
    if v['PHASE'] == 'release':
        if v['VARIANT'] != 'held':
            raise ValueError('PHASE=release is only for VARIANT=held')
        if not re.fullmatch(MACHINE_RE, environ.get('MACHINE', '')):
            raise ValueError('MACHINE must be the R1 machine ID')
        v['MACHINE'] = environ['MACHINE']
    elif 'MACHINE' in environ:
        raise ValueError('MACHINE is only for PHASE=release')
    st = os.stat(v['VMCTL'])
    if not stat.S_ISREG(st.st_mode) or not os.access(v['VMCTL'], os.X_OK):
        raise ValueError('VMCTL is not an executable regular file')
    for k in ('VMCTL_STATE', 'EVIDENCE'):
        st = os.lstat(v[k])
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError('%s is not a private directory of this user' % k)
    return v


class Driver:
    def __init__(self, v, clock=time.monotonic, sleep=time.sleep):
        self.v, self.clock, self.sleep = v, clock, sleep
        self.doc = {'driver': 'lw9-restore-race', 'version': 1, 'run': v['RUN'], 'project': v['PROJECT'],
                    'publication': v['PUBLICATION'], 'variant': v['VARIANT'], 'phase': v['PHASE'], 'calls': []}

    def vmctl(self, action, **flags):
        argv = [self.v['VMCTL'], 'user', action, '--state-dir', self.v['VMCTL_STATE'], '--project', self.v['PROJECT']]
        for k in sorted(flags):
            argv += ['--' + k, flags[k]]
        r = subprocess.run(argv, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)
        call = {'action': action, 'flags': flags, 'exit': r.returncode, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        if r.returncode == 0:
            try:
                call['result'] = json.loads(r.stdout)
            except ValueError:
                call['stdout_invalid'] = r.stdout[:512]
        else:
            call['stderr'] = r.stderr[:512]
        self.doc['calls'].append(call)
        return call

    def ok(self, call):
        if call['exit'] != 0 or 'result' not in call:
            raise Done(4, 'fail:%s' % call['action'])
        return call['result']

    def unwrap(self, result, key):
        """The API wraps each answer: {"tombstone": …}, {"machine": …}, {"machines": […]}, {"abort": …}."""
        if not isinstance(result, dict) or key not in result:
            raise Done(4, 'fail:%s_shape' % key)
        return result[key]

    def tombstone(self):
        t = self.unwrap(self.ok(self.vmctl('publication-retention', publication=self.v['PUBLICATION'])), 'tombstone')
        if t is not None and not isinstance(t, dict):
            raise Done(4, 'fail:tombstone_shape')
        return t

    def machine(self, mid):
        items = self.unwrap(self.ok(self.vmctl('machines')), 'machines')
        if not isinstance(items, list):
            raise Done(4, 'fail:machines_shape')
        found = [m for m in items if isinstance(m, dict) and m.get('id') == mid]
        return found[0] if found else None, len(items)

    def until(self, what, predicate, bound):
        t0 = self.clock()
        while True:
            value = predicate()
            if value:
                self.doc[what + '_after_s'] = round(self.clock() - t0, 1)
                return value
            if self.clock() - t0 >= bound:
                return None
            self.sleep(POLL_S)

    def start(self):
        v, run = self.v, self.v['RUN']
        t = self.tombstone()
        if t is not None and not t.get('revoked_at'):
            raise Done(2, 'refused:live_tombstone')
        r1 = self.unwrap(self.ok(self.vmctl('publication-restore', publication=v['PUBLICATION'], request=run + '-a8-r1')), 'machine')
        m1 = r1.get('id') if isinstance(r1, dict) else None
        if not isinstance(m1, str) or not re.fullmatch(MACHINE_RE, m1) or r1.get('observed_state') != 'pending':
            raise Done(4, 'fail:r1_not_pending')
        self.doc['r1_machine'] = m1
        self.doc['tombstone'] = self.unwrap(self.ok(self.vmctl('publication-delete', publication=v['PUBLICATION'], request=run + '-a8-d1')),
                                            'tombstone')
        m, count = self.machine(m1)
        self.doc['r1_state_after_delete'] = m and m.get('observed_state')
        if m is None:
            raise Done(4, 'fail:r1_missing')
        if m.get('observed_state') != 'pending':
            raise Done(3, 'missed:restore_finished')
        r2 = self.vmctl('publication-restore', publication=v['PUBLICATION'], request=run + '-a8-r2')
        if r2['exit'] == 0:
            raise Done(4, 'fail:r2_admitted')
        if not CONFLICT.search(r2.get('stderr', '')):
            raise Done(4, 'fail:r2_not_conflict')
        _, count2 = self.machine(m1)
        if count2 != count:
            raise Done(4, 'fail:r2_added_machine')
        if v['VARIANT'] == 'complete':
            if not self.until('r1_running', lambda: (self.machine(m1)[0] or {}).get('observed_state') == 'running', int(v['WAIT_S'])):
                raise Done(4, 'fail:r1_not_running')
        else:
            self.sleep(min(int(v['WAIT_S']), HELD_OBSERVE_S))
            m, _ = self.machine(m1)
            if (m or {}).get('observed_state') != 'pending':
                raise Done(4, 'fail:r1_not_held')
        t = self.tombstone()
        self.doc['tombstone_after'] = t
        if not t or t.get('collection_started_at') or t.get('collected_at'):
            raise Done(4, 'fail:tombstone_state')
        raise Done(0, 'pass')

    def collected(self):
        t = self.tombstone()
        self.doc['tombstone_last'] = t
        return bool(t and t.get('collected_at'))

    def after_grace(self):
        t = self.tombstone()
        self.doc['tombstone_first'] = t
        if not t:
            raise Done(4, 'fail:no_tombstone')
        if self.v['VARIANT'] == 'held':
            if t.get('collection_started_at') or t.get('collected_at'):
                raise Done(4, 'fail:collected_while_held')
            if t.get('deferred_reason') != 'restore_reference':
                raise Done(3, 'missed:not_deferred_yet')
            raise Done(0, 'pass')
        if not self.until('collected', self.collected, int(self.v['WAIT_S'])):
            raise Done(3, 'missed:not_collected_yet')
        raise Done(0, 'pass')

    def release(self):
        t = self.tombstone()
        if not t or t.get('deferred_reason') != 'restore_reference' or t.get('collection_started_at'):
            raise Done(2, 'refused:not_deferred_by_restore')
        self.doc['abort'] = self.unwrap(self.ok(self.vmctl('publication-restore-abort', machine=self.v['MACHINE'],
                                                           request=self.v['RUN'] + '-a8-abort')), 'abort')
        if not self.until('collected', self.collected, int(self.v['WAIT_S'])):
            raise Done(3, 'missed:not_collected_yet')
        raise Done(0, 'pass')

    def run(self):
        try:
            {'start': self.start, 'after-grace': self.after_grace, 'release': self.release}[self.v['PHASE']]()
        except Done as d:
            self.doc['verdict'], self.doc['exit'] = d.verdict, d.code
        except (OSError, subprocess.SubprocessError) as e:
            self.doc['verdict'], self.doc['exit'] = 'fail:%s' % type(e).__name__, 4
        return self.doc


def main(environ=None):
    environ = os.environ if environ is None else environ
    try:
        v = env(environ)
    except (ValueError, OSError) as e:
        print('refused: %s' % e)
        return 2
    path = os.path.join(v['EVIDENCE'], 'a8-%s-%s.json' % (v['PHASE'], v['RUN']))
    if os.path.lexists(path):
        print('refused: %s exists' % path)
        return 2
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    doc = Driver(v).run()
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    out = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    try:
        os.write(fd, out.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    print(out)
    return doc['exit']


if __name__ == '__main__':
    sys.exit(main())

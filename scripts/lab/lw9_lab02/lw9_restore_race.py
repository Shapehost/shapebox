#!/usr/bin/env python3
"""LW9 A8: delete during an admitted restore (Mac side, through shapebox user).

docs/runbooks/object-store-provider-acceptance.md, A8. It drives only the
control-plane API with release N's `shapebox user`, never lab02 or the store, and
writes one receipt. Strict environment (every value checked; nothing else read):

  VMCTL=/<path>           release N's shapebox binary (regular, executable)
  VMCTL_STATE=/<path>     the shapebox user state directory (--state-dir)
  EVIDENCE=/<path>        an existing private (0700) directory for the receipt
  RUN=lw9-<YYYYMMDD>-<1..12 [a-z0-9]>
  PROJECT=<project ID>
  PUBLICATION=<32 hex>    a verified fixture publication of PROJECT
  VARIANT=complete|held   complete: an ordinary publication, the restore runs
                          to `running`; held: the node is partitioned
                          from the store (F-6), so the restore stays
                          `pending` and holds its reference
  PHASE=start|after-grace|release
  WAIT_S=<30..3600>       the bound of every wait in the phase
  LAB_CONFIRM=--lab-confirm=a8:<PUBLICATION>:<RUN>
  MACHINE=<32 hex>            PHASE=release only: the R1 machine from the start receipt

PHASE=start: requires no live tombstone; R1 = publication-restore (request
  <RUN>-a8-r1, must answer a `pending` machine); D1 = publication-delete
  (request <RUN>-a8-d1); then reads R1's machine, which must still be
  `pending`, else `missed:restore_finished` (the tombstone did not land during
  the restore); R2 = a second publication-restore (request <RUN>-a8-r2) must be
  refused with `API request rejected: conflict` and add no machine; then
  complete: R1 reaches `running` within WAIT_S (the admitted restore kept its
  authority); held: R1 is still `pending` after min(WAIT_S, 120) s.
PHASE=after-grace: requires the matching private start receipt. Once the same
  deletion reaches grace_until, complete requires collection within WAIT_S.
  Held requires deferral for restore_reference, no collection_started_at and
  the original pending restore still holding its reference.
PHASE=release (held only): requires a matching private start receipt and live
  pending restore reference before publication-restore-abort of MACHINE (request
  <RUN>-a8-abort), then the tombstone is collected within WAIT_S.

Exit: 0 pass; 2 refused (no mutation); 3 missed (the case did not happen as
designed; no finding); 4 fail (a finding or a stop: R2 admitted, R1 lost its
authority, collection while the reference was held). The receipt is
<EVIDENCE>/a8-<PHASE>-<RUN>.json (O_EXCL) and stdout. No raw replies or diagnostics are
exported. The driver never reads the CLI session file.
"""
import datetime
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
MACHINE_RE = r'[0-9a-f]{32}'
CONFLICT = re.compile(rb'API request rejected: conflict(?: \(reason: [a-z0-9_]+\))?\n?')
TIMESTAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                       r'(?:[.][0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})')
POLL_S = 5
HELD_OBSERVE_S = 120


def epoch_ns(value):
    # Go emits RFC3339Nano. Preserve every fractional digit on Python 3.9.
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise ValueError('invalid timestamp')
    fraction = re.search(r'[.]([0-9]+)', value)
    whole = datetime.datetime.strptime(re.sub(r'[.][0-9]+', '', value), '%Y-%m-%dT%H:%M:%S%z')
    seconds = (whole - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)) // datetime.timedelta(seconds=1)
    return seconds * 10**9 + (int(fraction[1].ljust(9, '0')) if fraction else 0)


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
        self.deadline = None
        self.doc = {'driver': 'lw9-restore-race', 'version': 2, 'run': v['RUN'], 'project': v['PROJECT'],
                    'publication': v['PUBLICATION'], 'variant': v['VARIANT'], 'phase': v['PHASE'], 'calls': []}

    def vmctl(self, action, **flags):
        argv = [self.v['VMCTL'], 'user', action, '--state-dir', self.v['VMCTL_STATE'], '--project', self.v['PROJECT']]
        for k in sorted(flags):
            argv += ['--' + k, flags[k]]
        if action == 'snapshot-recovery':
            argv.append('--json')
        timeout = 180 if self.deadline is None else min(180, self.deadline - self.clock())
        if timeout <= 0:
            raise Done(4, 'fail:poll_deadline')
        r = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        # Keep the decoded response out of the receipt, even on a failed check.
        call = {'action': action, 'flags': flags, 'exit': r.returncode, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        self.doc['calls'].append(call)
        if r.returncode != 0:
            call['error'] = 'conflict' if r.returncode == 1 and CONFLICT.fullmatch(r.stderr) else 'command_failed'
            return call
        try:
            result = json.loads(r.stdout)
        except (ValueError, RecursionError):
            call['error'] = 'invalid_json'
            return call
        return dict(call, result=result)

    def ok(self, call):
        if call['exit'] != 0 or 'result' not in call:
            raise Done(4, 'fail:%s' % call['action'])
        return call['result']

    def unwrap(self, result, key):
        """The API wraps each answer: {"tombstone": …}, {"machine": …}, {"machines": […]}, {"abort": …}."""
        if not isinstance(result, dict) or key not in result:
            raise Done(4, 'fail:%s_shape' % key)
        return result[key]

    def retention_fields(self, t):
        if (not isinstance(t, dict) or t.get('publication_id') != self.v['PUBLICATION']
                or t.get('project_id') != self.v['PROJECT']):
            raise Done(4, 'fail:tombstone_shape')
        op = t.get('operation_id')
        if not isinstance(op, str) or not re.fullmatch(MACHINE_RE, op):
            raise Done(4, 'fail:tombstone_shape')
        fields = {'publication_id': self.v['PUBLICATION'], 'operation_id': op}
        for key in ('grace_until', 'revoked_at', 'collection_started_at', 'collected_at'):
            if key not in t:
                continue
            value = t[key]
            try:
                epoch_ns(value)
            except ValueError:
                raise Done(4, 'fail:tombstone_time')
            fields[key] = value
        if 'grace_until' not in fields:
            raise Done(4, 'fail:tombstone_time')
        previous = epoch_ns(fields['grace_until'])
        for key in ('collection_started_at', 'collected_at'):
            if key in fields:
                current = epoch_ns(fields[key])
                if current < previous:
                    raise Done(4, 'fail:early_collection')
                previous = current
        if 'collected_at' in fields and 'collection_started_at' not in fields:
            raise Done(4, 'fail:tombstone_time')
        if t.get('deferred_reason') == 'restore_reference':
            fields['deferred_reason'] = 'restore_reference'
        return fields

    def tombstone(self):
        t = self.unwrap(self.ok(self.vmctl('publication-retention', publication=self.v['PUBLICATION'])), 'tombstone')
        return None if t is None else self.retention_fields(t)

    def machine(self, mid):
        # Without --limit or --after MachineInventory aggregates every page.
        result = self.ok(self.vmctl('machines', view='all'))
        items = self.unwrap(result, 'machines')
        if not isinstance(items, list) or 'next_after' in result:
            raise Done(4, 'fail:machines_shape')
        ids, state = set(), None
        for row in items:
            key = row.get('id') if isinstance(row, dict) else None
            if (not isinstance(key, str) or not re.fullmatch(MACHINE_RE, key) or key in ids
                    or row.get('project_id') != self.v['PROJECT'] or not isinstance(row.get('observed_state'), str)
                    or not row['observed_state']):
                raise Done(4, 'fail:machines_shape')
            ids.add(key)
            if key == mid:
                if (row.get('operation_id') != self.doc['r1_operation']
                        or row.get('current_operation_id') != self.doc['r1_operation']):
                    raise Done(4, 'fail:r1_operation')
                state = row['observed_state'] if row['observed_state'] in ('pending', 'running') else 'other'
        self.doc['calls'][-1].update(machine_count=len(ids), r1_state=state)
        return state, ids

    def until(self, what, predicate, bound):
        t0 = self.clock()
        self.deadline = t0 + bound
        try:
            while self.clock() < self.deadline:
                value = predicate()
                now = self.clock()
                if now > self.deadline:
                    return None
                if value:
                    self.doc[what + '_after_s'] = round(now - t0, 1)
                    return value
                self.sleep(min(POLL_S, self.deadline - now))
        finally:
            self.deadline = None
        return None

    def start(self):
        v, run = self.v, self.v['RUN']
        t = self.tombstone()
        if t is not None and not t.get('revoked_at'):
            raise Done(2, 'refused:live_tombstone')
        r1 = self.unwrap(self.ok(self.vmctl('publication-restore', publication=v['PUBLICATION'], request=run + '-a8-r1')), 'machine')
        m1 = r1.get('id') if isinstance(r1, dict) else None
        if not isinstance(m1, str) or not re.fullmatch(MACHINE_RE, m1) or r1.get('observed_state') != 'pending' or r1.get('project_id') != v['PROJECT']:
            raise Done(4, 'fail:r1_not_pending')
        operation = r1.get('operation_id')
        if (not isinstance(operation, str) or not re.fullmatch(MACHINE_RE, operation)
                or operation != r1.get('current_operation_id')):
            raise Done(4, 'fail:r1_operation')
        self.doc['r1_machine'] = m1
        self.doc['r1_operation'] = operation
        deletion = self.ok(self.vmctl('publication-delete', publication=v['PUBLICATION'], request=run + '-a8-d1'))
        self.doc['tombstone'] = self.retention_fields(self.unwrap(deletion, 'tombstone'))
        state, before = self.machine(m1)
        self.doc['r1_state_after_delete'] = state
        if state is None:
            raise Done(4, 'fail:r1_missing')
        if state == 'other':
            raise Done(4, 'fail:r1_unexpected_state')
        if state != 'pending':
            raise Done(3, 'missed:restore_finished')
        r2 = self.vmctl('publication-restore', publication=v['PUBLICATION'], request=run + '-a8-r2')
        if r2['exit'] == 0:
            raise Done(4, 'fail:r2_admitted')
        if r2.get('error') != 'conflict':
            raise Done(4, 'fail:r2_not_conflict')
        _, after = self.machine(m1)
        self.doc['inventory_unchanged'] = before == after
        if after != before:
            raise Done(4, 'fail:r2_added_machine')
        if v['VARIANT'] == 'complete':
            if not self.until('r1_running', lambda: self.machine(m1)[0] == 'running', int(v['WAIT_S'])):
                raise Done(4, 'fail:r1_not_running')
        else:
            self.sleep(min(int(v['WAIT_S']), HELD_OBSERVE_S))
            state, _ = self.machine(m1)
            if state != 'pending':
                raise Done(4, 'fail:r1_not_held')
        t = self.tombstone()
        self.doc['tombstone_after'] = t
        original = self.doc['tombstone']
        if t and (t['operation_id'] != original['operation_id']
                  or epoch_ns(t['grace_until']) != epoch_ns(original['grace_until'])):
            raise Done(4, 'fail:tombstone_changed')
        if not t or t.get('revoked_at') or t.get('collection_started_at') or t.get('collected_at'):
            raise Done(4, 'fail:tombstone_state')
        raise Done(0, 'pass')

    def collected(self):
        t = self.tombstone()
        first = self.doc['tombstone_first']
        previous = self.doc.get('tombstone_last', first)
        self.doc['tombstone_last'] = t
        if (not t or t.get('revoked_at') or epoch_ns(t['grace_until']) != epoch_ns(first['grace_until'])
                or t['operation_id'] != first['operation_id']):
            raise Done(4, 'fail:tombstone_changed')
        for key in ('collection_started_at', 'collected_at'):
            if key in previous and (key not in t or epoch_ns(previous[key]) != epoch_ns(t[key])):
                raise Done(4, 'fail:tombstone_changed')
        return bool(t.get('collected_at'))

    def due(self):
        t = self.tombstone()
        self.doc['tombstone_first'] = t
        if not t or t.get('revoked_at'):
            raise Done(4, 'fail:no_tombstone')
        if epoch_ns(t['grace_until']) > time.time_ns():
            raise Done(2, 'refused:before_grace')
        return t

    def after_grace(self):
        grace, deletion, machine, operation = self.start_receipt()
        t = self.due()
        if t['operation_id'] != deletion or epoch_ns(t['grace_until']) != grace:
            raise Done(4, 'fail:tombstone_changed')
        if self.v['VARIANT'] == 'held':
            if t.get('collection_started_at') or t.get('collected_at'):
                raise Done(4, 'fail:collected_while_held')
            if t.get('deferred_reason') != 'restore_reference':
                raise Done(3, 'missed:not_deferred_yet')
            self.held_operation(machine, operation)
            raise Done(0, 'pass')
        if not self.until('collected', self.collected, int(self.v['WAIT_S'])):
            raise Done(3, 'missed:not_collected_yet')
        raise Done(0, 'pass')

    def start_receipt(self):
        v = self.v
        path = os.path.join(v['EVIDENCE'], 'a8-start-%s.json' % v['RUN'])
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as f:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                    raise ValueError()
                data = f.read(1024 * 1024 + 1)
                if len(data) > 1024 * 1024:
                    raise ValueError()
                receipt = json.loads(data)
        except (OSError, ValueError, RecursionError):
            raise Done(2, 'refused:start_receipt')
        required = dict(driver=self.doc['driver'], version=self.doc['version'], phase='start', variant=v['VARIANT'],
                        project=v['PROJECT'], run=v['RUN'], publication=v['PUBLICATION'],
                        verdict='pass', exit=0, inventory_unchanged=True, r1_state_after_delete='pending')
        if not isinstance(receipt, dict) or any(type(receipt.get(k)) is not type(x) or receipt[k] != x
                                                for k, x in required.items()):
            raise Done(2, 'refused:start_receipt')
        machine, operation = receipt.get('r1_machine'), receipt.get('r1_operation')
        if (not all(isinstance(x, str) and re.fullmatch(MACHINE_RE, x) for x in (machine, operation))
                or ('MACHINE' in v and machine != v['MACHINE'])):
            raise Done(2, 'refused:start_receipt')
        # Both the delete response and the end-of-start observation must
        # describe the same live, uncollected deletion.
        original = None
        for key in ('tombstone', 'tombstone_after'):
            t = receipt.get(key)
            if (not isinstance(t, dict) or t.get('publication_id') != v['PUBLICATION']
                    or not isinstance(t.get('operation_id'), str) or not re.fullmatch(MACHINE_RE, t['operation_id'])
                    or any(k in t for k in ('revoked_at', 'collection_started_at', 'collected_at'))):
                raise Done(2, 'refused:start_receipt')
            try:
                identity = (epoch_ns(t.get('grace_until')), t['operation_id'])
            except ValueError:
                raise Done(2, 'refused:start_receipt')
            if original is not None and original != identity:
                raise Done(2, 'refused:start_receipt')
            original = identity
        return (*original, machine, operation)

    def held_operation(self, machine, expected):
        view = self.ok(self.vmctl('snapshot-recovery'))
        rows = self.unwrap(view, 'restores')
        if (view.get('project_id') != self.v['PROJECT'] or not isinstance(rows, list)
                or not all(isinstance(row, dict) for row in rows)):
            raise Done(2, 'refused:recovery_view')
        matches = [row for row in rows if row.get('machine_id') == machine]
        if len(matches) != 1:
            raise Done(2, 'refused:restore_identity')
        row = matches[0]
        operation = row.get('operation_id')
        if (row.get('publication_id') != self.v['PUBLICATION'] or row.get('state') != 'pending'
                or row.get('reference_held') is not True
                or operation != expected):
            raise Done(2, 'refused:restore_identity')
        if self.v['PHASE'] == 'release':
            action = self.unwrap(self.unwrap(row, 'actions'), 'abort')
            if self.unwrap(action, 'eligible') is not True:
                raise Done(2, 'refused:restore_identity')
        return operation

    def release(self):
        grace, deletion, machine, expected = self.start_receipt()
        t = self.due()
        if (epoch_ns(t['grace_until']) != grace or t['operation_id'] != deletion
                or t.get('deferred_reason') != 'restore_reference'
                or t.get('collection_started_at') or t.get('collected_at')):
            raise Done(2, 'refused:not_deferred_by_restore')
        operation = self.held_operation(machine, expected)
        result = self.ok(self.vmctl('publication-restore-abort', machine=self.v['MACHINE'], request=self.v['RUN'] + '-a8-abort'))
        abort = self.unwrap(result, 'abort')
        if not isinstance(abort, dict) or abort.get('state') not in ('requested', 'drained', 'released'):
            raise Done(4, 'fail:abort_shape')
        command = self.unwrap(abort, 'command')
        if (self.unwrap(command, 'machine_id') != self.v['MACHINE'] or command.get('operation_id') != operation
                or command.get('restore_project_id') != self.v['PROJECT']
                or self.unwrap(self.unwrap(command, 'publication_restore'), 'publication_id') != self.v['PUBLICATION']):
            raise Done(4, 'fail:abort_identity')
        self.doc['abort'] = {'state': abort['state']}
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

#!/usr/bin/env python3
"""M1 follow-on on release N (R2 and the R4 revoke), Mac side, through shapebox.

usage: /usr/bin/python3 -I m1f_live.py <config> <step> [options]

docs/runbooks/m1-follow-on-release-n.md. Every product call is `shapebox user` with
the configured origin, CA and state directory; nothing else is reachable. Each
step writes one record, <LOG_DIR>/m1f/<step>.json, exactly once (O_EXCL), with
its own `outcome` (pass or fail), so every outcome is kept. Steps:

  precheck                  shapebox is the pinned binary; NODE is ready (the
                            inventory view), its maintenance plan is empty,
                            drained and has no retained disk; PROJECT has no
                            live machine; TEMPLATE is manageable there; shapebox
                            holds no request record for RUN's create or delete.
                            A failed precheck refuses (exit 2) and records nothing.
  create                    the one R2 machine (request <RUN>-create).
  running [--wait S]        the create operation succeeded; the machine is
                            running with current runtime evidence on NODE.
  rediscovered cp|node --restarted-at UTC [--wait S]
                            after m1f-restart.sh SIDE=cp (then SIDE=node): a
                            machine observation and a node heartbeat newer than
                            the payload's `restart_at`, with the same machine
                            identity, node, generation, assignment and runtime
                            start, still running and current.
  delete                    delete of exactly the created machine (allowed after
                            any earlier outcome: cleanup is never skipped).
  settled [--wait S]        the delete operation succeeded, the machine is
                            deleted, the node plan is empty, drained and has no
                            retained disk; records the node's reported generation.
  rediscovered helper --restarted-at UTC [--wait S]
                            optional, after settled and m1f-restart.sh
                            SIDE=helper: NODE ready again with a heartbeat after
                            the restart, linux_smoke_current true, the plan still
                            settled; the reported generation is recorded next to
                            the one before.
  result                    writes <LOG_DIR>/m1f/r2.result: `pass` only if every
                            required step passed (and helper, if recorded).
  revoke --node N --confirm N --acknowledge-irreversible
                            R4, IRREVERSIBLE, once: NODE ready, its plan settled,
                            PROJECT without a live machine; then `shapebox user
                            node-revoke --reason decommission`; pass needs the
                            answer {"node_id": NODE, "revoked": true}. A shapebox
                            error or another answer is recorded as `uncertain`;
                            it is never retried. LOG_DIR/m1f/revoke.sent is
                            written (O_EXCL) just before the send: a rerun after
                            a run that died mid-call records `uncertain` and
                            sends nothing.
  revoked [--wait S]        NODE is Revoked in the inventory, and its
                            last_heartbeat does not advance across two reads at
                            least S seconds apart (default 120).
  status                    prints each record's outcome (read-only).

Config: one owner-only file of KEY=VALUE lines (no shell; every key exactly once):
  SHAPEBOX_CLI SHAPEBOX_CLI_SHA ORIGIN CA_FILE ADMIN_STATE USER_STATE PROJECT TEMPLATE NODE RUN LOG_DIR

Exit 0 = the step passed, 1 = it failed (recorded) or shapebox failed (not
recorded), 2 = refused before acting.
"""
import argparse
import calendar
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time

KEYS = ('SHAPEBOX_CLI', 'SHAPEBOX_CLI_SHA', 'ORIGIN', 'CA_FILE', 'ADMIN_STATE', 'USER_STATE', 'PROJECT', 'TEMPLATE', 'NODE', 'RUN', 'LOG_DIR')
HEX = re.compile(r'[0-9a-f]{32}')
STEPS = ('precheck', 'create', 'running', 'rediscovered-cp', 'rediscovered-node', 'delete', 'settled')
OPTIONAL = ('rediscovered-helper',)
IDENTITY = ('id', 'project_id', 'template_id', 'node_id', 'generation', 'assignment_epoch', 'assignment_id',
            'node_generation_sha256', 'runtime_started_at')
SNAPSHOT = IDENTITY + ('desired_state', 'observed_state', 'runtime_current', 'observed_at', 'observed_revision',
                       'current_operation_id')
POLL_S = 5
SHAPEBOX_CLI_TIMEOUT_S = 300


class Refused(Exception):
    pass


class VmError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def utc_now():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def parse_utc(text):
    """Epoch (float) of an RFC 3339 UTC time ("Z" or "+00:00", optional fraction), else None."""
    match = re.fullmatch(r'(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d{1,9})?(Z|\+00:00)', text if isinstance(text, str) else '')
    if match is None:
        return None
    try:
        whole = calendar.timegm(tuple(int(g) for g in match.groups()[:6]) + (0, 0, 0))
    except (ValueError, OverflowError):
        return None
    return whole + (float(match.group(7)) if match.group(7) else 0.0)


def private_file(path, what):
    info = os.lstat(path)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
            '%s is not a private regular file of this user' % what)


def sha256(path):
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def load_config(path):
    require(os.path.isabs(path), 'config path must be absolute')
    try:
        private_file(path, 'the config')
    except FileNotFoundError:
        raise Refused('the config does not exist')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536, 'the config is too large')
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError:
        raise Refused('the config is not ASCII')
    c = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        m = re.fullmatch(r'([A-Z_]+)=(\S+)', line)
        require(m is not None, 'config line %d is not KEY=VALUE' % number)
        key, value = m.groups()
        require(key in KEYS, 'unknown config key %s' % key)
        require(key not in c, 'duplicate config key %s' % key)
        c[key] = value
    missing = [k for k in KEYS if k not in c]
    require(not missing, 'missing config keys: %s' % ','.join(missing))
    for key in ('SHAPEBOX_CLI', 'CA_FILE', 'ADMIN_STATE', 'USER_STATE', 'LOG_DIR'):
        v = c[key]
        require(os.path.isabs(v) and os.path.normpath(v) == v and re.fullmatch(r'[A-Za-z0-9_./-]+', v) is not None,
                '%s must be a clean absolute path' % key)
    require(re.fullmatch(r'[0-9a-f]{64}', c['SHAPEBOX_CLI_SHA']) is not None, 'SHAPEBOX_CLI_SHA must be 64 lowercase hex digits')
    require(re.fullmatch(r'https://127\.0\.0\.1:[1-9][0-9]{3,4}', c['ORIGIN']) is not None,
            'ORIGIN must be https://127.0.0.1:<port> (the tunnel)')
    for key in ('PROJECT', 'TEMPLATE', 'NODE'):
        require(HEX.fullmatch(c[key]) is not None, '%s must be 32 lowercase hex digits' % key)
    require(re.fullmatch(r'm1f-20[0-9]{6}-[a-z0-9]{1,12}', c['RUN']) is not None, 'RUN must be m1f-<YYYYMMDD>-<1..12 [a-z0-9]>')
    require(c['ADMIN_STATE'] != c['USER_STATE'], 'ADMIN_STATE and USER_STATE must differ')
    for key in ('ADMIN_STATE', 'USER_STATE', 'LOG_DIR'):
        try:
            info = os.lstat(c[key])
        except FileNotFoundError:
            raise Refused('%s does not exist' % key)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                '%s is not a private directory of this user' % key)
    try:
        info = os.lstat(c['SHAPEBOX_CLI'])
    except FileNotFoundError:
        raise Refused('SHAPEBOX_CLI does not exist')
    require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o022 == 0, 'SHAPEBOX_CLI is not a regular file writable only by its owner')
    require(sha256(c['SHAPEBOX_CLI']) == c['SHAPEBOX_CLI_SHA'], 'SHAPEBOX_CLI differs from SHAPEBOX_CLI_SHA')
    return c


class Session:
    def __init__(self, c):
        self.c = c
        self.dir = c['LOG_DIR'] + '/m1f'

    # --- product reads and writes, all through shapebox ---------------------------
    def vm(self, role, action, *flags):
        state = self.c['ADMIN_STATE'] if role == 'admin' else self.c['USER_STATE']
        argv = [self.c['SHAPEBOX_CLI'], 'user', action, '--origin', self.c['ORIGIN'], '--ca-file', self.c['CA_FILE'],
                '--state-dir', state] + list(flags)
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=SHAPEBOX_CLI_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            raise VmError('%s %s timed out after %d s' % (role, action, SHAPEBOX_CLI_TIMEOUT_S))
        if result.returncode != 0:
            raise VmError('%s %s exited %d: %s' % (role, action, result.returncode, result.stderr.strip()[-400:]))
        try:
            value = json.loads(result.stdout)
        except ValueError:
            raise VmError('%s %s returned no JSON' % (role, action))
        if not isinstance(value, dict):
            raise VmError('%s %s returned JSON that is not an object' % (role, action))
        return value

    def machines(self):
        rows = self.vm('user', 'machines', '--project', self.c['PROJECT']).get('machines')
        if not isinstance(rows, list) or not all(isinstance(m, dict) and m.get('project_id') == self.c['PROJECT'] for m in rows):
            raise VmError('invalid project inventory')
        return rows

    def node(self):
        rows = self.vm('admin', 'nodes').get('nodes')
        if not isinstance(rows, list):
            raise VmError('invalid node inventory')
        found = [n for n in rows if isinstance(n, dict) and n.get('id') == self.c['NODE']]
        if len(found) != 1:
            raise VmError('NODE is not exactly once in the node inventory')
        return found[0]

    def plan(self):
        plan = self.vm('admin', 'node-maintenance-plan', '--node', self.c['NODE'])
        if plan.get('node_id') != self.c['NODE']:
            raise VmError('maintenance plan names another node')
        return plan

    def operation(self, operation):
        value = self.vm('user', 'operation', '--project', self.c['PROJECT'], '--operation', operation)
        if value.get('ID') != operation:
            raise VmError('operation identity differs')
        return value.get('Status')

    # --- records ----------------------------------------------------------------
    def record_path(self, step):
        return '%s/%s.json' % (self.dir, step)

    def read(self, step):
        path = self.record_path(step)
        try:
            private_file(path, path)
        except FileNotFoundError:
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            try:
                value = json.loads(stream.read(1048576))
            except ValueError:
                raise Refused('%s is not JSON' % path)
        require(isinstance(value, dict) and value.get('step') == step, '%s is not a record of %s' % (path, step))
        return value

    def passed(self, step):
        record = self.read(step)
        return record is not None and record.get('outcome') == 'pass'

    def require_passed(self, *steps):
        for step in steps:
            require(self.passed(step), 'step %s has not passed; stopping (stop-on-failure)' % step)

    def require_new(self, step):
        require(self.read(step) is None, 'step %s is already recorded; a recorded step never runs again' % step)

    def write(self, step, record, path=None):
        record = dict(record, step=step, run=self.c['RUN'], node=self.c['NODE'], recorded_at=utc_now())
        fd = os.open(path or self.record_path(step), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(record, stream, indent=2, sort_keys=True)
            stream.write('\n')
        print(json.dumps(record, sort_keys=True))
        return 0 if record.get('outcome') == 'pass' else 1

    def require_dir(self):
        try:
            info = os.lstat(self.dir)
        except FileNotFoundError:
            raise Refused('LOG_DIR/m1f does not exist; run precheck first')
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                'LOG_DIR/m1f is not a private directory')

    @staticmethod
    def poll(wait, probe):
        """Call probe() until it returns (True, detail) or `wait` seconds pass.

        A VmError during a poll (the CP restarting) is kept and retried."""
        end = time.time() + wait
        errors, detail = [], None
        while True:
            try:
                ok, detail = probe()
                if ok:
                    return True, detail, errors
            except VmError as exc:
                errors = (errors + ['%s %s' % (utc_now(), str(exc)[:300])])[-10:]
            left = end - time.time()
            if left <= 0:
                return False, detail, errors
            time.sleep(min(POLL_S, left))


def live(rows):
    return [m for m in rows if not (m.get('desired_state') == 'deleted' and m.get('observed_state') == 'deleted')]


def snapshot(machine):
    return {k: machine.get(k) for k in SNAPSHOT}


def find(rows, machine_id):
    found = [m for m in rows if m.get('id') == machine_id]
    return found[0] if len(found) == 1 else None


def ready(node):
    return str(node.get('state', '')).lower() == 'ready'


def plan_settled(plan):
    return plan.get('machines') == [] and plan.get('runtime_drained') is True and plan.get('retained_disks') == 0


def plan_view(plan):
    return {k: plan.get(k) for k in ('inventory_state', 'maintenance_mode', 'runtime_drained', 'retained_disks', 'heartbeat_current',
                                      'last_heartbeat', 'reported_generation_sha256')}


def node_view(node):
    return {k: node.get(k) for k in ('state', 'sequence', 'last_heartbeat', 'linux_smoke_current', 'artifact_policy_approved',
                                      'readiness_scope', 'certificate_expires_at')}


def restarted_at_arg(text):
    require(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', text or '') is not None and parse_utc(text) is not None,
            "--restarted-at must be the payload's restart_at, e.g. 2026-12-02T14:02:12Z")
    return parse_utc(text)


def step_precheck(s):
    c = s.c
    require(not os.path.lexists(s.dir), 'LOG_DIR/m1f already exists; a follow-on runs once per RUN')
    names = tuple('request-%s-%s.json' % (c['RUN'], kind) for kind in ('create', 'delete'))
    used = sorted(n for n in os.listdir(c['USER_STATE']) if n.startswith(names))
    require(not used, 'shapebox already holds request records for RUN (%s); use a new RUN' % ','.join(used)[:200])
    try:
        rows = s.machines()
        node = s.node()
        plan = s.plan()
        catalog = s.vm('user', 'templates', '--project', c['PROJECT'])
    except VmError as exc:
        raise Refused('precheck read failed: %s' % exc)
    require(not live(rows), 'PROJECT already has a machine that is not deleted')
    require(ready(node), 'NODE is not ready')
    require(plan_settled(plan), 'NODE maintenance plan is not empty, drained and without retained disks')
    templates = catalog.get('templates')
    require(catalog.get('can_manage') is True and isinstance(templates, list)
            and c['TEMPLATE'] in {t.get('id') for t in templates if isinstance(t, dict)},
            'TEMPLATE is not manageable in PROJECT')
    os.mkdir(s.dir, 0o700)
    os.chmod(s.dir, 0o700)
    return s.write('precheck', {'outcome': 'pass', 'shapebox_sha256': c['SHAPEBOX_CLI_SHA'], 'project_machines': len(rows),
                                'node': node_view(node), 'plan': plan_view(plan)})


def step_create(s):
    c = s.c
    s.require_dir()
    s.require_passed('precheck')
    s.require_new('create')
    request = c['RUN'] + '-create'
    try:
        rows = s.machines()
    except VmError as exc:
        print('m1f_live.py: the inventory read before create failed, nothing recorded: %s' % exc, file=sys.stderr)
        return 1
    require(not live(rows) or os.path.exists('%s/request-%s.json' % (c['USER_STATE'], request)),
            'PROJECT has a live machine and this create was never sent; refusing a second machine')
    try:
        out = s.vm('user', 'create', '--project', c['PROJECT'], '--template', c['TEMPLATE'], '--request', request)
    except VmError as exc:
        print('m1f_live.py: create failed, nothing recorded; rerun the same step to retry request %s: %s' % (request, exc),
              file=sys.stderr)
        return 1
    machine = out.get('machine')
    ok = (isinstance(machine, dict) and HEX.fullmatch(str(machine.get('id', ''))) is not None
          and machine.get('project_id') == c['PROJECT'] and machine.get('template_id') == c['TEMPLATE']
          and HEX.fullmatch(str(machine.get('current_operation_id', ''))) is not None)
    if not ok:
        return s.write('create', {'outcome': 'fail', 'request': request, 'reason': 'create response is not one scoped machine'})
    return s.write('create', {'outcome': 'pass', 'request': request, 'machine_id': machine['id'],
                              'operation_id': machine['current_operation_id']})


def step_running(s, wait):
    c = s.c
    s.require_dir()
    s.require_passed('precheck', 'create')
    s.require_new('running')
    created = s.read('create')
    state = {}

    def probe():
        if not state.get('operation'):
            status = s.operation(created['operation_id'])
            if status in ('failed', 'canceled'):
                state['terminal'] = status
                return True, {'operation': status}
            if status != 'succeeded':
                return False, {'operation': status}
            state['operation'] = status
        rows = s.machines()
        machine = find(rows, created['machine_id'])
        node = s.node()
        detail = {'operation': state['operation'], 'machine': snapshot(machine) if machine else None,
                  'live_machines': len(live(rows)), 'node': node_view(node)}
        ok = (machine is not None and machine.get('desired_state') == 'running' and machine.get('observed_state') == 'running'
              and machine.get('runtime_current') is True and machine.get('node_id') == c['NODE'] and len(live(rows)) == 1
              and ready(node) and parse_utc(machine.get('observed_at')) is not None
              and parse_utc(machine.get('runtime_started_at')) is not None)
        return ok, detail

    ok, detail, errors = s.poll(wait, probe)
    if state.get('terminal'):
        return s.write('running', {'outcome': 'fail', 'reason': 'create operation ' + state['terminal'], 'last': detail,
                                   'poll_errors': errors})
    if not ok:
        return s.write('running', {'outcome': 'fail', 'reason': 'not running with current runtime evidence on NODE within %d s' % wait,
                                   'last': detail, 'poll_errors': errors})
    return s.write('running', {'outcome': 'pass', 'machine': detail['machine'], 'node': detail['node'], 'poll_errors': errors})


def step_rediscovered(s, side, restarted_at, wait):
    c = s.c
    step = 'rediscovered-' + side
    s.require_dir()
    s.require_passed('precheck', 'create', 'running', *(('rediscovered-cp',) if side == 'node' else ()))
    require(s.read('delete') is None, 'the machine is already being deleted; rediscovery of a live machine is over')
    s.require_new(step)
    restarted = restarted_at_arg(restarted_at)
    after = restarted + 1  # restart_at is truncated: evidence counts only from the next second
    before = s.read('running')['machine']
    require(restarted > parse_utc(before['observed_at']), '--restarted-at is not after the running snapshot')
    if side == 'node':
        require(restarted > parse_utc(s.read('rediscovered-cp')['restarted_at']), '--restarted-at is not after the cp restart')
    require(restarted <= time.time() + 600, '--restarted-at is in the future')

    def probe():
        rows = s.machines()
        machine = find(rows, before['id'])
        node = s.node()
        detail = {'machine': snapshot(machine) if machine else None, 'live_machines': len(live(rows)), 'node': node_view(node)}
        if machine is None:
            detail['mismatch'] = ['machine missing from inventory']
            return False, detail
        mismatch = [k for k in IDENTITY if machine.get(k) != before.get(k)]
        if machine.get('desired_state') != 'running' or machine.get('observed_state') != 'running':
            mismatch.append('state')
        if machine.get('runtime_current') is not True:
            mismatch.append('runtime_current')
        if machine.get('node_id') != c['NODE'] or not ready(node):
            mismatch.append('node')
        if len(live(rows)) != 1:
            mismatch.append('live_machines')
        observed = parse_utc(machine.get('observed_at'))
        heartbeat = parse_utc(node.get('last_heartbeat'))
        if observed is None or observed < after:
            mismatch.append('no machine observation after the restart')
        if heartbeat is None or heartbeat < after:
            mismatch.append('no node heartbeat after the restart')
        detail['mismatch'] = mismatch
        return not mismatch, detail

    ok, detail, errors = s.poll(wait, probe)
    record = {'outcome': 'pass' if ok else 'fail', 'side': side, 'restarted_at': restarted_at, 'before': before, 'after': detail,
              'poll_errors': errors}
    if not ok:
        record['reason'] = 'identity/inventory rediscovery not shown within %d s' % wait
    return s.write(step, record)


def step_delete(s):
    c = s.c
    s.require_dir()
    s.require_passed('create')
    s.require_new('delete')
    machine = s.read('create')['machine_id']
    request = c['RUN'] + '-delete'
    try:
        out = s.vm('user', 'delete', '--project', c['PROJECT'], '--machine', machine, '--request', request)
    except VmError as exc:
        print('m1f_live.py: delete failed, nothing recorded; rerun the same step to retry request %s: %s' % (request, exc),
              file=sys.stderr)
        return 1
    deletion = out.get('deletion')
    operation = deletion.get('operation_id') if isinstance(deletion, dict) else None
    if not (isinstance(operation, str) and HEX.fullmatch(operation)):
        return s.write('delete', {'outcome': 'fail', 'request': request, 'machine_id': machine,
                                  'reason': 'delete response has no operation'})
    return s.write('delete', {'outcome': 'pass', 'request': request, 'machine_id': machine, 'operation_id': operation})


def step_settled(s, wait):
    s.require_dir()
    s.require_passed('delete')
    s.require_new('settled')
    deleted = s.read('delete')
    state = {}

    def probe():
        if not state.get('operation'):
            status = s.operation(deleted['operation_id'])
            if status in ('failed', 'canceled'):
                state['terminal'] = status
                return True, {'operation': status}
            if status != 'succeeded':
                return False, {'operation': status}
            state['operation'] = status
        rows = s.machines()
        machine = find(rows, deleted['machine_id'])
        plan = s.plan()
        detail = {'operation': state['operation'], 'machine': snapshot(machine) if machine else None,
                  'live_machines': len(live(rows)), 'plan': plan_view(plan)}
        ok = (machine is not None and machine.get('desired_state') == 'deleted' and machine.get('observed_state') == 'deleted'
              and not live(rows) and plan_settled(plan))
        return ok, detail

    ok, detail, errors = s.poll(wait, probe)
    record = {'outcome': 'pass' if ok and not state.get('terminal') else 'fail', 'last': detail, 'poll_errors': errors}
    if state.get('terminal'):
        record['reason'] = 'delete operation ' + state['terminal']
    elif not ok:
        record['reason'] = 'not settled within %d s' % wait
    return s.write('settled', record)


def step_rediscovered_helper(s, restarted_at, wait):
    s.require_dir()
    s.require_passed('settled')
    s.require_new('rediscovered-helper')
    restarted = restarted_at_arg(restarted_at)
    after = restarted + 1
    settled = s.read('settled')
    require(restarted > parse_utc(settled['recorded_at']), '--restarted-at is not after settled')
    require(restarted <= time.time() + 600, '--restarted-at is in the future')
    generation_before = settled['last']['plan'].get('reported_generation_sha256')

    def probe():
        node = s.node()
        plan = s.plan()
        rows = s.machines()
        detail = {'node': node_view(node), 'plan': plan_view(plan), 'live_machines': len(live(rows))}
        heartbeat = parse_utc(node.get('last_heartbeat'))
        mismatch = []
        if not ready(node):
            mismatch.append('node not ready')
        if node.get('linux_smoke_current') is not True:
            mismatch.append('linux smoke not current')
        if heartbeat is None or heartbeat < after:
            mismatch.append('no node heartbeat after the restart')
        if not plan_settled(plan) or live(rows):
            mismatch.append('plan not settled')
        if not plan.get('reported_generation_sha256'):
            mismatch.append('no reported generation')
        detail['mismatch'] = mismatch
        return not mismatch, detail

    ok, detail, errors = s.poll(wait, probe)
    record = {'outcome': 'pass' if ok else 'fail', 'side': 'helper', 'restarted_at': restarted_at, 'after': detail,
              'generation_before': generation_before, 'generation_after': (detail or {}).get('plan', {}).get('reported_generation_sha256'),
              'poll_errors': errors}
    record['generation_changed'] = record['generation_before'] != record['generation_after']
    if not ok:
        record['reason'] = 'node not ready again after the helper restart within %d s' % wait
    return s.write('rediscovered-helper', record)


def step_result(s):
    s.require_dir()
    s.require_new('r2-result')
    required = list(STEPS) + [step for step in OPTIONAL if s.read(step) is not None]
    failed = [step for step in required if not s.passed(step)]
    rc = s.write('r2-result', {'outcome': 'fail' if failed else 'pass', 'required': required, 'failed_or_missing': failed},
                 path=s.dir + '/r2-result.json')
    fd = os.open(s.dir + '/r2.result', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write('fail\n' if failed else 'pass\n')
    return rc


def step_revoke(s, node_arg, confirm, acknowledged):
    c = s.c
    require(acknowledged, 'revoke needs --acknowledge-irreversible: revocation has no un-revoke')
    require(node_arg == c['NODE'] and confirm == c['NODE'], '--node and --confirm must both equal NODE')
    if not os.path.lexists(s.dir):
        os.mkdir(s.dir, 0o700)
        os.chmod(s.dir, 0o700)
    s.require_dir()
    s.require_new('revoke')
    sent = s.dir + '/revoke.sent'
    if os.path.lexists(sent):
        # An earlier run sent the revoke but stopped before it recorded the answer.
        s.write('revoke', {'outcome': 'uncertain', 'reason': 'an earlier run sent the revoke and recorded no answer; never '
                                                             'retried: run `revoked` to learn the state'})
        return 1
    require(s.read('create') is None or s.passed('settled'), 'the R2 machine was created but is not settled')
    try:
        node = s.node()
        plan = s.plan()
        rows = s.machines()
    except VmError as exc:
        raise Refused('revoke precheck read failed: %s' % exc)
    require(ready(node), 'NODE is not ready')
    require(plan_settled(plan), 'NODE maintenance plan is not empty, drained and without retained disks')
    require(not live(rows), 'PROJECT has a live machine')
    requested = utc_now()
    # Recorded before the send (O_EXCL), so a run that dies mid-call is never sent again.
    fd = os.open(sent, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(requested + '\n')
    try:
        out = s.vm('admin', 'node-revoke', '--node', c['NODE'], '--confirm', c['NODE'], '--reason', 'decommission')
        error = None
    except VmError as exc:
        out, error = None, str(exc)[:400]
    record = {'requested_at': requested, 'node_before': node_view(node), 'plan_before': plan_view(plan)}
    if error is not None:
        record.update(outcome='uncertain', error=error,
                      reason='shapebox did not confirm; never retried: run `revoked` to learn the state')
        s.write('revoke', record)
        return 1
    ok = out.get('node_id') == c['NODE'] and out.get('revoked') is True
    record.update(outcome='pass' if ok else 'uncertain', response={k: out.get(k) for k in ('node_id', 'revoked', 'reason')})
    if not ok:
        record['reason'] = 'shapebox answered without revoked: true for NODE; never retried: run `revoked` to learn the state'
    return s.write('revoke', record)


def step_revoked(s, wait):
    s.require_dir()
    revoke = s.read('revoke')
    require(revoke is not None and revoke.get('outcome') in ('pass', 'uncertain'), 'revoke was not sent')
    s.require_new('revoked')
    try:
        first = s.node()
    except VmError as exc:
        print('m1f_live.py: node read failed, nothing recorded: %s' % exc, file=sys.stderr)
        return 1
    time.sleep(wait)
    try:
        second = s.node()
    except VmError as exc:
        print('m1f_live.py: node read failed, nothing recorded: %s' % exc, file=sys.stderr)
        return 1
    h1, h2 = parse_utc(first.get('last_heartbeat')), parse_utc(second.get('last_heartbeat'))
    checks = {'state_revoked': str(first.get('state')) == 'Revoked' and str(second.get('state')) == 'Revoked',
              'heartbeat_valid': h1 is not None and h2 is not None, 'heartbeat_frozen': h1 is not None and h1 == h2}
    return s.write('revoked', {'outcome': 'pass' if all(checks.values()) else 'fail', 'checks': checks, 'wait_s': wait,
                               'first': node_view(first), 'second': node_view(second)})


def step_status(s):
    s.require_dir()
    for step in STEPS + OPTIONAL + ('r2-result', 'revoke', 'revoked'):
        record = s.read(step)
        print('%-20s %s' % (step, record.get('outcome') if record else 'not run'))
    return 0


def wait_seconds(text):
    if not re.fullmatch(r'[1-9][0-9]{0,3}', text) or int(text) > 1800:
        raise argparse.ArgumentTypeError('wait must be 1..1800 seconds')
    return int(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('config')
    sub = parser.add_subparsers(dest='step')
    sub.required = True
    sub.add_parser('precheck')
    sub.add_parser('create')
    sub.add_parser('running').add_argument('--wait', type=wait_seconds, default=600)
    red = sub.add_parser('rediscovered')
    red.add_argument('side', choices=('cp', 'node', 'helper'))
    red.add_argument('--restarted-at', required=True)
    red.add_argument('--wait', type=wait_seconds, default=300)
    sub.add_parser('delete')
    sub.add_parser('settled').add_argument('--wait', type=wait_seconds, default=600)
    sub.add_parser('result')
    rev = sub.add_parser('revoke')
    rev.add_argument('--node', required=True)
    rev.add_argument('--confirm', required=True)
    rev.add_argument('--acknowledge-irreversible', action='store_true')
    sub.add_parser('revoked').add_argument('--wait', type=wait_seconds, default=120)
    sub.add_parser('status')
    args = parser.parse_args(argv)
    if not sys.flags.isolated:
        print('m1f_live.py: refused: run with python3 -I (isolated mode)', file=sys.stderr)
        return 2
    try:
        s = Session(load_config(args.config))
        if args.step == 'precheck':
            return step_precheck(s)
        if args.step == 'create':
            return step_create(s)
        if args.step == 'running':
            return step_running(s, args.wait)
        if args.step == 'rediscovered':
            if args.side == 'helper':
                return step_rediscovered_helper(s, args.restarted_at, args.wait)
            return step_rediscovered(s, args.side, args.restarted_at, args.wait)
        if args.step == 'delete':
            return step_delete(s)
        if args.step == 'settled':
            return step_settled(s, args.wait)
        if args.step == 'result':
            return step_result(s)
        if args.step == 'revoke':
            return step_revoke(s, args.node, args.confirm, args.acknowledge_irreversible)
        if args.step == 'revoked':
            return step_revoked(s, args.wait)
        return step_status(s)
    except Refused as exc:
        print('m1f_live.py: refused: %s' % exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())

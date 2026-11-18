#!/usr/bin/env python3
"""Persistent M1 follow-on B: live-machine restart and rediscovery, for one rerun.

usage: /usr/bin/python3 -I m1_live.py <config> <step> [options]

Run only after a PASSING workflow run of the same operator config. Every product
call goes through vm.sh (allowlisted vmctl, pinned connection). Each step writes one
record, LOG_DIR/m1/<step>.json, exactly once (O_EXCL), with `outcome` pass or fail,
so every outcome is recorded separately. Steps, in order:

  precheck                  run.rc 0 and a complete WORK_DIR/result.json; no live
                            machine in M1_PROJECT; M1_NODE ready and drained;
                            M1_TEMPLATE manageable; vmctl holds no request record
                            for M1_REQUEST-* yet (a reused name would replay an
                            earlier rerun's create or delete). Creates LOG_DIR/m1. A failed
                            precheck refuses (exit 2) and records nothing.
  create                    vm.sh create of the one M1 machine (request
                            M1_REQUEST-create). A vmctl error records nothing; the
                            same command is an exact idempotent retry.
  running [--wait S]        create operation succeeded; the machine is running with
                            current runtime evidence on M1_NODE. Snapshot recorded.
  rediscovered cp|node --restarted-at UTC [--wait S]
                            after the QGA payload m1-restart-cp.sh (then
                            m1-restart-node.sh): a machine observation and a node
                            heartbeat newer than the payload's restart time (lab02
                            clock, the `date -u` line printed just before
                            `systemctl restart`; whole seconds, so evidence counts
                            only from the next second on), with the same machine identity,
                            node, generation, assignment and runtime start, still
                            running and current. cp must pass before node.
  delete                    vm.sh delete of exactly the created machine (request
                            M1_REQUEST-delete, --confirm repeats its ID). Allowed
                            after any earlier outcome: cleanup is never skipped.
  settled [--wait S]        deletion operation succeeded, machine deleted, node
                            maintenance plan empty, drained and with no retained
                            disk. Then writes LOG_DIR/m1/b.result: `pass` only if
                            every step above passed, else `fail`.
  status                    prints each record's outcome (read-only).

Exit 0 = the step passed, 1 = it failed (recorded) or vmctl failed (not recorded),
2 = refused before acting.
"""
import argparse
import calendar
import json
import os
import re
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
PY = '/usr/bin/python3'
HEX = re.compile(r'[0-9a-f]{32}')
STEPS = ('precheck', 'create', 'running', 'rediscovered-cp', 'rediscovered-node', 'delete', 'settled')
IDENTITY = ('id', 'project_id', 'template_id', 'node_id', 'generation', 'assignment_epoch', 'assignment_id',
            'node_generation_sha256', 'runtime_started_at')
SNAPSHOT = IDENTITY + ('desired_state', 'observed_state', 'runtime_current', 'observed_at', 'observed_revision',
                       'current_operation_id')
POLL_S = 5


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
    match = re.fullmatch(r'(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d{1,9})?(Z|\+00:00)', text or '')
    if match is None:
        return None
    try:
        whole = calendar.timegm(tuple(int(g) for g in match.groups()[:6]) + (0, 0, 0))
    except (ValueError, OverflowError):
        return None
    return whole + (float(match.group(7)) if match.group(7) else 0.0)


def load_config(path):
    result = subprocess.run([PY, '-I', HERE + '/operator_config.py', '--helper', 'm1', path],
                            capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise Refused((result.stderr.strip() or 'operator config refused').replace('refused: ', '', 1))
    return dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)


class Session:
    def __init__(self, config_path, c):
        self.path, self.c = config_path, c
        self.dir = c['LOG_DIR'] + '/m1'

    # --- product reads and writes, all through vm.sh -------------------------------
    def vm(self, role, action, *flags):
        try:
            result = subprocess.run([HERE + '/vm.sh', self.path, role, action] + list(flags),
                                    capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            raise VmError('%s %s timed out after 300 s' % (role, action))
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
        rows = self.vm(self.c['M1_ROLE'], 'machines', '--project', self.c['M1_PROJECT']).get('machines')
        if not isinstance(rows, list) or not all(isinstance(m, dict) and m.get('project_id') == self.c['M1_PROJECT']
                                                 for m in rows):
            raise VmError('invalid project inventory')
        return rows

    def node(self):
        rows = self.vm('admin', 'nodes').get('nodes')
        if not isinstance(rows, list):
            raise VmError('invalid node inventory')
        found = [n for n in rows if isinstance(n, dict) and n.get('id') == self.c['M1_NODE']]
        if len(found) != 1:
            raise VmError('M1_NODE is not exactly once in the node inventory')
        return found[0]

    def plan(self):
        plan = self.vm('admin', 'node-maintenance-plan', '--node', self.c['M1_NODE'])
        if not isinstance(plan, dict):
            raise VmError('invalid maintenance plan')
        return plan

    def operation(self, operation):
        value = self.vm(self.c['M1_ROLE'], 'operation', '--project', self.c['M1_PROJECT'], '--operation', operation)
        if not isinstance(value, dict) or value.get('ID') != operation:
            raise VmError('operation identity differs')
        return value.get('Status')

    # --- records -------------------------------------------------------------------
    def record_path(self, step):
        return '%s/%s.json' % (self.dir, step)

    def read(self, step):
        path = self.record_path(step)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                '%s is not a private regular file' % path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            try:
                return json.loads(stream.read(1048576))
            except ValueError:
                raise Refused('%s is not JSON' % path)

    def passed(self, step):
        record = self.read(step)
        return record is not None and record.get('outcome') == 'pass'

    def require_passed(self, *steps):
        for step in steps:
            require(self.passed(step), 'step %s has not passed; stopping (stop-on-failure)' % step)

    def require_new(self, step):
        require(self.read(step) is None, 'step %s is already recorded; a recorded step never runs again' % step)

    def write(self, step, record, name=None):
        record = dict(record, step=step, recorded_at=utc_now())
        fd = os.open(name or self.record_path(step), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(record, stream, indent=2, sort_keys=True)
            stream.write('\n')
        print(json.dumps(record, sort_keys=True))
        return 0 if record.get('outcome') == 'pass' else 1

    def require_m1_dir(self):
        try:
            info = os.lstat(self.dir)
        except FileNotFoundError:
            raise Refused('LOG_DIR/m1 does not exist; run precheck first')
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                'LOG_DIR/m1 is not a private directory')

    # --- polling -------------------------------------------------------------------
    @staticmethod
    def poll(wait, probe):
        """Call probe() until it returns (True, detail) or `wait` seconds pass.

        VmError during a poll (the CP restarting, a dropped tunnel) is recorded and
        retried; the last detail is returned with ok False on timeout."""
        end = time.time() + wait
        errors, detail = [], None
        while True:
            try:
                ok, detail = probe()
                if ok:
                    return True, detail, errors
            except VmError as exc:
                errors.append('%s %s' % (utc_now(), str(exc)[:300]))
                errors = errors[-10:]
            left = end - time.time()
            if left <= 0:
                return False, detail, errors
            time.sleep(min(POLL_S, left))

    def live_rows(self, rows):
        return [m for m in rows if not (m.get('desired_state') == 'deleted' and m.get('observed_state') == 'deleted')]


def snapshot(machine):
    return {k: machine.get(k) for k in SNAPSHOT}


def plan_settled(plan):
    return plan.get('machines') == [] and plan.get('runtime_drained') is True and plan.get('retained_disks') == 0


def step_precheck(s):
    c = s.c
    require(not os.path.lexists(s.dir), 'LOG_DIR/m1 already exists; follow-on B runs once per passing run')
    # vmctl replays a stored request name instead of acting: a name used before would
    # "create" (or "delete") an earlier rerun's machine. Both names must be unused.
    state = '%s/state-%s' % (c['INSTALL_DIR'], c['M1_ROLE'])
    names = tuple('request-%s-%s.json' % (c['M1_REQUEST'], kind) for kind in ('create', 'delete'))
    used = sorted(name for name in os.listdir(state) if name.startswith(names))  # also <name>.pending
    require(not used, 'vmctl already holds request records for M1_REQUEST (%s); use a new M1_REQUEST'
            % ','.join(used)[:200])
    rc_path = c['LOG_DIR'] + '/run.rc'
    require(os.path.isfile(rc_path) and not os.path.islink(rc_path), 'LOG_DIR/run.rc missing: no workflow run')
    with open(rc_path) as stream:
        require(stream.read(16) == '0\n', 'the workflow run did not exit 0')
    result_path = c['WORK_DIR'] + '/result.json'
    require(os.path.isfile(result_path) and not os.path.islink(result_path), 'WORK_DIR/result.json missing')
    with open(result_path) as stream:
        try:
            result = json.load(stream)
        except ValueError:
            raise Refused('WORK_DIR/result.json is not JSON')
    require(isinstance(result, dict) and result.get('completed') is True and result.get('cleanup_completed') is True
            and result.get('runtime_acceptance') is True and result.get('stage') == 'complete',
            'the workflow run did not pass (result.json is not completed/cleaned/accepted)')
    try:
        rows = s.machines()
        node = s.node()
        plan = s.plan()
        catalog = s.vm(c['M1_ROLE'], 'templates', '--project', c['M1_PROJECT'])
    except VmError as exc:
        raise Refused('precheck read failed: %s' % exc)
    require(not s.live_rows(rows), 'M1_PROJECT already has a machine that is not deleted')
    require(str(node.get('state', '')).lower() == 'ready', 'M1_NODE is not ready')
    require(plan_settled(plan), 'M1_NODE maintenance plan is not empty, drained and without retained disks')
    templates = catalog.get('templates') if isinstance(catalog, dict) else None
    require(isinstance(catalog, dict) and catalog.get('can_manage') is True and isinstance(templates, list)
            and c['M1_TEMPLATE'] in {t.get('id') for t in templates if isinstance(t, dict)},
            'M1_TEMPLATE is not manageable in M1_PROJECT by M1_ROLE')
    os.mkdir(s.dir, 0o700)
    os.chmod(s.dir, 0o700)
    return s.write('precheck', {
        'outcome': 'pass', 'run_stage': result.get('stage'), 'run_id': result.get('run_id'),
        'project_machines': len(rows), 'node_state': node.get('state'), 'node_sequence': node.get('sequence'),
        'plan': {'machines': 0, 'runtime_drained': True, 'retained_disks': 0}})


def step_create(s):
    c = s.c
    s.require_m1_dir()
    s.require_passed('precheck')
    s.require_new('create')
    request = c['M1_REQUEST'] + '-create'
    try:
        out = s.vm(c['M1_ROLE'], 'create', '--project', c['M1_PROJECT'], '--template', c['M1_TEMPLATE'],
                   '--request', request, '--confirm', request)
    except VmError as exc:
        print('m1_live.py: create failed, nothing recorded; rerun the same step to retry request %s: %s'
              % (request, exc), file=sys.stderr)
        return 1
    machine = out.get('machine') if isinstance(out, dict) else None
    ok = (isinstance(machine, dict) and HEX.fullmatch(str(machine.get('id', ''))) is not None
          and machine.get('project_id') == c['M1_PROJECT'] and machine.get('template_id') == c['M1_TEMPLATE']
          and HEX.fullmatch(str(machine.get('current_operation_id', ''))) is not None)
    if not ok:
        return s.write('create', {'outcome': 'fail', 'request': request, 'reason': 'create response is not one scoped machine',
                                  'response': out})
    return s.write('create', {'outcome': 'pass', 'request': request, 'machine_id': machine['id'],
                              'operation_id': machine['current_operation_id']})


def find(rows, machine_id):
    found = [m for m in rows if m.get('id') == machine_id]
    return found[0] if len(found) == 1 else None


def step_running(s, wait):
    c = s.c
    s.require_m1_dir()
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
        live = s.live_rows(rows)
        node = s.node()
        detail = {'operation': state['operation'], 'machine': snapshot(machine) if machine else None,
                  'live_machines': len(live), 'node_state': node.get('state'), 'node_last_heartbeat': node.get('last_heartbeat')}
        ok = (machine is not None and machine.get('desired_state') == 'running' and machine.get('observed_state') == 'running'
              and machine.get('runtime_current') is True and machine.get('node_id') == c['M1_NODE'] and len(live) == 1
              and str(node.get('state', '')).lower() == 'ready' and parse_utc(machine.get('observed_at')) is not None
              and parse_utc(machine.get('runtime_started_at')) is not None)
        return ok, detail

    ok, detail, errors = s.poll(wait, probe)
    if state.get('terminal'):
        return s.write('running', {'outcome': 'fail', 'reason': 'create operation ' + state['terminal'], 'last': detail,
                                   'poll_errors': errors})
    if not ok:
        return s.write('running', {'outcome': 'fail', 'reason': 'not running with current runtime evidence on M1_NODE '
                                   'within %d s' % wait, 'last': detail, 'poll_errors': errors})
    return s.write('running', {'outcome': 'pass', 'machine': detail['machine'], 'node_state': detail['node_state'],
                               'node_last_heartbeat': detail['node_last_heartbeat'], 'poll_errors': errors})


def step_rediscovered(s, side, restarted_at, wait):
    c = s.c
    step = 'rediscovered-' + side
    s.require_m1_dir()
    s.require_passed('precheck', 'create', 'running', *(('rediscovered-cp',) if side == 'node' else ()))
    s.require_new(step)
    restarted = parse_utc(restarted_at)
    require(restarted is not None and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', restarted_at),
            '--restarted-at must be the payload\'s `date -u +%FT%TZ` line, e.g. 2026-11-18T14:02:12Z')
    # `date -u` truncates: the restart happened somewhere in [T, T+1), after the date
    # line. Only evidence from T+1 on is certainly after the restart.
    after = restarted + 1
    before = s.read('running')['machine']
    require(restarted > parse_utc(before['observed_at']),
            '--restarted-at is not after the running snapshot (%s)' % before['observed_at'])
    if side == 'node':
        require(restarted > parse_utc(s.read('rediscovered-cp')['restarted_at']),
                '--restarted-at is not after the control-plane restart')
    require(restarted <= time.time() + 600, '--restarted-at is in the future')

    def probe():
        rows = s.machines()
        machine = find(rows, before['id'])
        node = s.node()
        live = s.live_rows(rows)
        detail = {'machine': snapshot(machine) if machine else None, 'live_machines': len(live),
                  'node_state': node.get('state'), 'node_last_heartbeat': node.get('last_heartbeat'),
                  'node_sequence': node.get('sequence')}
        if machine is None:
            detail['mismatch'] = ['machine missing from inventory']
            return False, detail
        observed = parse_utc(machine.get('observed_at'))
        heartbeat = parse_utc(node.get('last_heartbeat'))
        mismatch = [k for k in IDENTITY if machine.get(k) != before.get(k)]
        if machine.get('desired_state') != 'running' or machine.get('observed_state') != 'running':
            mismatch.append('state')
        if machine.get('runtime_current') is not True:
            mismatch.append('runtime_current')
        if machine.get('node_id') != c['M1_NODE'] or str(node.get('state', '')).lower() != 'ready':
            mismatch.append('node')
        if len(live) != 1:
            mismatch.append('live_machines')
        if observed is None or observed < after:
            mismatch.append('no machine observation after the restart')
        if heartbeat is None or heartbeat < after:
            mismatch.append('no node heartbeat after the restart')
        detail['mismatch'] = mismatch
        return not mismatch, detail

    ok, detail, errors = s.poll(wait, probe)
    record = {'outcome': 'pass' if ok else 'fail', 'side': side, 'restarted_at': restarted_at,
              'before': before, 'after': detail, 'poll_errors': errors}
    if not ok:
        record['reason'] = 'identity/inventory rediscovery not shown within %d s' % wait
    return s.write(step, record)


def step_delete(s):
    c = s.c
    s.require_m1_dir()
    s.require_passed('create')
    s.require_new('delete')
    machine = s.read('create')['machine_id']
    request = c['M1_REQUEST'] + '-delete'
    try:
        out = s.vm(c['M1_ROLE'], 'delete', '--project', c['M1_PROJECT'], '--machine', machine, '--request', request,
                   '--confirm', machine)
    except VmError as exc:
        print('m1_live.py: delete failed, nothing recorded; rerun the same step to retry request %s: %s'
              % (request, exc), file=sys.stderr)
        return 1
    deletion = out.get('deletion') if isinstance(out, dict) else None
    operation = deletion.get('operation_id') if isinstance(deletion, dict) else None
    if not (isinstance(operation, str) and HEX.fullmatch(operation)):
        return s.write('delete', {'outcome': 'fail', 'request': request, 'machine_id': machine,
                                  'reason': 'delete response has no operation', 'response': out})
    return s.write('delete', {'outcome': 'pass', 'request': request, 'machine_id': machine, 'operation_id': operation})


def step_settled(s, wait):
    s.require_m1_dir()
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
                  'live_machines': len(s.live_rows(rows)),
                  'plan': {k: plan.get(k) for k in ('machines', 'runtime_drained', 'retained_disks', 'heartbeat_current')}}
        ok = (machine is not None and machine.get('desired_state') == 'deleted' and machine.get('observed_state') == 'deleted'
              and not s.live_rows(rows) and plan_settled(plan))
        return ok, detail

    ok, detail, errors = s.poll(wait, probe)
    record = {'outcome': 'pass' if ok and not state.get('terminal') else 'fail', 'last': detail, 'poll_errors': errors}
    if state.get('terminal'):
        record['reason'] = 'delete operation ' + state['terminal']
    elif not ok:
        record['reason'] = 'not settled within %d s' % wait
    rc = s.write('settled', record)
    failed = [step for step in STEPS if not s.passed(step)]
    s.write('b-result', {'outcome': 'fail' if failed else 'pass', 'failed_or_missing': failed},
            name=s.dir + '/b-result.json')
    fd = os.open(s.dir + '/b.result', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write('fail\n' if failed else 'pass\n')
    return rc


def step_status(s):
    s.require_m1_dir()
    for step in STEPS:
        record = s.read(step)
        print('%-18s %s' % (step, record.get('outcome') if record else 'not run'))
    path = s.dir + '/b.result'
    print('%-18s %s' % ('b.result', open(path).read().strip() if os.path.isfile(path) else 'not written'))
    return 0


def wait_seconds(text):
    if not re.fullmatch(r'[1-9][0-9]{0,3}', text) or int(text) > 1800:
        raise argparse.ArgumentTypeError('wait must be 1..1800 seconds')
    return int(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('config')
    sub = parser.add_subparsers(dest='step', required=True)
    sub.add_parser('precheck')
    sub.add_parser('create')
    sub.add_parser('running').add_argument('--wait', type=wait_seconds, default=600)
    red = sub.add_parser('rediscovered')
    red.add_argument('side', choices=('cp', 'node'))
    red.add_argument('--restarted-at', required=True)
    red.add_argument('--wait', type=wait_seconds, default=300)
    sub.add_parser('delete')
    sub.add_parser('settled').add_argument('--wait', type=wait_seconds, default=600)
    sub.add_parser('status')
    args = parser.parse_args(argv)
    if not sys.flags.isolated:
        print('m1_live.py: refused: run with /usr/bin/python3 -I (isolated mode)', file=sys.stderr)
        return 2
    try:
        require(os.path.isabs(args.config), 'config path must be absolute')
        s = Session(args.config, load_config(args.config))
        if args.step == 'precheck':
            return step_precheck(s)
        if args.step == 'create':
            return step_create(s)
        if args.step == 'running':
            return step_running(s, args.wait)
        if args.step == 'rediscovered':
            return step_rediscovered(s, args.side, args.restarted_at, args.wait)
        if args.step == 'delete':
            return step_delete(s)
        if args.step == 'settled':
            return step_settled(s, args.wait)
        return step_status(s)
    except Refused as exc:
        print('m1_live.py: refused: %s' % exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())

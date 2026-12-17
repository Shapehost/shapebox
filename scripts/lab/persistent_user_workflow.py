"""Opt-in acceptance on an existing installation, using ordinary user commands only.

No SQL, enrollment, service control or automatic failure cleanup. Browser execution
is an explicit trusted external dependency; absent/invalid proof cannot pass.
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import selectors
import stat
import subprocess
import time
from urllib.parse import urlsplit

from desktop_fixture import browser_checks
from file_stream_browser_fixture import validate_receipt

HEX = re.compile(r'^[0-9a-f]{32}$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')
ROLES = ('operator', 'viewer', 'foreign')

# The package install runs as a detached transient systemd unit in the guest and
# is observed through short execs, so it never depends on one <=30 s guest exec.
INSTALL_BOUND_SECONDS = 600       # runner-side bound from job start to a definite exit
INSTALL_GUEST_MAX_SECONDS = 660   # guest-side RuntimeMaxSec; ends the job after the runner gives up
INSTALL_POLL_SECONDS = 5
INSTALL_MAX_POLLS = 150           # far below the node's 1024 retained exec identities
SHORT_EXEC_MS = 15000
INSTALL_DIR = '/var/lib/agents-cloud-workflow'
UNIT_PROPERTIES = ('Id', 'LoadState', 'ActiveState', 'SubState', 'Result', 'ExecMainCode',
                   'ExecMainStatus', 'InvocationID', 'ExecMainStartTimestampMonotonic',
                   'ExecMainExitTimestampMonotonic')
PENDING_UNIT_STATES = {('activating', 'start'), ('active', 'running'), ('deactivating', 'stop-sigterm'),
                       ('deactivating', 'stop-sigkill'), ('deactivating', 'stop-post'), ('deactivating', 'final-sigterm'),
                       ('deactivating', 'final-sigkill')}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def protected(path, directory=False):
    p = Path(path)
    require(p.is_absolute() and p.resolve() == p, 'Path must be absolute without symlink components')
    s = p.lstat()
    require(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == (0o700 if directory else 0o600), 'Protected path ownership/mode differs')
    require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1, 'Protected path type differs')
    return p


def read_json(path):
    p = protected(path)
    require(p.stat().st_size <= 65536, 'JSON input exceeds bound')
    return json.loads(p.read_text())


def binary(path, expected):
    p = Path(path)
    require(p.is_absolute() and p.resolve() == p and DIGEST.fullmatch(expected), 'Invalid executable binding')
    s = p.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid in (0, os.geteuid()) and not s.st_mode & 0o022 and s.st_mode & 0o111, 'Unsafe executable')
    require(hashlib.sha256(p.read_bytes()).hexdigest() == expected, 'Executable digest differs')
    return p


def load_config(path):
    c = read_json(path)
    keys = {'version', 'origin', 'ca_file', 'vmctl', 'vmctl_sha256', 'browser_executor',
            'browser_executor_sha256', 'profiles', 'project_id', 'foreign_project_id',
            'template_id', 'package', 'package_version', 'deadline_seconds'}
    require(isinstance(c, dict) and c.get('version') in (1, 2), 'Invalid workflow config')
    if c['version'] == 2:
        keys.add('browser_protocol')
        require(c.get('browser_protocol') == 'stdio-v1', 'Unsupported browser protocol')
    require(set(c) == keys, 'Invalid workflow config fields')
    u = urlsplit(c['origin'])
    require(u.scheme == 'https' and u.hostname and not u.username and not u.password and not u.path and not u.query and not u.fragment, 'Exact HTTPS origin required')
    for field in ('project_id', 'foreign_project_id', 'template_id'):
        require(isinstance(c[field], str) and HEX.fullmatch(c[field]), 'Invalid scope identity')
    require(c['project_id'] != c['foreign_project_id'], 'Foreign project must differ')
    require(re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,127}', c['package']) and re.fullmatch(r'[A-Za-z0-9.+:~_-]{1,128}', c['package_version']), 'Explicit package/version required')
    require(type(c['deadline_seconds']) is int and 300 <= c['deadline_seconds'] <= 3600, 'Invalid deadline')
    protected(c['ca_file'])
    binary(c['vmctl'], c['vmctl_sha256'])
    # Refuse unsupported browser execution before creating any machine.
    binary(c['browser_executor'], c['browser_executor_sha256'])
    require(isinstance(c['profiles'], dict) and set(c['profiles']) == set(ROLES), 'Three explicit profiles required')
    states, users = set(), set()
    for profile in c['profiles'].values():
        require(set(profile) == {'state_dir', 'user_id'} and HEX.fullmatch(profile['user_id']), 'Invalid profile binding')
        states.add(str(protected(profile['state_dir'], True)))
        users.add(profile['user_id'])
        protected(str(Path(profile['state_dir']) / 'session.json'))
    require(len(states) == len(users) == 3, 'Profiles must represent distinct users and state directories')
    return c


def save(path, value):
    data = (json.dumps(value, indent=2) + '\n').encode()
    tmp = path.with_name('.' + path.name + '-' + secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
        d = os.open(path.parent, os.O_RDONLY)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        tmp.unlink(missing_ok=True)


def process(argv, payload, timeout):
    require(payload is None or len(payload) <= 32768, 'Command input exceeds bound')
    child = subprocess.Popen(argv, stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    buffers = {'out': bytearray(), 'err': bytearray()}
    limits = {'out': 2 * 1024 * 1024, 'err': 8192}
    end = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        for pipe, name in ((child.stdout, 'out'), (child.stderr, 'err')):
            os.set_blocking(pipe.fileno(), False); selector.register(pipe, selectors.EVENT_READ, name)
        pending = memoryview(payload or b'')
        if child.stdin is not None:
            if pending:
                os.set_blocking(child.stdin.fileno(), False); selector.register(child.stdin, selectors.EVENT_WRITE, 'in')
            else: child.stdin.close()
        try:
            while selector.get_map():
                remaining = end - time.monotonic()
                if remaining <= 0: raise subprocess.TimeoutExpired(argv[0], timeout)
                for key, _ in selector.select(min(remaining, .1)):
                    if key.data == 'in':
                        try: pending = pending[os.write(key.fd, pending):]
                        except BrokenPipeError: pending = memoryview(b'')
                        if not pending: selector.unregister(key.fileobj); key.fileobj.close()
                        continue
                    chunk = os.read(key.fd, min(65536, limits[key.data] - len(buffers[key.data]) + 1))
                    if not chunk:
                        selector.unregister(key.fileobj); key.fileobj.close(); continue
                    require(len(buffers[key.data]) + len(chunk) <= limits[key.data], 'Command output exceeds bound')
                    buffers[key.data].extend(chunk)
            child.wait(timeout=max(.001, end - time.monotonic()))
            return child.returncode, bytes(buffers['out']), bytes(buffers['err'])
        except BaseException:
            # Only this newly created group. No unbounded file spools or drains.
            try: os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            child.wait(timeout=5)
            raise
        finally:
            for pipe in (child.stdin, child.stdout, child.stderr):
                if pipe is not None: pipe.close()


def decode_cli(action, raw, args):
    require(len(raw) <= 2 * 1024 * 1024, 'CLI JSON exceeds bound')
    if action not in ('file-upload', 'file-download'):
        return json.loads(raw)
    decoder, values, text = json.JSONDecoder(), [], raw.decode()
    while text.strip():
        require(len(values) < 2, 'Unexpected extra transfer record')
        value, used = decoder.raw_decode(text.lstrip())
        require(isinstance(value, dict), 'Transfer record must be an object')
        values.append(value); text = text.lstrip()[used:]
    require(values and HEX.fullmatch(values[0].get('id', '')), 'Transfer identity missing')
    flags = dict(zip(map(str, args[::2]), map(str, args[1::2])))
    transfer_id = values[0]['id']; expected_action = 'put' if action == 'file-upload' else 'get'
    for value in values:
        require(value.get('id') == transfer_id and value.get('input') == values[0].get('input'), 'Transfer records changed identity or input')
        require(isinstance(value.get('input'), dict) and value['input'].get('action') == expected_action and value['input'].get('name') == flags.get('--name'), 'Transfer input differs from request')
    terminal = values[-1]; phase = 'committed' if action == 'file-upload' else 'released'
    receipt, command = terminal.get('receipt') or {}, terminal.get('command') or {}
    require(terminal.get('phase') == phase and receipt.get('state') == phase and receipt.get('transfer_id') == transfer_id, 'Transfer terminal receipt missing or mismatched')
    require(command.get('transfer_id') == transfer_id and command.get('project_id') == flags.get('--project') and command.get('machine_id') == flags.get('--machine') and command.get('action') == expected_action and command.get('name') == flags.get('--name'), 'Transfer terminal command scope differs')
    # vmctl validates typed command/descriptor/receipt hashes before emitting them.
    # Here bind its initial metadata and final record, including exact upload replay.
    return terminal


class BrowserWorker:
    """One owned child across phases; all output and lifetime stay bounded."""
    def __init__(self, executable, deadline):
        self.child = subprocess.Popen([executable, '--serve'], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        self.end, self.buffer, self.stderr_bytes = deadline, bytearray(), 0
        self.selector = selectors.DefaultSelector()
        for pipe, name in ((self.child.stdout, 'out'), (self.child.stderr, 'err')):
            os.set_blocking(pipe.fileno(), False); self.selector.register(pipe, selectors.EVENT_READ, name)

    def phase(self, request_path, nonce, timeout):
        return self.exchange({'request': str(request_path), 'receipt_id': nonce}, nonce, timeout)

    def barrier(self, action, nonce, timeout):
        require(action in ('stop', 'delete'), 'Invalid browser lifecycle barrier')
        return self.exchange({'barrier': action, 'receipt_id': nonce}, nonce, timeout)

    def exchange(self, frame, nonce, timeout):
        require(self.child.poll() is None and not self.buffer, 'Browser worker unavailable or unsolicited output')
        # Input is one bounded local pathname/nonce, never credentials or JS code.
        raw = (json.dumps(frame) + '\n').encode()
        require(len(raw) < 4096, 'Browser request frame exceeds bound')
        self.child.stdin.write(raw); self.child.stdin.flush()
        end = min(self.end, time.monotonic() + timeout)
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0: raise subprocess.TimeoutExpired('browser worker', timeout)
            events = self.selector.select(min(remaining, .1))
            for key, _ in events:
                chunk = os.read(key.fd, 8193)
                require(chunk, 'Browser worker ended without acknowledgement')
                if key.data == 'err':
                    self.stderr_bytes += len(chunk)
                    require(self.stderr_bytes <= 8192, 'Browser stderr exceeds bound')
                else:
                    self.buffer.extend(chunk); require(len(self.buffer) <= 8192, 'Browser acknowledgement exceeds bound')
                    if b'\n' in self.buffer:
                        line, trailing = bytes(self.buffer).split(b'\n', 1)
                        require(not trailing, 'Unexpected browser output after acknowledgement')
                        self.buffer.clear()
                        answer = json.loads(line)
                        require(answer == {'receipt_id': nonce, 'completed': True}, 'Browser phase did not complete')
                        return
            require(self.child.poll() is None or events, 'Browser worker exited')

    def close(self, force=False):
        timed_out = False
        try:
            if force and self.child.poll() is None:
                try: os.killpg(self.child.pid, signal.SIGKILL)
                except ProcessLookupError: pass
            if self.child.stdin: self.child.stdin.close()
            try: self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                timed_out = True
                try: os.killpg(self.child.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                self.child.wait(timeout=5)
        finally:
            self.selector.close()
            for p in (self.child.stdout, self.child.stderr): p.close()
        if not force: require(not timed_out and self.child.returncode == 0, 'Browser worker shutdown unverified')


class Workflow:
    def __init__(self, config, work):
        self.c, self.work = config, protected(str(work), True)
        self.report = {'version': 1, 'run_id': secrets.token_hex(16), 'completed': False,
                       'cleanup_completed': False, 'stage': 'preflight', 'steps': [],
                       'installation_retained': True, 'runtime_acceptance': False,
                       'project_id': config['project_id'], 'template_id': config['template_id'],
                       'runner_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                       'vmctl_sha256': config['vmctl_sha256'], 'browser_executor_sha256': config['browser_executor_sha256']}
        self.path = self.work / 'result.json'
        require(not self.path.exists(), 'Existing workflow result must not be overwritten')
        self.end = time.monotonic() + config['deadline_seconds']
        self.machine = None
        self.browser_worker = None

    def seconds(self, maximum=120):
        remaining = int(self.end - time.monotonic())
        require(remaining > 0, 'Workflow deadline exceeded')
        return min(maximum, remaining)

    def stage(self, name):
        self.report['stage'] = name
        save(self.path, self.report)

    def cli(self, action, args=(), role='operator', payload=None, denied=False):
        require(action in {'session', 'projects', 'templates', 'machines', 'create', 'operation', 'exec', 'stop', 'start', 'delete', 'file-upload', 'file-download'}, 'Unsupported workflow command')
        binary(self.c['vmctl'], self.c['vmctl_sha256'])
        seconds = self.seconds()
        argv = [self.c['vmctl'], 'user', action, '--origin', self.c['origin'], '--ca-file', self.c['ca_file'], '--state-dir', self.c['profiles'][role]['state_dir'], '--timeout', str(seconds) + 's', *map(str, args)]
        code, out, err = process(argv, None if payload is None else json.dumps(payload).encode(), seconds + 2)
        self.report['steps'].append({'action': action, 'role': role, 'exit_code': code})
        save(self.path, self.report)
        if denied:
            require(code != 0 and b'API request rejected: unauthorized' in err, 'Expected actual authorization denial')
            return None
        require(code == 0, 'User command failed: ' + action)
        return decode_cli(action, out, list(args))

    def scope(self):
        return ['--project', self.c['project_id']]

    def machine_args(self):
        require(self.machine is not None and HEX.fullmatch(self.machine), 'No admitted owned machine')
        return self.scope() + ['--machine', self.machine]

    def request(self, suffix):
        return self.report['run_id'] + '-' + suffix

    def wait_operation(self, operation):
        require(isinstance(operation, str) and HEX.fullmatch(operation), 'Invalid admitted operation')
        while True:
            v = self.cli('operation', self.scope() + ['--operation', operation])
            require(v.get('ID') == operation, 'Operation identity differs')
            if v.get('Status') == 'succeeded': return
            require(v.get('Status') not in ('failed', 'canceled'), 'Operation terminal failure')
            time.sleep(min(1, self.seconds()))

    def inventory(self):
        rows = self.cli('machines', self.scope()).get('machines')
        require(isinstance(rows, list) and len(rows) <= 1000 and all(v.get('project_id') == self.c['project_id'] and HEX.fullmatch(v.get('id', '')) for v in rows), 'Invalid project inventory')
        return {v['id']: v for v in rows}

    def wait_machine(self, state):
        while True:
            v = self.inventory().get(self.machine)
            if v and v.get('observed_state') == state and (state != 'running' or v.get('runtime_current') is True): return v
            time.sleep(min(1, self.seconds()))

    def confirm_lifecycle(self, action, launch, admission=None):
        """Bind the observed state to this run's admitted operation and incarnation."""
        state = {'create': 'running', 'stop': 'stopped', 'start': 'running', 'delete': 'deleted'}[action]
        current = launch['current_operation_id']
        if state == 'running':
            operation = current
        else:
            operation = admission['operation_id']
            require(admission.get('machine_id') == self.machine and admission.get('create_operation_id') == current,
                    'Lifecycle admission targets another incarnation')
        observations = self.report.setdefault('lifecycle', {})
        require(all(v['operation_id'] != operation for v in observations.values()), 'Lifecycle operation reused')
        self.wait_operation(operation)
        row = self.wait_machine(state)
        generation = launch['generation']
        require(type(generation) is int and generation > 0 and type(row.get('generation')) is int
                and row['generation'] == generation and row.get('template_id') == self.c['template_id']
                and row.get('operation_id') == launch['operation_id'] and row.get('current_operation_id') == current
                and row.get('lifecycle_operation_id') == operation and row.get('desired_state') == state,
                'Observed machine differs from admitted lifecycle')
        observations[action] = {'operation_id': operation, 'current_operation_id': current,
                                'generation': generation, 'observed_state': state}
        save(self.path, self.report)
        return row

    def guest_boot(self, phase):
        boot = self.execute(['/bin/cat', '/proc/sys/kernel/random/boot_id'], 'boot-' + phase)
        require(re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n?', boot),
                'Invalid guest boot identity')
        return boot.rstrip('\n')

    def execute(self, argv, suffix, timeout_ms=30000):
        value = self.cli('exec', self.machine_args() + ['--request', self.request(suffix), '--command-stdin', '--wait=true', '--interval', '1s'], payload={'argv': argv, 'env': [], 'cwd': '/', 'timeout_ms': timeout_ms, 'max_output_bytes': 16384})
        r = value.get('result') or {}
        require(value.get('status') == 'completed' and r.get('exit_code') == 0 and r.get('timed_out') is False and r.get('truncated') is False, 'Guest execution incomplete')
        return base64.b64decode(r.get('stdout', ''), validate=True).decode()

    def browser(self, phase, generation):
        self.stage('browser_' + phase)
        required = set(browser_checks(phase)) if phase != 'deleted' else {'lifecycle_stream_closed', 'deleted_machine_attach_denied', 'executor_owned_sessions_closed'}
        if phase != 'deleted': required |= {'terminal_authenticated', 'file_upload_download_hash', 'cross_project_attach_denied', 'cross_project_ticket_denied', 'cross_project_terminal_ticket_denied', 'cross_project_terminal_attach_denied', 'package_version_visible', 'data_marker_visible'}
        binding = {'project_id': self.c['project_id'], 'machine_id': self.machine, 'generation': generation, 'phase': phase, 'receipt_id': secrets.token_hex(16)}
        request_path = self.work / (phase + '-browser-request.json')
        receipt_path = self.work / (phase + '-browser-receipt.json')
        require(not request_path.exists() and not receipt_path.exists(), 'Browser proof path already exists')
        save(request_path, dict(binding, origin=self.c['origin'], ca_file=self.c['ca_file'], profiles=self.c['profiles'], foreign_project_id=self.c['foreign_project_id'], package=self.c['package'], package_version=self.c['package_version'], marker=self.report['run_id'], data_path=self.report['data_path'], file_name='workflow-' + self.report['run_id'], file_sha256=self.report['file_sha256'], file_bytes=65536, required_checks=sorted(required), receipt_path=str(receipt_path)))
        binary(self.c['browser_executor'], self.c['browser_executor_sha256'])
        if self.c['version'] == 2:
            if self.browser_worker is None:
                self.browser_worker = BrowserWorker(self.c['browser_executor'], self.end)
            self.browser_worker.phase(request_path, binding['receipt_id'], self.seconds(900))
        else:
            code, _, _ = process([self.c['browser_executor'], '--request', str(request_path)], None, self.seconds(900))
            require(code == 0, 'Browser executor failed')
        receipt = read_json(str(receipt_path))
        validate_receipt(receipt, binding, required)
        self.report.setdefault('browser', {})[phase] = receipt
        save(self.path, self.report)

    def run(self):
        try:
            self.stage('identities')
            for role in ROLES:
                user = self.cli('session', role=role).get('user', {})
                require(user.get('id') == self.c['profiles'][role]['user_id'] and user.get('platform_admin') is False, 'Expected bound non-administrator session')
                projects = self.cli('projects', role=role)['projects']
                roles = {p['id']: p['role'] for p in projects}
                if role == 'foreign': require(self.c['project_id'] not in roles and self.c['foreign_project_id'] in roles, 'Foreign profile is not isolated')
                else: require(roles.get(self.c['project_id']) == role, 'Expected exact project role')
            catalog = self.cli('templates', self.scope())
            require(catalog.get('can_manage') is True and self.c['template_id'] in {t['id'] for t in catalog['templates']}, 'Template unavailable')
            baseline = self.inventory()
            self.stage('create_pending')
            self.report['create_request'] = self.request('create'); save(self.path, self.report)
            created = self.cli('create', self.scope() + ['--template', self.c['template_id'], '--request', self.report['create_request']])['machine']
            require(HEX.fullmatch(created.get('id', '')) and created['id'] not in baseline and created.get('project_id') == self.c['project_id'] and created.get('template_id') == self.c['template_id'], 'Create did not return a fresh scoped machine')
            self.machine = created['id']; self.report['machine_id'] = self.machine; save(self.path, self.report)
            require(created['operation_id'] == created['current_operation_id'], 'Create incarnation differs')
            first = self.confirm_lifecycle('create', created)
            self.report['first_generation'] = first['generation']
            self.stage('software_and_data')
            self.install_package()
            self.report['data_path'] = '/data/workflow-' + self.report['run_id']
            marker = self.report['run_id']
            self.execute(['/bin/sh', '-c', 'set -eu; printf %s "$1" > "$2"; sync', 'sh', marker, self.report['data_path']], 'data-write')
            first_boot = self.guest_boot('initial')
            self.report['guest_boot_ids'] = {'initial': first_boot}
            self.check_persistence('initial')
            self.cli('machines', self.scope(), role='foreign', denied=True)
            self.browser('initial', first['generation'])
            self.stage('reconnected_persistence')
            self.report['guest_boot_ids']['reconnected'] = self.guest_boot('reconnected')
            require(self.report['guest_boot_ids']['reconnected'] == first_boot, 'Guest boot changed across reconnect')
            self.check_persistence('reconnected')
            self.stage('cold_restart')
            if self.browser_worker is not None:
                self.browser_worker.barrier('stop', secrets.token_hex(16), self.seconds(30))
                self.report['browser_live_before_stop'] = True; save(self.path, self.report)
            stopped = self.cli('stop', self.machine_args() + ['--request', self.request('stop')])['stop']
            self.confirm_lifecycle('stop', created, stopped)
            started = self.cli('start', self.machine_args() + ['--request', self.request('start')])['machine']
            require(started.get('id') == self.machine and started.get('project_id') == self.c['project_id']
                    and started.get('operation_id') == created['operation_id']
                    and started.get('generation') == first['generation'] + 1, 'Cold incarnation differs')
            second = self.confirm_lifecycle('start', started)
            second_boot = self.guest_boot('cold')
            self.report['guest_boot_ids']['cold'] = second_boot
            require(second_boot != first_boot, 'Cold boot identity unchanged')
            self.check_persistence('cold'); self.browser('cold_restart', second['generation'])
            self.stage('owned_cleanup')
            if self.browser_worker is not None:
                self.browser_worker.barrier('delete', secrets.token_hex(16), self.seconds(30))
                self.report['browser_live_before_delete'] = True; save(self.path, self.report)
            # This target only comes from the fresh create response. No inventory
            # sweep and no cleanup on uncertain or failed acceptance.
            deleted = self.cli('delete', self.machine_args() + ['--request', self.request('delete')])['deletion']
            self.confirm_lifecycle('delete', started, deleted)
            self.report['machine_deletion_observed'] = True; save(self.path, self.report)
            self.browser('deleted', second['generation'])
            if self.browser_worker is not None:
                worker, self.browser_worker = self.browser_worker, None
                worker.close()
            final_user = self.cli('session')['user']
            require(final_user.get('id') == self.c['profiles']['operator']['user_id'] and final_user.get('platform_admin') is False, 'Persistent user session lost after cleanup')
            self.report['installation_session_verified_after_cleanup'] = True
            self.report.update(completed=True, cleanup_completed=True, runtime_acceptance=True, stage='complete', cleanup_scope='normal API deletion of exact created machine; no independent host-resource audit')
            save(self.path, self.report)
        except BaseException as exc:
            self.report.update(completed=False, runtime_acceptance=False, evidence_retained=True, machine_may_remain=not self.report.get('machine_deletion_observed', False), failure_type=type(exc).__name__)
            self.report['failure_reason'] = str(exc)[:256] if isinstance(exc, RuntimeError) else type(exc).__name__
            save(self.path, self.report)
            raise
        finally:
            if self.browser_worker is not None:
                self.browser_worker.close(force=True)

    def package_status(self, suffix):
        """Exact dpkg status/version, or 'absent' when dpkg knows no such package.

        Only dpkg-query's "not found" status (1) means absent; a fatal query
        error (2, e.g. database access) or a missing tool fails the exec.
        """
        out = self.execute(['/bin/sh', '-c', 'dpkg-query -W -f="\\${Status}\\t\\${Version}" -- "$1" 2>/dev/null && exit 0; [ $? -eq 1 ] && printf absent', 'sh', self.c['package']], suffix, SHORT_EXEC_MS)
        if out == 'absent': return {'status': 'absent', 'version': ''}
        fields = out.split('\t')
        require(len(fields) == 2 and re.fullmatch(r'[a-z]+ [a-z]+ [a-z-]+', fields[0]) and len(out) <= 256, 'Unrecognized dpkg package status')
        return {'status': fields[0], 'version': fields[1]}

    def unit_state(self, unit, suffix):
        out = self.execute(['/usr/bin/systemctl', 'show', '--no-pager', '--property=' + ','.join(UNIT_PROPERTIES), '--', unit], suffix, SHORT_EXEC_MS)
        state = {}
        for line in out.splitlines():
            key, sep, value = line.partition('=')
            require(sep and key in UNIT_PROPERTIES and key not in state and len(value) <= 128, 'Unrecognized job status output')
            state[key] = value
        require(set(state) == set(UNIT_PROPERTIES) and state['Id'] == unit, 'Incomplete job status output')
        return state

    def install_package(self):
        """Install the exact initially-absent version through a detached guest job.

        Guest exec is bounded at 30 s and kills its process group on exit, so the
        install runs as a transient systemd unit owned by the guest's PID 1 and is
        observed through short execs. One attempt: no source update, no retry, and
        no cleanup of the job or machine on failure.
        """
        package, version = self.c['package'], self.c['package_version']
        unit = 'agents-cloud-workflow-install-' + self.report['run_id'] + '.service'
        job_dir = INSTALL_DIR + '/' + self.report['run_id']
        record = self.report['package_install'] = {
            'mechanism': 'systemd-run transient unit polled with short execs', 'job_id': unit, 'job_dir': job_dir,
            'package': package, 'requested_version': version, 'bound_seconds': INSTALL_BOUND_SECONDS,
            'guest_runtime_max_seconds': INSTALL_GUEST_MAX_SECONDS, 'poll_interval_seconds': INSTALL_POLL_SECONDS,
            'polls': 0, 'states': {}}
        initial = record['initial'] = self.package_status('package-absent')
        save(self.path, self.report)
        require(initial['status'] == 'absent' or re.fullmatch(r'[a-z]+ ok (?:not-installed|config-files)', initial['status']), 'Package already present; refusing install')
        # Record the job identity before dispatch: a lost start response may still
        # have started it, and no second start is attempted.
        record['start_requested_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        save(self.path, self.report)
        started = time.monotonic()
        self.execute(['/bin/sh', '-c',
                      'set -eu; umask 077; [ -d /run/systemd/system ]; '
                      '[ ! -L "$1" ]; mkdir -p -m 0700 "$1"; [ ! -L "$1" ]; [ "$(stat -c %u:%a "$1")" = 0:700 ]; mkdir -m 0700 "$2"; '
                      'exec /usr/bin/systemd-run --quiet --unit="$3" --description="agents-cloud workflow package install" '
                      '--service-type=exec --remain-after-exit -p RuntimeMaxSec="$4" -p StandardInput=null '
                      '-p StandardOutput=file:"$2"/apt.log -p StandardError=inherit --setenv=DEBIAN_FRONTEND=noninteractive '
                      '-- /usr/bin/apt-get -y --no-install-recommends install "$5"',
                      'sh', INSTALL_DIR, job_dir, unit, str(INSTALL_GUEST_MAX_SECONDS), package + '=' + version],
                     'package-install-start', SHORT_EXEC_MS)
        # Preserve sub-millisecond margins for offline review at the strict deadline.
        record['start_seconds'] = time.monotonic() - started
        save(self.path, self.report)
        end = started + INSTALL_BOUND_SECONDS
        invocation = None
        while True:
            elapsed = time.monotonic() - started
            if elapsed >= INSTALL_BOUND_SECONDS:
                record['elapsed_seconds'] = elapsed
                save(self.path, self.report)
                raise RuntimeError('Package install job did not finish within bound')
            require(record['polls'] < INSTALL_MAX_POLLS, 'Package install job poll limit reached')
            record['polls'] += 1
            state = self.unit_state(unit, 'package-install-poll-' + str(record['polls']))
            record['elapsed_seconds'] = time.monotonic() - started
            key = state['ActiveState'] + '/' + state['SubState']
            record['states'][key] = record['states'].get(key, 0) + 1
            record['last_state'] = state
            save(self.path, self.report)
            require(record['elapsed_seconds'] < INSTALL_BOUND_SECONDS, 'Package install job did not finish within bound')
            require(state['LoadState'] == 'loaded', 'Package install job vanished')
            require(re.fullmatch(r'[0-9a-f]{32}', state['InvocationID']) and invocation in (None, state['InvocationID']), 'Package install job identity changed')
            invocation = record['invocation_id'] = state['InvocationID']
            if (state['ActiveState'], state['SubState']) not in PENDING_UNIT_STATES: break
            time.sleep(max(0, min(INSTALL_POLL_SECONDS, end - time.monotonic(), self.seconds())))
        # Definite outcome only: a normal process exit with a recorded status.
        definite = state['ExecMainCode'] == '1' and re.fullmatch(r'[0-9]{1,3}', state['ExecMainStatus'])
        record['result'] = state['Result']
        record['exit_code'] = int(state['ExecMainStatus']) if definite else None
        start_us, exit_us = state['ExecMainStartTimestampMonotonic'], state['ExecMainExitTimestampMonotonic']
        if start_us.isdigit() and exit_us.isdigit() and 0 < int(start_us) <= int(exit_us):
            record['guest_job_seconds'] = round((int(exit_us) - int(start_us)) / 1e6, 3)
        save(self.path, self.report)
        record['evidence'] = self.execute(['/bin/sh', '-c',
                                           'printf "apt.log (last 6 KiB):\\n"; tail -c 6144 "$1/apt.log" 2>/dev/null | LC_ALL=C tr -cd "\\11\\12\\15\\40-\\176"; '
                                           'printf "\\ndpkg.log (%s):\\n" "$2"; grep -F " $2:" /var/log/dpkg.log 2>/dev/null | tail -n 24 | tail -c 4096 | LC_ALL=C tr -cd "\\11\\12\\15\\40-\\176"; true',
                                           'sh', job_dir, package], 'package-install-evidence', SHORT_EXEC_MS)
        save(self.path, self.report)
        require(not definite or record['exit_code'] == 0, 'Package install job exited nonzero: ' + str(record['exit_code']))
        require(definite and (state['ActiveState'], state['SubState'], state['Result']) == ('active', 'exited', 'success'), 'Package install job has no definite success: ' + state['ActiveState'] + '/' + state['SubState'] + '/' + state['Result'])
        final = record['final'] = self.package_status('package-installed')
        save(self.path, self.report)
        require(final['status'] == 'install ok installed', 'Package not installed after job success')
        require(final['version'] == version, 'Installed package version differs')

    def guest_storage(self, phase):
        # GNU stat without -L reports each final component itself. Compare
        # filesystem st_dev with the guest block nodes' st_rdev, never host IDs.
        name = 'workflow-' + self.report['run_id']
        paths = ['/dev/vda', '/dev/vdb', '/', '/data', '/data/workspace',
                 '/data/.agents-cloud-file-stream', '/data/' + name, '/data/workspace/' + name]
        output = self.execute(['/usr/bin/stat', '-c', '%f %d %r', '--', *paths], 'storage-' + phase)
        require(re.fullmatch(r'(?:[0-9a-f]{4} [0-9]{1,20} [0-9]{1,20}\n){8}', output),
                'Malformed guest storage observation')
        devices = {}
        for path, line in zip(paths, output.splitlines()):
            mode, dev, rdev = line.split()
            kind = stat.S_IFMT(int(mode, 16))
            expected = stat.S_IFDIR
            if path.startswith('/dev/'):
                expected = stat.S_IFBLK
            elif path.endswith(name):
                expected = stat.S_IFREG
            require(kind == expected, 'Unexpected guest storage object')
            devices[path] = int(rdev if kind == stat.S_IFBLK else dev)
        root, data = devices['/dev/vda'], devices['/dev/vdb']
        require(0 < root < 2**64 and 0 < data < 2**64 and root != data and devices['/'] == root
                and all(devices[path] == data for path in paths[3:]), 'Guest storage placement differs')
        return devices

    def check_persistence(self, phase):
        package = self.package_status('package-' + phase)
        require(package['status'] == 'install ok installed', 'Package no longer installed')
        require(package['version'] == self.c['package_version'], 'Installed package version differs')
        require(self.execute(['/bin/cat', self.report['data_path']], 'marker-' + phase) == self.report['run_id'], 'Persistent marker differs')
        if phase == 'initial':
            payload = self.work / 'upload.bin'; payload.write_bytes(secrets.token_bytes(65536)); payload.chmod(0o600)
            self.report['file_sha256'] = hashlib.sha256(payload.read_bytes()).hexdigest()
            uploaded = self.cli('file-upload', self.machine_args() + ['--request', self.request('upload'), '--name', 'workflow-' + self.report['run_id'], '--input', payload])
            require(uploaded.get('phase') == 'committed', 'Upload not committed')
        devices = self.guest_storage(phase)
        if phase == 'reconnected':
            require(devices == self.report['persistence']['initial']['guest_devices'], 'Guest storage changed on reconnect')
        target = self.work / ('download-' + phase + '.bin')
        downloaded = self.cli('file-download', self.machine_args() + ['--request', self.request('download-' + phase), '--name', 'workflow-' + self.report['run_id'], '--output', target])
        require(downloaded.get('phase') == 'released' and hashlib.sha256(protected(str(target)).read_bytes()).hexdigest() == self.report['file_sha256'], 'Download hash/release differs')
        self.report.setdefault('persistence', {})[phase] = {'package_version': package['version'], 'package_status': package['status'], 'marker_verified': True, 'guest_devices': devices, 'file_sha256': self.report['file_sha256']}
        save(self.path, self.report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--work-dir', required=True, help='new absolute owner-private output directory')
    args = parser.parse_args()
    path = Path(args.work_dir)
    require(path.is_absolute() and path.parent.resolve() == path.parent, 'Unsafe work directory')
    path.mkdir(mode=0o700)  # exclusive: a previous/uncertain run cannot be replaced
    with (path / 'run.lock').open('x') as lock:
        os.chmod(lock.name, 0o600); fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            config = load_config(args.config)
            Workflow(config, path).run()
        except BaseException as exc:
            if not (path / 'result.json').exists():
                save(path / 'result.json', {'version': 1, 'completed': False, 'stage': 'config_preflight', 'remote_actions_started': False, 'failure_type': type(exc).__name__, 'failure_reason': str(exc)[:256] if isinstance(exc, RuntimeError) else type(exc).__name__})
            print(json.dumps({'completed': False, 'report': str(path / 'result.json')}))
            raise SystemExit(1)
    print(json.dumps({'completed': True, 'report': str(path / 'result.json')}))


if __name__ == '__main__':
    main()

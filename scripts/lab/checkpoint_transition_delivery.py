"""Opt-in, same-unit installed CLI delivery; never stops the root helper.

The temporary node override preserves credential and state-directory bindings.
A crash retains the receipt/override; --recover restores only recognized owned
state and never retries the CLI. This is lab tooling, not an installer upgrade.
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
import selectors
import signal
import stat
import subprocess
import time

NODE = 'agents-cloud-node.service'
HELPER = 'agents-cloud-helper.service'
UNIT = Path('/etc/systemd/system') / NODE
OVERRIDE = Path('/run/systemd/system') / (NODE + '.d') / '95-m5-delivery.conf'
CONFIG = '/run/credentials/' + NODE + '/node.json'
HEX = re.compile(r'^[0-9a-f]{32}$')
SHA = re.compile(r'^[0-9a-f]{64}$')
PHASES = {'transition-observation', 'transition-collect', 'transition-cleanup',
          'transition-ambiguous', 'transition-terminal', 'transition-disposal',
          'transition-ambiguous-disposal', 'transition-predecessor-disposal'}
PROPERTIES = ('FragmentPath', 'DropInPaths', 'LoadCredential', 'BindPaths',
              'ExecStart', 'Type', 'Restart', 'MainPID', 'ActiveState', 'SubState',
              'InvocationID', 'ControlGroup', 'ExecMainCode', 'ExecMainStatus', 'Result',
              'ExecMainStartTimestampMonotonic', 'NRestarts')
BINDINGS = ('FragmentPath', 'LoadCredential', 'BindPaths')
EXIT = ('ExecMainCode', 'ExecMainStatus', 'Result', 'InvocationID', 'ExecMainStartTimestampMonotonic')
EXEC_WAIT = 10
# A restored daemon must still be the same running process this long after its
# exec: a daemon that dies right after starting is a stop, not a restore.
DAEMON_SETTLE = 2


# --- Begin stdlib-only primitives copied from persistent_user_workflow.py. ---
# This file imports no local module, so it runs under `python3 -I` from a sealed
# directory (no script-directory or environment import path). A parity test
# (test_m5_delivery_payloads.py) keeps these definitions equal to the source.
DIGEST = re.compile(r'^[0-9a-f]{64}$')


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
# --- End copied primitives. ---


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def ctl(*args):
    code, out, _ = process(['/usr/bin/systemctl', *args], None, 45)
    require(code == 0, 'systemctl operation failed; retained state requires inspection')
    return out.decode()


def reset_start_limit():
    """Clear the node unit's start-rate counter right before a start we issue.

    The installed unit allows 5 starts in 300 s and every delivery starts it
    twice (the oneshot, then the daemon). While the unit stays loaded (enabled,
    or referenced), the counter survives daemon-reload (verified on systemd 255
    and 257), so a third delivery within 300 s, the I.2-I.5 chain, would have
    its daemon restore refused with start-limit-hit. `reset-failed` is the only
    reset. It is called only with no node process and after the previous exit
    is durably recorded. A unit that is not loaded has no counter.

    The reset never hides a crash loop: an explicit start or reset-failed sets
    NRestarts to 0 and each automatic restart increments it (systemd 255 and
    257), so run() refuses a daemon that systemd restarted on its own since its
    last start, before anything changes, and restore() checks the started
    daemon is a fresh start. The wrapper itself never retries a start."""
    code, _, err = process(['/usr/bin/systemctl', 'reset-failed', NODE], None, 45)
    require(code == 0 or b'not loaded' in err, 'systemctl reset-failed failed; retained state requires inspection')


def show(unit):
    raw = ctl('show', unit, '--property=' + ','.join(PROPERTIES))
    value = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    require(set(value) == set(PROPERTIES), 'Incomplete service properties')
    return value


def credentials():
    """The node unit's effective LoadCredential list, typed.

    `systemctl show` prints LoadCredential as "[unprintable]" (systemd 255 and
    257), so its text can neither show an added credential nor a changed one."""
    code, raw, _ = process(['/usr/bin/busctl', '--json=short', 'get-property', 'org.freedesktop.systemd1',
                            '/org/freedesktop/systemd1/unit/agents_2dcloud_2dnode_2eservice',
                            'org.freedesktop.systemd1.Service', 'LoadCredential'], None, 30)
    require(code == 0 and len(raw) <= 65536, 'Effective credentials unavailable')
    value = json.loads(raw)
    require(type(value) is dict and set(value) == {'type', 'data'} and value['type'] == 'a(ss)' and type(value['data']) is list and
            all(type(row) is list and len(row) == 2 and all(type(v) is str for v in row) for row in value['data']), 'Invalid typed credentials')
    return sorted(value['data'])


def unit_bytes():
    require(UNIT.resolve() == UNIT, 'Unit path is not canonical')
    st = UNIT.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and not st.st_mode & 0o022 and st.st_size <= 65536, 'Unsafe unit file')
    return UNIT.read_bytes()


def identity(unit, executable=None):
    s = show(unit)
    require(s['ActiveState'] == 'active' and s['SubState'] == 'running' and int(s['MainPID']) > 0, 'Service is not running')
    p = Path('/proc') / s['MainPID']
    if executable is not None:
        # A Type=simple start returns after fork. Until systemd's executor execs
        # the unit's binary (systemd >= 255), /proc/<pid>/exe is the executor.
        # Wait a bounded time for the exec of exactly this process.
        end = time.monotonic() + EXEC_WAIT
        while True:
            try: exe = os.readlink(p / 'exe')
            except FileNotFoundError: raise RuntimeError('Service main process exited') from None
            if exe == executable: break
            require(time.monotonic() < end, 'Service executable differs')
            time.sleep(.05)
        require(show(unit)['MainPID'] == s['MainPID'], 'Service main process changed')
    try:
        fields = (p / 'stat').read_text().rsplit(')', 1)[1].split()
        exe = os.readlink(p / 'exe')
        binary_sha256 = digest((p / 'exe').read_bytes())
    except (FileNotFoundError, ProcessLookupError):
        raise RuntimeError('Service main process exited') from None
    if executable is not None:
        require(exe == executable, 'Service executable differs')
    fragment = Path(s['FragmentPath'])
    require(fragment.resolve() == fragment and fragment.is_absolute(), 'Unsafe service fragment')
    st = fragment.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022 and st.st_size <= 65536 and s['DropInPaths'] == '', 'Unsupported helper/service definition')
    return {k: s[k] for k in ('MainPID', 'InvocationID', 'ControlGroup')} | {'start_ticks': fields[19], 'executable': exe, 'binary_sha256': binary_sha256, 'unit_sha256': digest(fragment.read_bytes()), 'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}


def arguments(c):
    command, q = c['command'], c['arguments']
    require(isinstance(q, dict), 'Typed arguments required')
    if command == 'checkpoint-transition-evidence':
        require(set(q) == {'input_file'}, 'Evidence selectors required')
        protected(q['input_file'])
        require(Path(q['input_file']).stat().st_size <= 65536, 'Evidence input exceeds bound')
        return ['--input-file', '/run/credentials/' + NODE + '/transition-input.json']
    if command == 'checkpoint-transition-accept':
        require(set(q) == {'preparation', 'evidence_sha256'} and HEX.fullmatch(q['preparation']) and SHA.fullmatch(q['evidence_sha256']), 'Invalid preparation selector')
        return ['--preparation', q['preparation'], '--evidence-sha256', q['evidence_sha256']]
    if command == 'checkpoint-transition-resume':
        require(set(q) == {'checkpoint', 'command_sha256'} and HEX.fullmatch(q['checkpoint']) and SHA.fullmatch(q['command_sha256']), 'Invalid launch selector')
        return ['--checkpoint', q['checkpoint'], '--command-sha256', q['command_sha256']]
    if command == 'ordinary-resume-recovery-deliver':
        require(set(q) == {'operation', 'command_sha256'} and HEX.fullmatch(q['operation']) and SHA.fullmatch(q['command_sha256']), 'Invalid ordinary recovery selector')
        return ['--operation', q['operation'], '--command-sha256', q['command_sha256']]
    phases = PHASES if command == 'checkpoint-transition-deliver' else {'resume-retirement', 'resume-disposal'} if command == 'checkpoint-recovery-deliver' else set()
    require(set(q) == {'phase', 'operation', 'command_sha256'} and q['phase'] in phases and HEX.fullmatch(q['operation']) and SHA.fullmatch(q['command_sha256']), 'Invalid recovery selector')
    return ['--phase', q['phase'], '--operation', q['operation'], '--command-sha256', q['command_sha256']]


def load_config(path):
    c = read_json(path)
    require(set(c) == {'version', 'node_binary_sha256', 'node_unit_sha256', 'command', 'arguments'} and c['version'] == 1, 'Invalid delivery config')
    require(SHA.fullmatch(c['node_binary_sha256']) and SHA.fullmatch(c['node_unit_sha256']), 'Exact source pins required')
    c['binary'] = '/opt/agents-cloud-services/releases/' + c['node_binary_sha256'] + '/node-agent'
    binary(c['binary'], c['node_binary_sha256'])
    arguments(c)
    return c


def exited(s):
    """No main process: stopped, failed, or the completed oneshot (RemainAfterExit)."""
    if s['MainPID'] != '0':
        return False
    return s['ActiveState'] in ('inactive', 'failed') or (s['ActiveState'] == 'active' and s['SubState'] == 'exited' and s['Type'] == 'oneshot')


def quoted(value):
    # No specifiers, environment expansion, shell, or multiline unit injection.
    require(re.fullmatch(r'[A-Za-z0-9_./:-]+', value) is not None, 'Unsafe systemd argument')
    return value


def override(c, work):
    argv = [c['binary'], c['command'], '--config', CONFIG, *arguments(c)]
    # Empty assignments reset the node unit's exit-77 lists (#472): a oneshot
    # must never report a refused command as success. RemainAfterExit=yes keeps
    # a successful command's exit observable: systemd 257 garbage-collects an
    # inactive unit and then reports ExecMainCode/Status/StartTimestamp as 0.
    # The wrapper stops the completed oneshot itself after recording its exit.
    lines = ['[Service]', 'Type=oneshot', 'Restart=no', 'RemainAfterExit=yes',
             'SuccessExitStatus=', 'RestartPreventExitStatus=', 'ExecStart=', 'ExecStart=' + ' '.join(map(quoted, argv)),
             'TimeoutStartSec=750s', 'StandardOutput=file:' + quoted(str(work / 'output.json')),
             'StandardError=file:' + quoted(str(work / 'error.txt'))]
    if c['command'] == 'checkpoint-transition-evidence':
        lines.append('LoadCredential=transition-input.json:' + quoted(str(work / 'input.json')))
    return ('\n'.join(lines) + '\n').encode()


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    sync_dir(path.parent)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


class Delivery:
    def __init__(self, work):
        self.work = protected(work, True)
        self.path = self.work / 'receipt.json'
        self.receipt = None

    def stage(self, stage, **fields):
        self.receipt.update(fields, stage=stage)
        save(self.path, self.receipt)

    def helper(self):
        require(identity(HELPER) == self.receipt['helper'], 'Helper changed; retained state requires inspection')

    def source(self):
        require(digest(unit_bytes()) == self.receipt['node_unit_sha256'], 'Original unit changed')
        binary(self.receipt['binary'], self.receipt['node_binary_sha256'])

    def owned_override(self):
        protected(OVERRIDE)
        require(OVERRIDE.read_bytes() == base64.b64decode(self.receipt['override']), 'Override ownership differs')

    def original_properties(self, s):
        for key in BINDINGS:
            require(s[key] == self.receipt['original'][key], 'Service binding changed: ' + key)
        require(s['DropInPaths'] == '' and s['Type'] == 'simple' and s['Restart'] == self.receipt['original']['Restart'], 'Original service semantics changed')
        # ExecStart includes volatile timestamps/PIDs; the executable/argv portion is stable.
        require(s['ExecStart'].split(' ; ignore_errors=')[0] == self.receipt['original']['ExecStart'].split(' ; ignore_errors=')[0], 'Original command changed')
        if 'credentials' in self.receipt:
            require(credentials() == self.receipt['credentials'], 'Original effective credentials changed')

    def run(self, c):
        require(not self.path.exists() and not OVERRIDE.exists(), 'Existing delivery state requires explicit recovery')
        original = show(NODE)
        require(original['FragmentPath'] == str(UNIT) and original['DropInPaths'] == '' and original['Type'] == 'simple' and original['Restart'] == 'on-failure', 'Unsupported installed unit')
        # A daemon that systemd restarted on its own since its last start may be
        # crash-looping; the start-limit reset below must not hide that.
        require(original['NRestarts'] == '0', 'Node daemon restarted automatically since its last start; inspect before any delivery')
        raw = unit_bytes()
        require(digest(raw) == c['node_unit_sha256'], 'Original unit digest differs')
        keys = {line.strip().split('=', 1)[0] for line in raw.decode().splitlines() if '=' in line and not line.lstrip().startswith(('#', ';'))}
        require(not keys.intersection({'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost', 'OnFailure', 'OnSuccess', 'RestartForceExitStatus'}), 'Unsupported service lifecycle hooks')
        require('path=' + c['binary'] + ' ;' in original['ExecStart'] and 'argv[]=' + c['binary'] + ' run --ensure-enrolled --config ' + CONFIG + ' ;' in original['ExecStart'], 'Unexpected daemon command')
        identity(NODE, c['binary'])
        original_credentials = credentials()
        require(['node.json', '/etc/agents-cloud-services/node.json'] in original_credentials, 'Installed node credential missing')
        helper = identity(HELPER)
        # Do not create in an untrusted or existing override directory.
        require(not OVERRIDE.parent.exists(), 'Existing node drop-in directory requires inspection')
        raw_override = override(c, self.work)
        write_new(self.work / 'original-unit', raw)
        write_new(self.work / 'output.json', b'')
        write_new(self.work / 'error.txt', b'')
        if c['command'] == 'checkpoint-transition-evidence':
            write_new(self.work / 'input.json', protected(c['arguments']['input_file']).read_bytes())
        self.receipt = dict(version=1, command=c['command'], arguments=c['arguments'], binary=c['binary'], node_binary_sha256=c['node_binary_sha256'], node_unit_sha256=c['node_unit_sha256'], original=original, credentials=original_credentials, helper=helper, override=base64.b64encode(raw_override).decode(), cli_exit=None, daemon_restored=False)
        self.stage('node_stop_intent')
        ctl('stop', NODE)
        s = show(NODE)
        require(s['ActiveState'] == 'inactive' and s['MainPID'] == '0', 'Node did not stop')
        self.helper(); self.source()
        self.stage('override_install_intent')
        OVERRIDE.parent.mkdir(mode=0o700)
        write_new(OVERRIDE, raw_override)
        ctl('daemon-reload')
        s = show(NODE)
        expected_credentials = list(original_credentials)
        if c['command'] == 'checkpoint-transition-evidence':
            expected_credentials.append(['transition-input.json', str(self.work / 'input.json')])
        require(s['DropInPaths'] == str(OVERRIDE) and s['Type'] == 'oneshot' and s['Restart'] == 'no' and s['BindPaths'] == original['BindPaths'], 'Delivery effective properties differ')
        require(credentials() == sorted(expected_credentials), 'Delivery effective credentials differ')
        self.helper(); self.source()
        self.stage('cli_start_intent', before_start=s['ExecMainStartTimestampMonotonic'])
        reset_start_limit()
        ctl('start', '--no-block', NODE)
        end = time.monotonic() + 780
        while True:
            s = show(NODE)
            if exited(s) and int(s['ExecMainStartTimestampMonotonic']) > int(self.receipt['before_start']):
                require(s['MainPID'] == '0' and s['ExecMainCode'] != '0', 'CLI did not report an actual exit')
                break
            require(time.monotonic() < end, 'CLI deadline exceeded; explicit recovery required')
            time.sleep(.25)
        self.stage('cli_exited', cli_exit={k: s[k] for k in EXIT})
        self.capture_output()
        self.restore()
        return self.receipt['cli_exit']['ExecMainCode'] == '1' and self.receipt['cli_exit']['ExecMainStatus'] == '0' and self.receipt['cli_exit']['Result'] == 'success'

    def capture_output(self):
        output = {}
        for name in ('output.json', 'error.txt'):
            p = protected(self.work / name)
            require(p.stat().st_size <= 1024 * 1024, 'CLI output exceeds receipt bound')
            output[name] = {'bytes': p.stat().st_size, 'sha256': digest(p.read_bytes())}
        self.stage(self.receipt['stage'], output=output)

    def restore(self):
        self.source(); self.helper()
        self.owned_override()
        s = show(NODE)
        require(exited(s), 'CLI may still run; retained state requires inspection')
        if s['ActiveState'] == 'active':
            # Only the completed oneshot whose exit was recorded is stopped.
            prior = self.receipt.get('cli_exit')
            require(prior is not None and all(s[k] == v for k, v in prior.items()), 'Completed CLI identity changed')
            self.stage('terminal_stop_intent')
            ctl('stop', NODE)
            s = show(NODE)
            require(s['ActiveState'] in ('inactive', 'failed') and s['MainPID'] == '0', 'Completed CLI did not stop')
        self.stage('override_remove_intent')
        OVERRIDE.unlink(); sync_dir(OVERRIDE.parent)
        OVERRIDE.parent.rmdir(); sync_dir(OVERRIDE.parent.parent)
        ctl('daemon-reload')
        self.original_properties(show(NODE))
        self.stage('daemon_start_intent')
        reset_start_limit()
        ctl('start', NODE)
        self.started_daemon()
        self.stage('restored', daemon_restored=True)

    def started_daemon(self):
        first = identity(NODE, self.receipt['binary'])
        time.sleep(DAEMON_SETTLE)
        require(identity(NODE, self.receipt['binary']) == first, 'Restored daemon did not stay running; inspect')
        require(show(NODE)['NRestarts'] == '0', 'Restored daemon restarted automatically; inspect')
        self.helper()

    def recover(self):
        self.receipt = read_json(self.path)
        require(self.receipt.get('version') == 1 and not self.receipt.get('daemon_restored'), 'No pending delivery')
        self.source(); self.helper()
        require(digest(protected(self.work / 'original-unit').read_bytes()) == self.receipt['node_unit_sha256'], 'Original backup changed')
        # Never retry or stop an uncertain CLI: it may have durably launched a VM.
        # Restore only after it has actually exited, or before it was ever started.
        s = show(NODE)
        require(exited(s), 'Pending node process requires inspection; recovery will not stop it')
        if OVERRIDE.exists():
            self.owned_override()
            if self.receipt['stage'] == 'cli_start_intent':
                require(s['ExecMainCode'] != '0' and int(s['ExecMainStartTimestampMonotonic']) > int(self.receipt['before_start']), 'CLI exit unknown; retain for inspection')
                self.stage('cli_exited', cli_exit={k: s[k] for k in EXIT})
                self.capture_output()
            elif self.receipt['stage'] == 'cli_exited' and self.receipt.get('output') is None:
                self.capture_output()
            self.restore()
        else:
            require(self.receipt['stage'] in ('node_stop_intent', 'override_install_intent', 'override_remove_intent', 'daemon_start_intent'), 'Unrecognized partial state')
            if OVERRIDE.parent.exists():
                require(not list(OVERRIDE.parent.iterdir()), 'Foreign drop-in appeared')
                OVERRIDE.parent.rmdir()
            ctl('daemon-reload')
            self.original_properties(show(NODE))
            self.stage('daemon_start_intent')
            reset_start_limit()
            ctl('start', NODE)
            self.started_daemon()
            self.stage('restored', daemon_restored=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config')
    p.add_argument('--work-dir', required=True)
    p.add_argument('--recover', action='store_true')
    p.add_argument('--execute-installed-node-delivery', action='store_true')
    args = p.parse_args()
    require(os.geteuid() == 0 and os.uname().sysname == 'Linux' and args.execute_installed_node_delivery, 'Explicit root Linux lab delivery required')
    require(bool(args.config) != args.recover, 'Select new config or explicit recovery')
    work = Path(args.work_dir)
    if not args.recover: work.mkdir(mode=0o700)
    work = protected(work, True)
    # One wrapper per host. A crashed wrapper leaves receipts but releases flock.
    fd = os.open('/run/agents-cloud-transition-delivery.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as lock:
        require(os.fstat(lock.fileno()).st_uid == 0 and os.fstat(lock.fileno()).st_nlink == 1, 'Unsafe delivery lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        delivery = Delivery(work)
        if args.recover:
            delivery.recover()
        else:
            require(delivery.run(load_config(args.config)), 'CLI failed; actual exit retained separately from daemon restoration')


if __name__ == '__main__':
    main()

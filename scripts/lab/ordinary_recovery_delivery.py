"""Explicit same-unit recovery CLI delivery while ordinary node admission is closed.

Requires a separately prepared, running helper-recovery service. Never starts the
ordinary daemon or controls the helper. Interrupted delivery is not retried.
"""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import time

import checkpoint_transition_delivery as d
from checkpoint_transition_handoff import protected_chain, pin_file

SCOPE = 'isolated_stopped_ordinary_recovery_delivery'
NODE_CGROUP = Path('/sys/fs/cgroup/system.slice/agents-cloud-node.service')
EXEC_ROOT = Path('/run/lock')
EXEC_BINARY = EXEC_ROOT / 'agents-cloud-recovery-node-agent'

def current_boot():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()

def effective_identity(pid):
    status = dict(line.split(':', 1) for line in (Path('/proc') / pid / 'status').read_text().splitlines() if ':' in line)
    return int(status['Uid'].split()[1]), int(status['Gid'].split()[1])


def service_bindings():
    # systemctl show prints LoadCredential as [unprintable] on systemd255.
    # Compare typed values, never that lossy display placeholder.
    out = {}
    for prop, signature in (('LoadCredential', 'a(ss)'), ('BindPaths', 'a(ssbt)')):
        code, raw, _ = d.process(['/usr/bin/busctl', '--json=short', 'get-property',
            'org.freedesktop.systemd1', '/org/freedesktop/systemd1/unit/agents_2dcloud_2dnode_2eservice',
            'org.freedesktop.systemd1.Service', prop], None, 30)
        d.require(code == 0 and len(raw) <= 65536, 'Effective service binding unavailable')
        value = json.loads(raw)
        d.require(set(value) == {'type', 'data'} and value['type'] == signature and type(value['data']) is list, 'Invalid typed service binding')
        for row in value['data']:
            d.require(type(row) is list and len(row) == (2 if prop == 'LoadCredential' else 4) and
                      all(type(v) is str for v in row[:2]), 'Invalid service binding row')
            if prop == 'BindPaths':
                d.require(type(row[2]) is bool and type(row[3]) is int, 'Invalid bind-path flags')
        out[prop] = sorted(value['data'])
    d.require(sum(row[0] == 'node.json' for row in out['LoadCredential']) == 1 and
              any(row[1] == '/var/lib/agents-cloud-node' for row in out['BindPaths']), 'Installed credential/state binding missing')
    return out


def execution_parent():
    st = EXEC_ROOT.lstat()
    d.require(EXEC_ROOT.resolve() == EXEC_ROOT and EXEC_ROOT.is_dir() and st.st_uid == 0, 'Unsafe execution namespace parent')
    return {'device': st.st_dev, 'inode': st.st_ino, 'mode': st.st_mode, 'uid': st.st_uid}


def execution_bindings():
    out = {}
    for prop, signature in (('BindReadOnlyPaths', 'a(ssbt)'), ('TemporaryFileSystem', 'a(ss)')):
        code, raw, _ = d.process(['/usr/bin/busctl', '--json=short', 'get-property',
            'org.freedesktop.systemd1', '/org/freedesktop/systemd1/unit/agents_2dcloud_2dnode_2eservice',
            'org.freedesktop.systemd1.Service', prop], None, 30)
        d.require(code == 0 and len(raw) <= 65536, 'Effective execution namespace unavailable')
        value = json.loads(raw)
        d.require(set(value) == {'type', 'data'} and value['type'] == signature and type(value['data']) is list, 'Invalid execution namespace')
        for row in value['data']:
            d.require(type(row) is list and len(row) == (4 if prop == 'BindReadOnlyPaths' else 2) and all(type(v) is str for v in row[:2]), 'Invalid execution namespace row')
            if prop == 'BindReadOnlyPaths':
                d.require(type(row[2]) is bool and type(row[3]) is int, 'Invalid execution bind flags')
        out[prop] = sorted(value['data'])
    return out


def private_execution_bindings(binary):
    return {'BindReadOnlyPaths': [[binary, str(EXEC_BINARY), False, 16384]],
            'TemporaryFileSystem': [[str(EXEC_ROOT), 'ro']]}


def arguments(c):
    q = c['arguments']
    d.require(type(q) is dict, 'Exact recovery selectors required')
    if c['command'] == 'certificate-recovery-prepare':
        d.require(not q, 'Certificate preparation takes no selectors')
        return []
    if c['command'] == 'certificate-recovery-redeem':
        d.require(set(q) == {'ticket_id'} and type(q['ticket_id']) is str and
                  d.HEX.fullmatch(q['ticket_id']), 'Exact certificate ticket ID required')
        # The configured node UID validates the protected ticket itself. Never
        # accept bearer text or an arbitrary path in this root-owned wrapper.
        return ['--ticket-file', '/var/lib/agents-cloud-node/recovery-ticket-' + q['ticket_id'] + '.json']
    selector = {'ordinary-resume-cleanup-deliver':'operation', 'ordinary-resume-cleanup-progress':'operation', 'ordinary-resume-cleanup-repair-deliver':'operation',
                'retained-stop-reconcile': 'operation', 'retained-delete-deliver': 'operation',
                'ordinary-resume-recovery-deliver': 'operation',
                'ordinary-resume-recovery-repair-deliver': 'repair',
                'ordinary-resume-disposal-deliver': 'operation',
                'ordinary-resume-disposal-progress': 'operation',
                'ordinary-resume-disposal-repair-deliver': 'operation'}.get(c['command'])
    repair = c['command'] in ('ordinary-resume-disposal-repair-deliver', 'ordinary-resume-cleanup-repair-deliver')
    peer = c['command'] in ('retained-stop-reconcile', 'retained-delete-deliver')
    expected = {selector, 'command_sha256'} | ({'repair_operation'} if repair else set()) | ({'admission'} if peer else set())
    d.require(selector is not None and set(q) == expected and
              type(q[selector]) is str and d.HEX.fullmatch(q[selector]) and
              type(q['command_sha256']) is str and d.SHA.fullmatch(q['command_sha256']),
              'Unsupported recovery command or selectors')
    args = ['--' + selector, q[selector], '--command-sha256', q['command_sha256']]
    if repair:
        d.require(type(q['repair_operation']) is str and d.HEX.fullmatch(q['repair_operation']), 'Exact disposal repair operation required')
        args.extend(['--repair-operation', q['repair_operation']])
    if peer:
        d.require(type(q['admission']) is str and d.HEX.fullmatch(q['admission']), 'Exact peer stop/delete admission required')
        args.extend(['--admission', q['admission']])
    return args


def load_config(path):
    protected_chain(Path(path).parent)
    c = d.read_json(path)
    d.require(set(c) == {'version', 'scope', 'boot_id', 'source_binary_sha256',
                        'node_unit_sha256', 'recovery_binary', 'helper_config',
                        'helper_gid', 'command', 'arguments'} and c['version'] == 1 and
              c['scope'] == SCOPE, 'Invalid stopped recovery configuration')
    d.require(type(c['helper_gid']) is int and 0 < c['helper_gid'] < 2**32,
              'Explicit helper service GID required')
    d.require(d.SHA.fullmatch(c['source_binary_sha256']) and d.SHA.fullmatch(c['node_unit_sha256']), 'Invalid source pins')
    c['binary'] = str(pin_file(c['recovery_binary'], executable=True))
    c['node_binary_sha256'] = c['recovery_binary']['sha256']
    pin_file(c['helper_config'])
    arguments(c)
    return c


def stopped(s):
    d.require(s['ActiveState'] in ('inactive', 'failed') and s['MainPID'] == '0',
              'Node must remain stopped; no process is stopped by this tool')


def closed_node(s, completed=False):
    if completed and s['ActiveState'] == 'active':
        d.require(s['SubState'] == 'exited' and s['Type'] == 'oneshot' and s['MainPID'] == '0', 'CLI is not a completed oneshot')
    else:
        stopped(s)
    raw = d.ctl('show', d.NODE, '--property=Job,TriggeredBy')
    fields = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    d.require(set(fields) == {'Job', 'TriggeredBy'} and fields['Job'] in ('', '0') and fields['TriggeredBy'] == '', 'Node has pending job or external activation')
    if NODE_CGROUP.exists():
        events = dict(line.split() for line in (NODE_CGROUP / 'cgroup.events').read_text().splitlines())
        d.require(events.get('populated') == '0', 'Node descendants remain')


class RecoveryDelivery(d.Delivery):
    def original_properties(self, s):
        super().original_properties(s)
        d.require(service_bindings() == self.receipt['bindings'], 'Original effective credentials/state changed')
        if 'execution_bindings' in self.receipt:
            d.require(execution_bindings() == self.receipt['execution_bindings'], 'Original execution namespace changed')

    def helper(self):
        super().helper()
        pin_file(self.receipt['helper_config'])

    def source(self):
        protected_chain(d.UNIT.parent)
        protected_chain(Path(self.receipt['binary']).parent)
        super().source()
        if 'execution_parent' in self.receipt:
            d.require(execution_parent() == self.receipt['execution_parent'], 'Execution namespace parent changed')
        d.require(current_boot() == self.receipt['boot_id'], 'Host boot changed')

    def run(self, c):
        d.require(not self.path.exists() and not d.OVERRIDE.parent.exists(), 'Existing delivery state requires explicit recovery')
        original = d.show(d.NODE)
        closed_node(original)
        d.require(original['FragmentPath'] == str(d.UNIT) and original['DropInPaths'] == '' and original['Type'] == 'simple' and original['Restart'] == 'on-failure', 'Unsupported original node unit')
        bindings = service_bindings()
        original_execution = execution_bindings()
        parent = execution_parent()
        d.require(original_execution == {'BindReadOnlyPaths': [], 'TemporaryFileSystem': []} and not os.path.lexists(EXEC_BINARY), 'Preexisting execution namespace requires inspection')
        raw = d.unit_bytes()
        d.require(d.digest(raw) == c['node_unit_sha256'], 'Original unit digest differs')
        keys = {line.strip().split('=', 1)[0] for line in raw.decode().splitlines() if '=' in line and not line.lstrip().startswith(('#', ';'))}
        d.require(not keys.intersection({'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost', 'OnFailure', 'OnSuccess', 'RestartForceExitStatus'}), 'Unsupported lifecycle hooks')
        source = '/opt/agents-cloud-services/releases/' + c['source_binary_sha256'] + '/node-agent'
        expected = '{ path=' + source + ' ; argv[]=' + source + ' run --ensure-enrolled --config ' + d.CONFIG
        d.require(original['ExecStart'].split(' ; ignore_errors=')[0] == expected, 'Unexpected original node command')
        helper = d.identity(d.HELPER, c['binary'])
        hs = d.show(d.HELPER)
        expected_helper = '{ path=' + c['binary'] + ' ; argv[]=' + c['binary'] + ' helper-recovery --config ' + c['helper_config']['path']
        d.require(hs['ExecStart'].split(' ; ignore_errors=')[0] == expected_helper, 'Helper is not explicit historical recovery mode')
        d.require(effective_identity(helper['MainPID']) == (0, c['helper_gid']), 'Helper effective service identity differs')
        d.require(helper['boot_id'] == c['boot_id'], 'Host boot differs')
        argv = [str(EXEC_BINARY), c['command'], '--config', d.CONFIG, *arguments(c)]
        lines = ['[Service]', 'TemporaryFileSystem=' + d.quoted(str(EXEC_ROOT) + ':ro'),
                 'BindReadOnlyPaths=' + d.quoted(c['binary'] + ':' + str(EXEC_BINARY)), 'Type=oneshot', 'Restart=no', 'RemainAfterExit=yes',
                 # Reset the node unit's exit-77 lists (#472), as d.override does.
                 'SuccessExitStatus=', 'RestartPreventExitStatus=', 'ExecStart=',
                 'ExecStart=' + ' '.join(map(d.quoted, argv)), 'TimeoutStartSec=750s',
                 'StandardOutput=file:' + d.quoted(str(self.work / 'output.json')),
                 'StandardError=file:' + d.quoted(str(self.work / 'error.txt'))]
        raw_override = ('\n'.join(lines) + '\n').encode()
        d.write_new(self.work / 'original-unit', raw)
        d.write_new(self.work / 'output.json', b'')
        d.write_new(self.work / 'error.txt', b'')
        self.receipt = dict(version=1, scope=SCOPE, boot_id=c['boot_id'], command=c['command'], arguments=c['arguments'], binary=c['binary'], node_binary_sha256=c['node_binary_sha256'], node_unit_sha256=c['node_unit_sha256'], original=original, bindings=bindings, execution_bindings=original_execution, execution_parent=parent, helper=helper, helper_config=c['helper_config'], override=base64.b64encode(raw_override).decode(), cli_exit=None, node_left_stopped=False)
        self.source(); self.helper()
        self.stage('override_install_intent')
        d.OVERRIDE.parent.mkdir(mode=0o700)
        d.write_new(d.OVERRIDE, raw_override)
        d.ctl('daemon-reload')
        s = d.show(d.NODE)
        closed_node(s)
        d.require(s['DropInPaths'] == str(d.OVERRIDE) and s['Type'] == 'oneshot' and s['Restart'] == 'no' and all(s[k] == original[k] for k in d.BINDINGS), 'Recovery effective service bindings differ')
        d.require(service_bindings() == bindings, 'Recovery effective credentials/state changed')
        d.require(execution_bindings() == private_execution_bindings(c['binary']), 'Recovery execution namespace differs')
        self.source(); self.helper(); self.owned_override()
        self.stage('cli_start_intent', before_start=s['ExecMainStartTimestampMonotonic'])
        d.ctl('start', '--no-block', d.NODE)
        end = time.monotonic() + 780
        while True:
            s = d.show(d.NODE)
            if (s['ActiveState'] in ('inactive', 'failed') or s['ActiveState'] == 'active' and s['SubState'] == 'exited') and int(s['ExecMainStartTimestampMonotonic']) > int(self.receipt['before_start']):
                self.record_exit(s)
                break
            d.require(time.monotonic() < end, 'CLI deadline exceeded; retain state for explicit recovery')
            time.sleep(.25)
        self.helper()
        self.restore()
        e = self.receipt['cli_exit']
        return e['ExecMainCode'] == '1' and e['ExecMainStatus'] == '0' and e['Result'] == 'success'

    def record_exit(self, s):
        closed_node(s, completed=True)
        d.require(s['ExecMainCode'] != '0' and int(s['ExecMainStartTimestampMonotonic']) > int(self.receipt['before_start']), 'CLI exit unknown; retain state')
        self.stage('cli_exited', cli_exit={k: s[k] for k in ('ExecMainCode', 'ExecMainStatus', 'Result', 'InvocationID', 'ExecMainStartTimestampMonotonic')})
        self.capture_output()

    def restore(self):
        self.source(); self.owned_override()
        s = d.show(d.NODE)
        closed_node(s, completed=True)
        if s['ActiveState'] == 'active':
            prior = self.receipt.get('cli_exit')
            d.require(prior is not None and all(s[k] == v for k, v in prior.items()), 'Completed CLI identity changed')
            self.stage('terminal_stop_intent')
            d.ctl('stop', d.NODE)
        closed_node(d.show(d.NODE))
        self.stage('override_remove_intent')
        d.OVERRIDE.unlink(); d.sync_dir(d.OVERRIDE.parent)
        d.OVERRIDE.parent.rmdir(); d.sync_dir(d.OVERRIDE.parent.parent)
        self.finish_restore()

    def finish_restore(self):
        d.ctl('daemon-reload')
        s = d.show(d.NODE)
        self.original_properties(s); closed_node(s)
        self.stage('restored_stopped', node_left_stopped=True)

    def recover(self):
        self.receipt = d.read_json(self.path)
        d.require(self.receipt.get('version') == 1 and self.receipt.get('scope') == SCOPE and not self.receipt.get('node_left_stopped'), 'No pending stopped recovery delivery')
        self.source()
        d.require(d.digest(d.protected(self.work / 'original-unit').read_bytes()) == self.receipt['node_unit_sha256'], 'Original backup changed')
        s = d.show(d.NODE)
        closed_node(s, completed=True)
        if d.OVERRIDE.exists():
            self.owned_override()
            if self.receipt['stage'] in ('cli_start_intent', 'cli_exited'):
                self.record_exit(s)
            else:
                d.require(self.receipt['stage'] in ('override_install_intent', 'override_remove_intent', 'terminal_stop_intent'), 'Unknown delivery stage')
            self.restore()
        else:
            d.require(self.receipt['stage'] in ('override_install_intent', 'override_remove_intent'), 'Missing owned override requires inspection')
            if d.OVERRIDE.parent.exists():
                d.require(not list(d.OVERRIDE.parent.iterdir()), 'Foreign override directory')
                d.OVERRIDE.parent.rmdir()
            self.finish_restore()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config')
    p.add_argument('--work-dir', required=True)
    p.add_argument('--recover', action='store_true')
    p.add_argument('--execute-stopped-recovery-delivery', action='store_true')
    a = p.parse_args()
    d.require(os.geteuid() == 0 and os.uname().sysname == 'Linux' and a.execute_stopped_recovery_delivery, 'Explicit root Linux lab delivery required')
    d.require(bool(a.config) != a.recover, 'Select config or explicit recovery')
    work = Path(a.work_dir)
    protected_chain(work.parent)
    protected_chain(d.OVERRIDE.parent.parent)
    if not a.recover: work.mkdir(mode=0o700)
    protected_chain(work)
    fd = os.open('/run/agents-cloud-transition-delivery.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as lock:
        st = os.fstat(lock.fileno())
        d.require(st.st_uid == 0 and st.st_nlink == 1 and st.st_mode & 0o777 == 0o600, 'Unsafe delivery lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        delivery = RecoveryDelivery(work)
        if a.recover: delivery.recover()
        else: d.require(delivery.run(load_config(a.config)), 'Recovery CLI failed; exit recorded and node left stopped')


if __name__ == '__main__':
    main()

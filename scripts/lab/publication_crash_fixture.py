"""Exact owned-node crash at an observed publication chunk boundary; lab only."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import time

UNIT = 'shapebox-node.service'
HELPER_UNIT = 'shapebox-helper.service'
CONFIG = Path('/etc/shapebox-services')
# Host side of the lab's private /var/lib/shapebox-node bind mount.
STATE = Path('/var/lib/agents-cloud/service-agent')
HEX32 = re.compile(r'^[0-9a-f]{32}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def check(value, message):
    if not value:
        raise RuntimeError(message)


def node_executable(digest):
    check(isinstance(digest, str) and HEX64.fullmatch(digest), 'Invalid owned node binary digest')
    return Path('/opt/shapebox-services/releases') / digest / 'node-agent'


def wait_for(fn, message, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = fn()
        if result:
            return result
        time.sleep(.05)
    raise RuntimeError(message)


class Runtime:
    def __init__(self, work, workspace, expected_node_exe, gateway_pid, observer_binary):
        self.work, self.workspace = Path(work), Path(workspace)
        self.expected_node_exe = Path(expected_node_exe)
        self.gateway_pid = gateway_pid
        self.observer_binary = Path(observer_binary)

    def node(self):
        properties = ('MainPID', 'FragmentPath', 'DropInPaths', 'ActiveState', 'SubState', 'Restart', 'RestartUSec', 'NRestarts')
        output = subprocess.check_output(['systemctl', 'show', UNIT, *['--property='+p for p in properties]], text=True, timeout=5)
        state = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
        check(state['FragmentPath'] == '/etc/systemd/system/'+UNIT and not state['DropInPaths'], 'Node unit ownership differs')
        check(state['ActiveState'] == 'active' and state['SubState'] == 'running', 'Owned node unavailable')
        check(state['Restart'] == 'on-failure' and state['RestartUSec'] == '10s', 'Node restart policy differs')
        pid = int(state['MainPID'])
        check(pid > 0 and Path('/proc/'+str(pid)+'/exe').resolve() == self.expected_node_exe, 'Node executable ownership differs')
        fields = self.proc_status(pid)
        check(set(fields['Uid'].split()) == {'61002'} and int(fields['CapEff'].strip(), 16) == 0, 'Node UID/capabilities differ')
        start_time = Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')', 1)[1].split()[19]
        return {'pid': pid, 'restarts': int(state['NRestarts']), 'start_time': start_time}

    def proc_status(self, pid):
        return dict(line.split(':', 1) for line in Path('/proc/'+str(pid)+'/status').read_text().splitlines() if ':' in line)

    def peers(self):
        helper = int(subprocess.check_output(['systemctl', 'show', HELPER_UNIT, '--property=MainPID', '--value'], text=True, timeout=5))
        check(helper > 0, 'Helper unavailable')
        def start(pid):
            return Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')', 1)[1].split()[19]
        return (helper, start(helper), self.gateway_pid, start(self.gateway_pid))

    def configs(self):
        paths = [self.work/'server.json', CONFIG/'node.json', Path('/etc/systemd/system')/UNIT,
                 self.work/'publication-backend.json', STATE/'publication-backend.json']
        return [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths]

    def observe(self, publication):
        # Descriptor traversal prevents parent symlinks from redirecting source.
        check(hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'), 'Exact process signaling unavailable')
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
        try:
            pair = self.workspace/'paired-snapshots'/publication['snapshot_id']
            for part in pair.parts[1:]:
                new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = new
            pair_stat = os.fstat(fd)
            check(pair_stat.st_uid == 0 and pair_stat.st_mode & 0o077 == 0, 'Snapshot pair not root-private')
            seal_fd = os.open('seals.json', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                seal_stat = os.fstat(seal_fd)
                check(stat.S_ISREG(seal_stat.st_mode) and seal_stat.st_uid == 0 and seal_stat.st_mode & 0o077 == 0 and seal_stat.st_size <= 65536, 'Unsafe snapshot seal')
                seal = json.loads(os.read(seal_fd, 65537))
            finally:
                os.close(seal_fd)
            root_fd = os.open('root.ext4', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                before = os.fstat(root_fd)
                expected = publication['source']['Root']
                check(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_mode & 0o077 == 0 and before.st_nlink == 1 and before.st_size == expected['Bytes'], 'Unsafe snapshot source')
                check(seal['manifest_sha256'] == publication['source_manifest_sha256'] and seal['root'] == {'sha256': expected['SHA256'], 'bytes': expected['Bytes'], 'device': before.st_dev, 'inode': before.st_ino}, 'Snapshot source seal differs')
                size = min(8 << 20, before.st_size)
                chunk = os.pread(root_fd, size, 0)
                after = os.fstat(root_fd)
                attrs = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')
                check(all(getattr(before, a) == getattr(after, a) for a in attrs) and len(chunk) == size and any(chunk), 'First source chunk changed or is zero')
            finally:
                os.close(root_fd)
        finally:
            os.close(fd)
        digest = hashlib.sha256(chunk).hexdigest()
        record = self.work/'publication-crash-observation.json'
        descriptor = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump({'backend_file': str(self.work/'publication-backend.json'), 'publication': publication,
                       'chunk': {'role': 'root', 'index': 0, 'bytes': size, 'sha256': digest}}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        proc = subprocess.run([str(self.observer_binary), '--record', str(record)], capture_output=True, text=True, timeout=190)
        check(proc.returncode == 0, 'Exact publication chunk observation failed')
        observed = json.loads(proc.stdout)
        check(observed.get('completed') is True and observed.get('manifest_absent') is True and observed.get('publication_id') == publication['id'] and observed.get('chunk_sha256') == digest and observed.get('chunk_bytes') == size, 'Publication observer boundary mismatch')
        return observed

    def confirm_observation(self, publication):
        record = self.work/'publication-crash-observation.json'
        expected = json.loads(record.read_text())['chunk']
        proc = subprocess.run([str(self.observer_binary), '--record', str(record), '--timeout', '10'], capture_output=True, text=True, timeout=15)
        check(proc.returncode == 0, 'Frozen publication boundary observation failed')
        observed = json.loads(proc.stdout)
        check(observed.get('completed') is True and observed.get('manifest_absent') is True and observed.get('publication_id') == publication['id'] and observed.get('chunk_sha256') == expected['sha256'] and observed.get('chunk_bytes') == expected['bytes'], 'Frozen publication observer boundary mismatch')
        return observed

    def journal(self, publication):
        path = STATE/'publications'/(publication['id']+'.json')
        return json.loads(path.read_text())

    def open_pid(self, pid):
        return os.pidfd_open(pid)

    def send(self, fd, sig):
        signal.pidfd_send_signal(fd, sig)

    def stopped(self, pid):
        return self.proc_status(pid)['State'].strip().startswith('T')

    def exited(self, fd):
        return bool(select.select([fd], [], [], 5)[0])

    def replacement(self, old):
        def changed():
            try:
                node = self.node()
                return node if node['pid'] != old['pid'] and node['restarts'] > old['restarts'] else None
            except (RuntimeError, FileNotFoundError, ProcessLookupError):
                return None
        return wait_for(changed, 'Owned node automatic restart failed', 45)

    def recover(self):
        subprocess.run(['systemctl', 'start', UNIT], check=True, capture_output=True, timeout=45)

    def close_pid(self, fd):
        os.close(fd)


def make_interrupt_callback(*, work, workspace, gateway_pid, observer_binary, request, sql,
                            expected_node_exe=None, expected_node_sha256=None, progress=None, runtime=None):
    if expected_node_exe is None:
        expected_node_exe = node_executable(expected_node_sha256)
    progress = {} if progress is None else progress
    runtime = runtime or Runtime(work, workspace, expected_node_exe, gateway_pid, observer_binary)

    def interrupt(publication):
        check(HEX32.fullmatch(publication.get('id', '')) and HEX32.fullmatch(publication.get('snapshot_id', '')) and publication.get('state') == 'pending', 'Invalid pending publication')
        check(not progress.get('attempted'), 'Publication crash already attempted')
        progress.update(attempted=True, completed=False, stage='observing_chunk')
        peers, configs = runtime.peers(), runtime.configs()
        observation = runtime.observe(publication)
        old = runtime.node()
        fd = runtime.open_pid(old['pid'])
        suspended, killed, completed = False, False, False
        try:
            check(runtime.node() == old, 'Owned node changed before suspension')
            runtime.send(fd, signal.SIGSTOP)
            suspended = True
            wait_for(lambda: runtime.stopped(old['pid']), 'Owned node did not stop', 5)
            frozen_observation = runtime.confirm_observation(publication)
            journal = runtime.journal(publication)
            command = journal.get('command', {})
            command_sha = journal.get('command_sha256', '')
            check(journal.get('prepared') and not journal.get('result') and HEX64.fullmatch(command_sha) and command.get('publication_id') == publication['id'] and command.get('project_id') == publication['project_id'] and command.get('snapshot_id') == publication['snapshot_id'] and command.get('snapshot_manifest_sha256') == publication['source_manifest_sha256'] and command.get('operation_id') == publication['operation_id'] and command.get('source') == publication['source'] and command.get('backend_scope') == publication['backend']['scope'] and command.get('backend_id') == publication['backend']['id'] and command.get('backend_config_sha256') == publication['backend']['config_sha256'], 'Upload boundary missed or journal binding differs')
            path = '/v1/projects/'+publication['project_id']+'/publications/'+publication['id']
            code, current = request(path)
            check(code == 200 and current.get('state') == 'pending' and current.get('id') == publication['id'], 'Publication completed before interruption')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p JOIN snapshot_publication_reservations r ON r.publication_id=p.id JOIN snapshot_transfer_references f ON f.publication_id=p.id WHERE p.id='"+publication['id']+"' AND p.state='pending' AND p.dispatch_started_at IS NOT NULL AND r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL) THEN RAISE EXCEPTION 'Crash publication holds absent'; END IF; END $$;")
            deletion = '/v1/projects/'+publication['project_id']+'/snapshots/'+publication['snapshot_id']+'/delete'
            check(request(deletion, {'key': 'crash-fence-'+publication['id']})[0] == 409, 'Suspended publication lost deletion fence')
            runtime.send(fd, signal.SIGKILL)
            killed = True
            check(runtime.exited(fd), 'Owned node did not exit after SIGKILL')
            new = runtime.replacement(old)
            check(runtime.peers() == peers and runtime.configs() == configs, 'Crash changed peer processes or configuration')
            check(runtime.journal(publication).get('command_sha256') == command_sha, 'Restart changed publication command')
            completed = True
            progress.update(completed=True, stage='restarted', old_pid=old['pid'], new_pid=new['pid'],
                            old_start_time=old['start_time'], new_start_time=new['start_time'],
                            command_sha256=command_sha, chunk_observation=observation, frozen_chunk_observation=frozen_observation,
                            deletion_fenced=True, holds_retained_at_crash=True, helper_gateway_preserved=True)
            return dict(progress)
        finally:
            if suspended and not killed:
                try:
                    runtime.send(fd, signal.SIGCONT)
                except ProcessLookupError:
                    pass
            runtime.close_pid(fd)
            if not completed:
                runtime.recover()
    return interrupt

# Short alias for harness integration.
make_callback = make_interrupt_callback

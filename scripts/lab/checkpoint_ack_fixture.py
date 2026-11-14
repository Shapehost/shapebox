"""Lab-only committed-resume ACK loss, with exact node crash and no worker fault flag."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import re
import stat
import subprocess


def check(value, message):
    if not value:
        raise RuntimeError(message)


def read_private(path, uid=0, limit=512 << 10, raw_bytes=False):
    path = Path(path)
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
            info = os.fstat(parent)
            check(info.st_uid in (0, uid) and not info.st_mode & 0o022, 'Unsafe observation directory')
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            check(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= limit, 'Unsafe observation record')
            raw = os.read(fd, limit + 1)
            check(len(raw) <= limit, 'Observation record exceeds bound')
            return raw if raw_bytes else json.loads(raw)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def publish(path, value):
    path = Path(path)
    temporary = path.with_name('.' + path.name + '-' + secrets.token_hex(8))
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, separators=(',', ':'))
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path, follow_symlinks=False)
        temporary.unlink()
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def process_identity(pid):
    check(type(pid) is int and pid > 1, 'Invalid owned process')
    path = Path('/proc') / str(pid)
    before = path.joinpath('stat').read_text().rsplit(')', 1)[1].split()[19]
    # /proc/PID/exe is a kernel magic link. Its displayed target may be
    # relative to the process chroot and must not be resolved in our namespace.
    executable = os.readlink(path / 'exe')
    metadata = os.stat(path / 'exe')
    check(stat.S_ISREG(metadata.st_mode), 'Process executable is not regular')
    after = path.joinpath('stat').read_text().rsplit(')', 1)[1].split()[19]
    check(before == after, 'Process changed during observation')
    return dict(pid=pid, start_ticks=int(before), executable=executable, executable_device=metadata.st_dev, executable_inode=metadata.st_ino)


def validate_boundary(arm, reached, admitted, committed, journal):
    receipt = committed.get('resume_receipt') or {}
    command = admitted.get('resume_command') or {}
    digest = (receipt.get('runtime') or {}).get('command_sha256')
    check(isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest), 'Missing committed command digest')
    check(reached.get('version') == 1 and reached.get('committed') is True and reached.get('nonce') == arm['nonce'] and reached.get('node_id') == arm['node_id'] and reached.get('checkpoint_id') == arm['checkpoint_id'] and reached.get('command_sha256') == digest, 'Barrier committed identity mismatch')
    check(reached.get('manifest_sha256') == arm['manifest_sha256'] and reached.get('resume_receipt') == receipt and command.get('checkpoint_resume', {}).get('manifest_sha256') == arm['manifest_sha256'], 'Barrier manifest or receipt mismatch')
    check(committed.get('id') == arm['checkpoint_id'] and committed.get('state') == 'running' and committed.get('resume_command') == command and receipt.get('command') == command.get('checkpoint_resume'), 'CP resume completion differs')
    check(journal.get('version') == 1 and journal.get('phase') == 'resume' and journal.get('checkpoint_id') == arm['checkpoint_id'] and journal.get('sha256') == digest and journal.get('intent') is True and journal.get('completed') is False and journal.get('resume') == command and journal.get('resume_result') == receipt, 'Node lacks exact pending durable resume result')
    return digest, receipt


class ResumeAckLoss:
    def __init__(self, directory, restart_node, progress):
        self.directory = Path(directory)
        self.restart_node = restart_node
        self.progress = progress
        self.arm_record = None

    def arm(self, suspended, workspace):
        check(self.arm_record is None, 'ACK fault already armed')
        source = suspended['suspend_receipt']['manifest']['source']
        self.arm_record = dict(version=1, nonce=secrets.token_hex(16), node_id=source['node_id'], checkpoint_id=suspended['id'], expires_at=(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)).isoformat().replace('+00:00', 'Z'))
        manifest = read_private(Path(workspace) / 'checkpoint-artifacts' / suspended['id'] / 'manifest.json', raw_bytes=True)
        check(json.loads(manifest) == suspended['suspend_receipt']['manifest'], 'Protected manifest differs from suspended receipt')
        self.arm_record['manifest_sha256'] = hashlib.sha256(manifest).hexdigest()
        publish(self.directory / 'arm.json', self.arm_record)
        self.progress.update(completed=False, stage='armed', checkpoint_id=suspended['id'])

    def interrupt(self, admitted, wait, request, project):
        reached = wait(lambda: read_private(self.directory / 'reached.json') if (self.directory / 'reached.json').exists() else None, 'Resume ACK barrier not reached', seconds=90)
        code, committed = request('/v1/projects/' + project + '/checkpoints/' + self.arm_record['checkpoint_id'])
        check(code == 200, 'Committed checkpoint unavailable')
        digest = reached['command_sha256']
        journal_path = Path('/var/lib/agents-cloud/service-agent/checkpoints') / ('resume-' + digest + '.json')
        journal = read_private(journal_path, uid=61002)
        digest, receipt = validate_boundary(self.arm_record, reached, admitted, committed, journal)
        runtime = receipt['runtime']
        vmm = process_identity(runtime['pid'])
        check(vmm['start_ticks'] == runtime['start_ticks'], 'Resumed VMM identity differs')
        helper_pid = int(subprocess.check_output(['systemctl', 'show', 'agents-cloud-helper.service', '--property=MainPID', '--value'], text=True, timeout=5))
        helper = process_identity(helper_pid)
        self.progress.update(stage='committed_pending_ack', command_sha256=digest, cp_resume_receipt=receipt, node_resume_result=journal['resume_result'], node_completed=False, helper_before=helper, vmm_before=vmm, barrier=reached)
        def release():
            publish(self.directory / 'release.json', dict(version=1, nonce=self.arm_record['nonce']))
        crash = self.restart_node(after_exit=release)
        check(process_identity(helper_pid) == helper and process_identity(runtime['pid']) == vmm, 'Helper or resumed VMM changed during node restart')
        dropped = wait(lambda: read_private(self.directory / 'dropped.json') if (self.directory / 'dropped.json').exists() else None, 'Barrier release not recorded', seconds=10)
        check(dropped.get('nonce') == self.arm_record['nonce'] and dropped.get('reason') == 'release', 'Barrier timed out instead of controlled release')
        replayed = wait(lambda: read_private(self.directory / 'replayed.json') if (self.directory / 'replayed.json').exists() else None, 'Post-restart completion replay not observed', seconds=60)
        check(replayed.get('reason') == 'post_release_response' and replayed.get('nonce') == self.arm_record['nonce'] and replayed.get('node_id') == self.arm_record['node_id'] and replayed.get('checkpoint_id') == self.arm_record['checkpoint_id'] and replayed.get('manifest_sha256') == self.arm_record['manifest_sha256'] and replayed.get('command_sha256') == digest and replayed.get('resume_receipt') == receipt, 'Completion replay identity differs')
        self.progress['post_release_response'] = replayed
        command = admitted['resume_command']
        inbox = Path('/var/lib/agents-cloud/service-agent/command-inbox')
        check(read_private(inbox / (command['operation_id'] + '.command.json'), uid=61002) == command, 'Resumed lifecycle command not retained')
        ack = read_private(inbox / (command['operation_id'] + '.receipt.json'), uid=61002)
        check(ack.get('command_sha256') == digest and ack.get('operation_id') == command['operation_id'], 'Resumed lifecycle receipt differs')
        def reconciled():
            try:
                current = read_private(journal_path, uid=61002)
            except FileNotFoundError:
                return 'compacted_after_ack'
            check(current.get('resume_result') == receipt, 'Resume result changed on recovery')
            return 'completed' if current.get('completed') is True else None
        journal_state = wait(reconciled, 'Resume ACK recovery did not finish', seconds=60)
        check(process_identity(helper_pid) == helper and process_identity(runtime['pid']) == vmm, 'Runtime changed during ACK recovery')
        self.progress.update(completed=False, stage='ack_reconciled_awaiting_guest_proof', crash=crash, durable_journal_recovery=journal_state, helper_preserved=True, resumed_vmm_preserved=True, fresh_launch=False)
        self.crash = crash
        return receipt

    def verify_restart_count(self):
        values = subprocess.check_output(['systemctl', 'show', 'agents-cloud-node.service', '--property=MainPID', '--property=NRestarts'], text=True, timeout=5)
        state = dict(line.split('=', 1) for line in values.splitlines() if '=' in line)
        check(int(state['MainPID']) == self.crash['new_pid'] and int(state['NRestarts']) == self.crash['restarts_after'], 'Unexpected additional node restart')
        self.progress['single_automatic_restart_through_cycles'] = True

"""Owned helper-only CPU view fault; production binaries and global CPU view stay intact."""
import hashlib
import json
from pathlib import Path
import re
import secrets
import stat
import subprocess

from checkpoint_ack_fixture import read_private, process_identity
from managed_checkpoint_fixture import check, exited, owned_id


def cpu_fault(original):
    changed, count = re.subn(rb'(?m)^(microcode\s*:\s*).+$', rb'\g<1>0xffffffff', original)
    check(count > 0 and changed != original, 'No distinct microcode view available')
    return changed, count


def microcode_rows(raw):
    return re.findall(rb'(?m)^microcode\s*:\s*(.+)$', raw)


def call(*args):
    result = subprocess.run(args, capture_output=True, timeout=40)
    check(result.returncode == 0, 'Owned compatibility view command failed: ' + args[0])
    return result.stdout.decode()


class HelperCPUView:
    def __init__(self, work, progress):
        self.work, self.progress = Path(work), progress
        self.directory = Path('/etc/systemd/system/agents-cloud-helper.service.d')
        self.dropin = self.directory / '90-owned-prelaunch-view.conf'
        self.view = self.work / 'prelaunch-cpuinfo'
        self.created = False
        self.dropin_identity = None
        self.original = Path('/proc/cpuinfo').read_bytes()
        plan = read_private(self.work / 'apply-plan.json')
        self.units = {name: plan[field] for name, field in (('agents-cloud-helper.service', 'helper_unit'), ('agents-cloud-node.service', 'node_unit'))}
        for name, expected in self.units.items():
            check(Path('/etc/systemd/system', name).read_text() == expected, 'Owned installed unit differs')
        check(not self.directory.exists() and not self.directory.is_symlink(), 'Unexpected helper overrides')
        self.before = self.identities()

    def identities(self):
        return {name: process_identity(int(call('systemctl', 'show', name, '--property=MainPID', '--value').strip())) for name in self.units}

    def install(self):
        changed, count = cpu_fault(self.original)
        with self.view.open('xb') as stream:
            self.view.chmod(0o600)
            stream.write(changed)
        self.directory.mkdir(mode=0o755)
        self.created = True
        with self.dropin.open('x') as stream:
            stream.write('[Service]\nBindReadOnlyPaths=' + str(self.view) + ':/proc/cpuinfo\n')
        self.dropin.chmod(0o644)
        metadata = self.dropin.lstat()
        self.dropin_identity = (metadata.st_dev, metadata.st_ino, hashlib.sha256(self.dropin.read_bytes()).hexdigest())
        call('systemctl', 'daemon-reload')
        call('systemctl', 'restart', 'agents-cloud-helper.service', 'agents-cloud-node.service')
        after = self.identities()
        helper = after['agents-cloud-helper.service']['pid']
        observed = Path('/proc', str(helper), 'root/proc/cpuinfo').read_bytes()
        check(hashlib.sha256(observed).digest() == hashlib.sha256(changed).digest(), 'Helper did not receive isolated CPU view')
        check(microcode_rows(Path('/proc/cpuinfo').read_bytes()) == microcode_rows(self.original), 'Global CPU microcode view changed')
        self.progress.update(fault_scope='helper private mount namespace, synthetic CPU input', changed_microcode_rows=count, view_sha256=hashlib.sha256(changed).hexdigest(), services_before=self.before, services_fault=after, global_microcode_unchanged=True)

    def restore(self):
        if self.created:
            metadata = self.dropin.lstat()
            check(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and metadata.st_nlink == 1 and (metadata.st_dev, metadata.st_ino, hashlib.sha256(self.dropin.read_bytes()).hexdigest()) == self.dropin_identity, 'Owned compatibility override changed; preserving it for inspection')
            self.dropin.unlink()
            self.directory.rmdir()
            call('systemctl', 'daemon-reload')
            call('systemctl', 'restart', 'agents-cloud-helper.service', 'agents-cloud-node.service')
            self.created = False
        self.view.unlink(missing_ok=True)
        after = self.identities()
        for name, expected in self.units.items():
            check(Path('/etc/systemd/system', name).read_text() == expected, 'Restored unit differs')
        check(not self.directory.exists(), 'Helper override remains')
        helper = after['agents-cloud-helper.service']['pid']
        check(microcode_rows(Path('/proc', str(helper), 'root/proc/cpuinfo').read_bytes()) == microcode_rows(self.original), 'Helper CPU view not restored')
        self.progress.update(view_restored=True, services_after=after, node_after=after['agents-cloud-node.service'])


def artifact_pins(workspace, checkpoint_id):
    directory = workspace / 'checkpoint-artifacts' / owned_id(checkpoint_id)
    result = {}
    for path in sorted(directory.iterdir()):
        check(path.is_file() and not path.is_symlink(), 'Unexpected checkpoint artifact')
        with path.open('rb') as stream:
            result[path.name] = hashlib.file_digest(stream, 'sha256').hexdigest()
    check(len(result) >= 5, 'Incomplete immutable checkpoint files')
    return result


def no_launch(workspace, operation):
    for directory, suffixes in (('persistent-checkpoints', ('.resume-intent.json', '.resumed.json', '.resume-exited.json')), ('persistent-ownership', ('.prepared.json', '.launched.json'))):
        for suffix in suffixes:
            path = workspace / directory / (operation + suffix)
            check(not path.exists() and not path.is_symlink(), 'Refused resume has launch evidence')


def run(*, work, execute, request, wait, state, roots, endpoint, project, first, peer, vmctl, common, sql, progress, cold_recovery=None, fault_factory=None):
    mid, peer_id = owned_id(first['id']), owned_id(peer['id'])
    workspace = Path(roots) / owned_id(first['operation_id'])
    progress.update(completed=False, stage='suspend', machine_id=mid, peer_id=peer_id)
    def cli(action, key):
        r = subprocess.run([str(vmctl), 'user', action, *common, '--project', project, '--timeout', '60s', '--machine', mid, '--request', key], capture_output=True, timeout=65)
        check(r.returncode == 0 and len(r.stdout) <= 262144, 'Prelaunch CLI failed: ' + action)
        return json.loads(r.stdout)['checkpoint']
    def checkpoint_state(expected):
        code, row = request('/v1/projects/' + project + '/checkpoints/' + cid)
        check(code == 200, 'Prelaunch checkpoint lookup failed')
        return row if row.get('state') == expected else None
    def holds(compute_released):
        condition = 'IS NOT NULL' if compute_released else 'IS NULL'
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at " + condition + ") OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) THEN RAISE EXCEPTION 'prelaunch accounting mismatch'; END IF; END $$")
    if cold_recovery is not None:
        cold_recovery.prepare(execute)
    before_boot = execute(['/bin/cat', '/proc/sys/kernel/random/boot_id']).strip()
    key = 'prelaunch-suspend-' + secrets.token_hex(8)
    admitted = cli('suspend', key)
    cid = owned_id(admitted['id'])
    check(cli('suspend', key)['id'] == cid, 'Suspend replay changed identity')
    suspended = wait(lambda: checkpoint_state('suspended'), 'Prelaunch source did not suspend', seconds=300)
    source_receipt = suspended['suspend_receipt']
    check(source_receipt['manifest']['source']['guest_boot_id'] == before_boot and exited(source_receipt['source_exit']['runtime']), 'Suspended source exit differs')
    wait(lambda: state('suspended'), 'Prelaunch source state differs')
    holds(True)
    pins = artifact_pins(workspace, cid)
    ownership_path = workspace / 'checkpoint-artifacts' / (cid + '.ownership.json')
    ownership = read_private(ownership_path)
    check(ownership['phase'] == 'source_exited' and ownership['revision'] == 1, 'Source ownership not unclaimed')
    check(request(endpoint + '/' + peer_id + '/stop', {'key': secrets.token_hex(16)})[0] == 202, 'Peer stop refused')
    wait(lambda: state('stopped', peer_id), 'Peer did not stop')
    check(request(endpoint + '/' + peer_id + '/delete', {'key': secrets.token_hex(16)})[0] == 202, 'Peer deletion refused')
    wait(lambda: state('deleted', peer_id), 'Peer did not delete')
    progress.update(stage='compatibility_fault' if fault_factory is None else 'execution_integrity_fault', peer_policy='normally stopped and deleted before fault injection', original_artifact_pins=pins, source_ownership=ownership)
    view = HelperCPUView(work, progress) if fault_factory is None else fault_factory(work=work, progress=progress, workspace=workspace, checkpoint_id=cid, manifest=source_receipt['manifest'], pins=pins)
    try:
        view.install()
        if fault_factory is not None:
            pins = view.expected_pins
        key = 'prelaunch-resume-' + secrets.token_hex(8)
        attempted = cli('resume', key)
        command = attempted['resume_command']
        operation = owned_id(command['operation_id'])
        check(cli('resume', key)['resume_command'] == command, 'Resume admission replay differs')
        refused = wait(lambda: state('resume_refused'), 'Normal node did not report preclaim refusal', seconds=180)
        observed = checkpoint_state('resuming')
        proof = observed['refusal_observation']
        check(proof['classification'] == getattr(view, 'classification', 'incompatible_preclaim') and proof['probe']['resume'] == command['checkpoint_resume'], 'Refusal proof differs from current attempt')
        if fault_factory is not None:
            view.validate_proof(proof)
        check(refused['current_operation_id'] == operation and refused['generation'] == first['generation'] + 1 and refused['desired_state'] == 'running', 'Refusal changed admitted incarnation')
        holds(False)
        no_launch(workspace, operation)
        check(read_private(ownership_path) == ownership and artifact_pins(workspace, cid) == pins, 'Read-only refusal changed ownership or artifacts')
        progress.update(stage='abort', refusal=proof, refused_machine=refused, holds_retained_before_abort=True, no_launch_before_abort=True)
        key = 'prelaunch-abort-' + secrets.token_hex(8)
        aborting = cli('checkpoint-abort', key)
        check(cli('checkpoint-abort', key)['abort_command'] == aborting['abort_command'], 'Abort admission replay differs')
        aborted = wait(lambda: checkpoint_state('aborted'), 'Exact preclaim abort did not complete', seconds=180)
        receipt = aborted['abort_receipt']
        check(receipt['command'] == aborting['abort_command'] and receipt['command']['resume'] == command['checkpoint_resume'], 'Abort receipt identity differs')
        check(cli('checkpoint-abort', key)['abort_command'] == aborting['abort_command'], 'Cached abort admission replay differs')
        check(checkpoint_state('aborted')['abort_receipt'] == receipt, 'Fresh abort completion read differs')
        after = state('resume_refused')
        check(after and after['desired_state'] == 'suspended' and after['current_operation_id'] == operation and after['generation'] == refused['generation'], 'Abort rolled back identity or exposed normal resume')
        holds(True)
        no_launch(workspace, operation)
        check(read_private(ownership_path) == ownership and artifact_pins(workspace, cid) == pins, 'Abort changed immutable checkpoint payloads or ownership')
        progress.update(stage='fenced', abort_receipt=receipt, aborted_machine=after, compute_released_checkpoint_held=True)
    finally:
        view.restore()
    for action in ('start', 'resume', 'stop', 'suspend'):
        check(request(endpoint + '/' + mid + '/' + action, {'key': secrets.token_hex(16)})[0] == 409, 'Aborted attempt admitted ordinary lifecycle: ' + action)
    no_launch(workspace, operation)
    check(read_private(ownership_path) == ownership and artifact_pins(workspace, cid) == pins, 'Restored helper changed checkpoint')
    if cold_recovery is not None:
        cold_recovery.finish(execute=execute, request=request, wait=wait, state=state, roots=Path(roots), endpoint=endpoint, project=project, first=first, vmctl=vmctl, common=common, sql=sql, checkpoint_id=cid, abort_receipt=receipt, source_workspace=workspace, source_pins=pins, source_ownership=ownership, failed_machine=after, before_boot=before_boot)
        progress['node_after'] = view.identities()['agents-cloud-node.service']
        progress.update(completed=True, stage='complete', no_resume_launch=True, explicit_cold_recovery=not getattr(cold_recovery, 'disposal_only', False), cold_preparation_disposed=getattr(cold_recovery, 'disposal_only', False) and not getattr(cold_recovery, 'launch_recovery_only', False) and not getattr(cold_recovery, 'contained_recovery_only', False), cold_launch_recovered=getattr(cold_recovery, 'launch_recovery_only', False), cold_contained_recovered=getattr(cold_recovery, 'contained_recovery_only', False))
        return
    key = 'prelaunch-delete-' + secrets.token_hex(8)
    deleting = cli('checkpoint-delete', key)
    deleted = wait(lambda: checkpoint_state('retired'), 'Aborted checkpoint cleanup did not complete', seconds=300)
    check(deleted['cleanup_receipt']['artifacts_removed'] is True and deleted['cleanup_receipt']['command']['abort'] == receipt, 'Cleanup lacks exact abort proof')
    check(cli('checkpoint-delete', key)['cleanup_command'] == deleting['cleanup_command'], 'Cached cleanup admission replay differs')
    check(checkpoint_state('retired')['cleanup_receipt'] == deleted['cleanup_receipt'], 'Fresh cleanup completion read differs')
    wait(lambda: state('deleted'), 'Aborted machine did not become deleted')
    for path in workspace.rglob('*'):
        if path.name in ('memory.bin', 'state.bin', 'checkpoint-memory.bin', 'checkpoint-state.bin', 'root.ext4', 'rootfs.ext4', 'data.ext4'):
            check(not path.is_file() and not path.is_symlink(), 'Prelaunch cleanup retained payload')
    sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE released_at IS NULL) THEN RAISE EXCEPTION 'prelaunch cleanup retained holds'; END IF; END $$")
    progress.update(completed=True, stage='complete', stale_valid_grant_injected=False, cli_replay_scope='local admission cache plus fresh CP terminal reads', normal_typed_cleanup=True, cleanup_receipt=deleted['cleanup_receipt'], reservations_released=True, no_resume_launch=True)

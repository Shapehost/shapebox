"""Explicit cold boot from an aborted checkpoint, with two-owner accounting."""
import json
import secrets
import subprocess
import stat
from pathlib import Path

from checkpoint_ack_fixture import read_private
from managed_checkpoint_fixture import check, owned_id
from prelaunch_refusal_fixture import artifact_pins, no_launch
from helper_crash_fixture import ready_node, requalify


class ColdRecovery:
    def __init__(self, progress, command, work):
        self.progress = progress
        self.command = command
        self.work = Path(work)
        self.token = secrets.token_hex(16)
        self.unit = 'ac-cold-volatile-' + self.token
        self.markers = None

    def prepare(self, execute):
        self.markers = execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker'])
        check(len(self.markers) == 64, 'Cold source disk markers missing')
        execute(['/bin/sh', '-c', 'set -eu; printf %s "$1" > /run/ac-cold-volatile; systemd-run --unit="$2" /bin/sleep infinity; systemctl is-active --quiet "$2"', 'sh', self.token, self.unit])
        check(execute(['/bin/cat', '/run/ac-cold-volatile']) == self.token, 'Cold source volatile marker missing')
        self.progress.update(completed=False, stage='source_prepared', transient_unit=self.unit, volatile_marker_present=True)

    def qualify_restored(self, *, request, wait, abort_receipt):
        # The compatibility fault can interrupt auto-qualification. Retire that
        # exact journal through the existing typed path before asking for Ready.
        unit = Path('/etc/systemd/system/agents-cloud-node.service')
        metadata = unit.lstat()
        check(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and metadata.st_nlink == 1, 'Unsafe owned node unit')
        original_unit = unit.read_text()
        check(original_unit == read_private(self.work / 'apply-plan.json')['node_unit'], 'Node unit differs from the installed plan')
        unit_identity = (metadata.st_dev, metadata.st_ino)
        recovery_progress = {'original_candidate_generation': abort_receipt['command']['resume']['manifest']['source']['node_generation_sha256']}
        self.progress['qualification_recovery'] = recovery_progress
        identity_path = Path('/var/lib/agents-cloud/service-agent/identity.json')
        read_private(identity_path, uid=61002)
        requalify(command=self.command, identity_path=identity_path, wait=wait, request=request, progress=recovery_progress)
        after_unit = unit.lstat()
        check(stat.S_ISREG(after_unit.st_mode) and after_unit.st_uid == 0 and after_unit.st_nlink == 1 and (after_unit.st_dev, after_unit.st_ino) == unit_identity and unit.read_text() == original_unit, 'Qualification recovery did not restore exact node unit')
        # Restarting the helper/node may trigger a fresh qualification smoke.
        # Service liveness and restored CPU input are not current admission proof.
        def restored_ready():
            identity = read_private('/var/lib/agents-cloud/service-agent/identity.json', uid=61002)
            node = abort_receipt['command']['resume']['manifest']['source']['node_id']
            check(identity['node_id'] == node, 'Restored node identity changed')
            qualification = identity.get('qualification') or {}
            if not qualification.get('accepted'):
                return None
            code, listing = request('/v1/nodes')
            return qualification if code == 200 and ready_node(listing, node, qualification) else None
        self.progress.update(stage='restored_qualification')
        qualification = wait(restored_ready, 'Restored node did not regain current qualification', seconds=180)
        self.progress.update(restored_qualification=qualification, restored_node_ready=True)
        return qualification

    def before_source_collection(self, **context):
        pass

    def finish_current_owner(self, *, request, wait, state, endpoint, mid, **context):
        check(request(endpoint + '/' + mid + '/delete', {'key': secrets.token_hex(16)})[0] == 202, 'Cold owner ordinary deletion refused')
        wait(lambda: state('deleted'), 'Cold owner did not delete', seconds=180)

    def finish(self, *, execute, request, wait, state, roots, endpoint, project, first, vmctl, common, sql, checkpoint_id, abort_receipt, source_workspace, source_pins, source_ownership, failed_machine, before_boot):
        mid = owned_id(first['id'])
        cid = owned_id(checkpoint_id)
        route = endpoint + '/' + mid + '/checkpoint-cold-recover'
        checkpoint_route = '/v1/projects/' + project + '/checkpoints/' + cid
        def cli(action, key, acknowledge=False):
            argv = [str(vmctl), 'user', action, *common, '--project', project, '--timeout', '60s', '--machine', mid, '--request', key]
            if acknowledge:
                argv.append('--acknowledge-process-loss')
            result = subprocess.run(argv, capture_output=True, timeout=65)
            if result.returncode != 0:
                self.progress['cli_failure'] = {'action': action, 'exit_code': result.returncode, 'stdout_bytes': len(result.stdout), 'stderr_bytes': len(result.stderr)}
            check(result.returncode == 0 and len(result.stdout) <= 2 << 20, 'Cold CLI failed: ' + action)
            return json.loads(result.stdout)
        def cold_status(completed=False):
            code, body = request(route)
            check(code == 200, 'Cold status read failed')
            row = body['cold_recovery']
            return row if not completed or row.get('receipt') else None
        def checkpoint_status(retired=False):
            code, row = request(checkpoint_route)
            check(code == 200, 'Cold source checkpoint read failed')
            return row if not retired or row['state'] == 'retired' else None
        self.qualify_restored(request=request, wait=wait, abort_receipt=abort_receipt)
        for body in ({'key': secrets.token_hex(16)}, {'key': secrets.token_hex(16), 'acknowledge_process_loss': False}):
            check(request(route, body)[0] == 400, 'Cold boot accepted missing process-loss acknowledgement')
        sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE machine_id='" + mid + "') THEN RAISE EXCEPTION 'missing acknowledgement allocated cold owner'; END IF; END $$")
        unchanged = state('resume_refused')
        check(unchanged and unchanged['current_operation_id'] == failed_machine['current_operation_id'] and unchanged['generation'] == failed_machine['generation'], 'Missing acknowledgement changed incarnation')
        self.progress.update(stage='admission', missing_acknowledgement_denied=True, negative_admission_allocated_nothing=True)
        key = 'cold-recover-' + secrets.token_hex(8)
        admitted = cli('checkpoint-cold-recover', key, True)['cold_recovery']
        command = admitted['command']
        op = owned_id(admitted['operation_id'])
        check(cli('checkpoint-cold-recover', key, True)['cold_recovery']['command'] == command, 'Cold cached admission replay differs')
        check(command['version'] == 6 and command['action'] == 'machine.checkpoint.cold-recover', 'Cold command is not a dedicated v6 action')
        check(op != failed_machine['current_operation_id'], 'Cold recovery reused failed attempt')
        completed = wait(lambda: cold_status(True), 'Cold recovery receipt did not arrive', seconds=300)
        receipt = completed['receipt']
        check(receipt['process_state_lost'] is True and receipt['command']['abort'] == abort_receipt and receipt['command']['disk_consistency'] == 'crash_consistent', 'Cold receipt source or process-loss contract differs')
        running = wait(lambda: state('running'), 'Cold machine did not run', seconds=120)
        check(running['current_operation_id'] == op and running['generation'] == failed_machine['generation'] + 1, 'Cold incarnation differs')
        check(request(route, {'key': secrets.token_hex(16), 'acknowledge_process_loss': True})[0] == 409, 'Cold source admitted a second successor')
        target_workspace = roots / op
        check(target_workspace != source_workspace and target_workspace.is_dir(), 'Cold owner does not have a distinct workspace')
        original = read_private(source_workspace / 'persistent' / (owned_id(first['current_operation_id']) + '.started.json'))
        check(receipt['status']['evidence']['runtime_uid'] != original['evidence']['runtime_uid'], 'Cold owner reused source runtime UID')
        check(execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker']) == self.markers, 'Cold boot lost paired disk markers')
        boot = execute(['/bin/cat', '/proc/sys/kernel/random/boot_id']).strip()
        check(boot != before_boot and boot == receipt['status']['guest_boot_id'], 'Cold boot did not establish a new identity')
        execute(['/bin/sh', '-c', 'set -eu; test ! -e /run/ac-cold-volatile; if systemctl is-active --quiet "$1"; then exit 1; fi', 'sh', self.unit])
        new_marker = secrets.token_hex(16)
        execute(['/bin/sh', '-c', 'set -eu; printf %s \"$1\" > /candidate-root-marker; printf %s \"$1\" > /data/candidate-data-marker; sync', 'sh', new_marker])
        check(execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker']) == new_marker * 2, 'Cold pair is not independently writable')
        check(artifact_pins(source_workspace, cid) == source_pins, 'Cold boot changed retained checkpoint artifacts')
        check(read_private(source_workspace / 'checkpoint-artifacts' / (cid + '.ownership.json')) == source_ownership, 'Cold boot claimed warm-resume ownership')
        no_launch(source_workspace, failed_machine['current_operation_id'])
        for name in ('restore.json', 'restart.json'):
            check(not (target_workspace / name).exists(), 'Cold owner fabricated another lifecycle provenance')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE operation_id='" + op + "' AND source_disk_mib>0 AND source_disk_released_at IS NULL) THEN RAISE EXCEPTION 'cold dual-owner reservation missing'; END IF; END $$")
        self.progress.update(stage='stop', cold_command=command, cold_receipt=receipt, running_machine=running, disk_markers_retained=True, fresh_pair_independently_writable=True, fresh_boot_identity=True, distinct_runtime_uid=True, volatile_state_lost=True, source_artifacts_unchanged=True, both_owner_holds_retained=True, second_successor_denied=True)
        check(request(endpoint + '/' + mid + '/stop', {'key': secrets.token_hex(16)})[0] == 202, 'Cold owner stop refused')
        wait(lambda: state('stopped'), 'Cold owner did not stop', seconds=180)
        self.before_source_collection(request=request, state=state, endpoint=endpoint, mid=mid, roots=roots, sql=sql)
        key = 'cold-source-delete-' + secrets.token_hex(8)
        deleting = cli('checkpoint-delete', key)['checkpoint']
        deleted = wait(lambda: checkpoint_status(True), 'Cold source cleanup did not retire checkpoint', seconds=300)
        cleanup = deleted['cleanup_receipt']
        check(cleanup['artifacts_removed'] is True and cleanup['command']['abort'] == abort_receipt and cleanup['command']['cold'] == receipt, 'Old-source cleanup lacks exact cold binding')
        check(cli('checkpoint-delete', key)['checkpoint']['cleanup_command'] == deleting['cleanup_command'], 'Old-source cleanup cached admission replay differs')
        check(state('stopped'), 'Old-source cleanup changed current stopped owner')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NOT NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE operation_id='" + op + "' AND source_disk_released_at IS NOT NULL AND source_cleanup_receipt IS NOT NULL) THEN RAISE EXCEPTION 'cold staged cleanup accounting differs'; END IF; END $$")
        self.progress.update(stage='delete_current', source_cleanup_receipt=cleanup, source_debt_released_current_disk_held=True)
        self.finish_current_owner(execute=execute, request=request, wait=wait, state=state, endpoint=endpoint, mid=mid, project=project, vmctl=vmctl, common=common, sql=sql, target_workspace=target_workspace, cold_command=command, cold_receipt=receipt, markers=new_marker * 2, cold_boot=boot, source_cleanup=cleanup)
        for workspace in (source_workspace, target_workspace):
            for path in workspace.rglob('*'):
                if path.name in ('memory.bin', 'state.bin', 'checkpoint-memory.bin', 'checkpoint-state.bin', 'root.ext4', 'rootfs.ext4', 'data.ext4'):
                    check(not path.is_file() and not path.is_symlink(), 'Cold cleanup retained a disk or RAM payload')
        sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL) THEN RAISE EXCEPTION 'cold cleanup retained holds'; END IF; END $$")
        self.progress.update(completed=True, stage='complete', all_holds_released=True, both_owner_payloads_removed=True, cli_replay_scope='local admission cache plus fresh CP terminal reads', corrupted_ram_tested=False)

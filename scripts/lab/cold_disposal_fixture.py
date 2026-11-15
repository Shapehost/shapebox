"""Installed disposal of an observed partial cold disk preparation."""
import hashlib
import json
from pathlib import Path
import secrets
import stat
import subprocess

from checkpoint_ack_fixture import read_private
from cold_disposal_fault import PrivatePreparationFault, PinnedProcess
from cold_recovery_fixture import ColdRecovery
from managed_checkpoint_fixture import check, owned_id
from prelaunch_refusal_fixture import artifact_pins, no_launch


class ColdDisposal(ColdRecovery):
    disposal_only = True

    def finish(self, *, execute, request, wait, state, roots, endpoint, project, first, vmctl, common, sql, checkpoint_id, abort_receipt, source_workspace, source_pins, source_ownership, failed_machine, before_boot):
        mid, cid = owned_id(first['id']), owned_id(checkpoint_id)
        route = endpoint + '/' + mid + '/checkpoint-cold-recover'
        checkpoint_route = '/v1/projects/' + project + '/checkpoints/' + cid
        data = source_workspace / 'checkpoint-artifacts' / cid / 'data.ext4'
        check(source_pins['data.ext4'] == abort_receipt['command']['resume']['manifest']['artifacts']['data']['sha256'], 'Source data pin differs')

        def cli(action, key, acknowledge=False):
            argv = [str(vmctl), 'user', action, *common, '--project', project, '--timeout', '60s', '--machine', mid, '--request', key]
            if acknowledge:
                argv.append('--acknowledge-process-loss')
            done = subprocess.run(argv, capture_output=True, timeout=65)
            if done.returncode:
                self.progress['cli_failure'] = {'action': action, 'exit_code': done.returncode, 'stdout_bytes': len(done.stdout), 'stderr_bytes': len(done.stderr)}
            check(done.returncode == 0 and len(done.stdout) <= 2 << 20, 'Cold disposal CLI failed: ' + action)
            return json.loads(done.stdout)

        def status(disposed=False):
            code, body = request(route)
            check(code == 200, 'Cold disposal status unavailable')
            row = body['cold_recovery']
            return row if not disposed or row.get('disposal_receipt') else None

        fault = PrivatePreparationFault(self.work, data, self.progress.setdefault('fault', {}))
        try:
            fault.setup()
            self.qualify_restored(request=request, wait=wait, abort_receipt=abort_receipt)
            node = PinnedProcess('agents-cloud-node.service')
            try:
                node.pause()
                key = 'cold-partial-' + secrets.token_hex(8)
                admitted = cli('checkpoint-cold-recover', key, True)['cold_recovery']
                outer = admitted['command']
                cold = outer['checkpoint_cold_recovery']
                operation = owned_id(admitted['operation_id'])
                target = Path(roots) / operation
                claim = source_workspace / 'persistent-checkpoints' / (owned_id(failed_machine['current_operation_id']) + '.cold-claim.json')
                self.progress.update(stage='armed_partial_preparation', cold_command=outer, target_operation=operation)
                fault.arm(claim, cold, target)
            finally:
                node.close()
            fault.join_call(cold)
            journal = target / 'checkpoint-cold-recovery'
            allocation = read_private(journal / 'root.ext4.created.json')
            fleet = read_private(Path(roots) / (operation + '.json'))
            jail = target / 'persistent-disks' / operation / 'jails/firecracker' / operation / 'root'
            root_disk = jail / 'root.ext4'
            metadata = root_disk.lstat()
            check(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1 and stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_uid == fleet['runtime_uid'] and metadata.st_gid == fleet['runtime_gid'], 'Partial root clone ownership differs')
            check(metadata.st_dev == allocation['object']['device'] and metadata.st_ino == allocation['object']['inode'], 'Partial clone inode differs from allocation receipt')
            with root_disk.open('rb') as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            expected = cold['abort']['command']['resume']['manifest']['artifacts']['root']
            check(metadata.st_size == expected['bytes'] and digest == expected['sha256'], 'Partial root clone is not the authenticated complete root disk')
            for path in [jail / 'data.ext4', journal / 'data.ext4.created.json', journal / 'prepared.json', journal / 'launch.json', journal / 'completed.json', target / 'persistent' / (operation + '.intent.json'), target / 'persistent' / (operation + '.started.json')]:
                check(not path.exists() and not path.is_symlink(), 'Fault did not stop at partial prelaunch preparation')
            no_launch(target, operation)
            check(not status().get('receipt'), 'Partial preparation unexpectedly has completed cold result')
            check(artifact_pins(source_workspace, cid) == source_pins and read_private(source_workspace / 'checkpoint-artifacts' / (cid + '.ownership.json')) == source_ownership, 'Fault changed source artifacts or ownership')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE operation_id='" + operation + "' AND source_disk_released_at IS NULL AND receipt IS NULL) THEN RAISE EXCEPTION 'partial cold preparation released holds'; END IF; END $$")
            self.progress.update(stage='disposal', root_allocation=allocation, partial_root_sha256=digest, partial_root_bytes=metadata.st_size, data_clone_absent=True, no_launch_markers=True, source_unchanged=True, partial_holds_retained=True)
            key = 'cold-dispose-' + secrets.token_hex(8)
            disposing = cli('checkpoint-cold-dispose', key)['cold_recovery']
            check(cli('checkpoint-cold-dispose', key)['cold_recovery']['disposal_command'] == disposing['disposal_command'], 'Disposal cached admission replay differs')
            disposed = wait(lambda: status(True), 'Typed cold disposal did not complete', seconds=180)
            receipt = disposed['disposal_receipt']
            check(receipt['command'] == disposing['disposal_command'] and receipt['command']['cold'] == cold and receipt['no_launch_verified'] is True and receipt['artifacts_removed'] is True and receipt['target_allocated'] is True, 'Cold disposal proof differs from allocated unlaunched owner')
            check(status(True)['disposal_receipt'] == receipt, 'Fresh disposal completion read differs')
            machine = wait(lambda: state('cold_disposed'), 'Disposed state was not published')
            check(machine['desired_state'] == 'suspended' and machine['current_operation_id'] == operation and machine['generation'] == failed_machine['generation'] + 1, 'Disposal rolled back failed cold identity')
            check(not root_disk.exists() and not root_disk.is_symlink(), 'Disposal retained partial root payload')
            check(artifact_pins(source_workspace, cid) == source_pins and read_private(source_workspace / 'checkpoint-artifacts' / (cid + '.ownership.json')) == source_ownership, 'Disposal removed or changed original checkpoint')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NOT NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE operation_id='" + operation + "' AND source_disk_released_at IS NULL AND disposal_receipt IS NOT NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) THEN RAISE EXCEPTION 'cold disposal did not preserve source or logical-machine holds'; END IF; END $$")
            for action in ('start', 'resume', 'suspend', 'stop', 'delete'):
                check(request(endpoint + '/' + mid + '/' + action, {'key': secrets.token_hex(16)})[0] == 409, 'Disposed unlaunched owner admitted ordinary lifecycle: ' + action)
            check(request(route, {'key': secrets.token_hex(16), 'acknowledge_process_loss': True})[0] == 409, 'Disposed cold source admitted a second successor')
            self.progress.update(stage='source_collection', disposal_receipt=receipt, disposed_machine=machine, target_compute_and_disk_released=True, source_and_logical_machine_held=True, generation_preserved=True)
            key = 'disposed-source-delete-' + secrets.token_hex(8)
            deleting = cli('checkpoint-delete', key)['checkpoint']
            def retired():
                code, row = request(checkpoint_route)
                check(code == 200, 'Disposed source checkpoint lookup failed')
                return row if row.get('state') == 'retired' else None
            deleted = wait(retired, 'Disposed source cleanup did not finish', seconds=300)
            cleanup = deleted['cleanup_receipt']
            check(cleanup['command']['disposal'] == receipt and cleanup['command']['abort'] == abort_receipt and cleanup['command']['start_operation_id'] == cold['abort']['command']['resume']['manifest']['source']['start_operation_id'] and cleanup['artifacts_removed'] is True, 'Source cleanup invented a cold runtime exit or changed source identity')
            check(cli('checkpoint-delete', key)['checkpoint']['cleanup_command'] == deleting['cleanup_command'], 'Source cleanup cached admission replay differs')
            wait(lambda: state('deleted'), 'Disposed machine did not reach deleted')
            for workspace in (source_workspace, target):
                for path in workspace.rglob('*'):
                    if path.name in ('memory.bin', 'state.bin', 'checkpoint-memory.bin', 'checkpoint-state.bin', 'root.ext4', 'rootfs.ext4', 'data.ext4'):
                        check(not path.is_file() and not path.is_symlink(), 'Disposal cleanup retained owned payload')
            sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL) THEN RAISE EXCEPTION 'disposed source cleanup retained holds'; END IF; END $$")
            self.progress.update(completed=True, stage='complete', source_cleanup_receipt=cleanup, all_holds_released=True, cold_boot_completed=False, cli_replay_scope='local admission cache plus fresh CP terminal reads', launch_uncertainty_tested=False)
        finally:
            fault.close()

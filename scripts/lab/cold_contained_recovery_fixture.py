"""Installed explicit recovery of an interrupted launched cold owner."""
import json
from pathlib import Path
import secrets
import subprocess

from checkpoint_ack_fixture import read_private
from cold_contained_fault import ContainedOwnerFault
from cold_recovery_fixture import ColdRecovery
from managed_checkpoint_fixture import check, owned_id
from prelaunch_refusal_fixture import artifact_pins, no_launch


class ColdContainedRecovery(ColdRecovery):
    disposal_only = True
    contained_recovery_only = True

    def finish(self, *, execute, request, wait, state, roots, endpoint, project, first, vmctl, common, sql, checkpoint_id, abort_receipt, source_workspace, source_pins, source_ownership, failed_machine, before_boot):
        mid, cid = owned_id(first['id']), owned_id(checkpoint_id)
        route = endpoint + '/' + mid + '/checkpoint-cold-recover'
        checkpoint_route = '/v1/projects/' + project + '/checkpoints/' + cid
        data = source_workspace / 'checkpoint-artifacts' / cid / 'data.ext4'
        check(source_pins['data.ext4'] == abort_receipt['command']['resume']['manifest']['artifacts']['data']['sha256'], 'Source data pin differs')

        def cli(action, key, acknowledge=False):
            argv = [str(vmctl), 'user', action, *common, '--project', project, '--timeout', '60s', '--machine', mid, '--request', key]
            if acknowledge:
                argv.extend(['--acknowledge-target-data-loss', '--acknowledge-termination'] if action == 'checkpoint-cold-recover-contained' else ['--acknowledge-process-loss'])
            done = subprocess.run(argv, capture_output=True, timeout=65)
            if done.returncode:
                self.progress['cli_failure'] = {'action': action, 'exit_code': done.returncode, 'stdout_bytes': len(done.stdout), 'stderr_bytes': len(done.stderr)}
            check(done.returncode == 0 and len(done.stdout) <= 2 << 20, 'Cold launch recovery CLI failed: ' + action)
            return json.loads(done.stdout)

        def status(recovered=False):
            code, body = request(route)
            check(code == 200, 'Cold launch recovery status unavailable')
            row = body['cold_recovery']
            return row if not recovered or row.get('contained_recovery_receipt') else None

        self.qualify_restored(request=request, wait=wait, abort_receipt=abort_receipt)
        fault = ContainedOwnerFault(self.work, self.progress.setdefault('fault', {}))
        try:
            fault.node.pause()
            fault.arm()
            key = 'cold-launched-' + secrets.token_hex(8)
            admitted = cli('checkpoint-cold-recover', key, True)['cold_recovery']
            outer = admitted['command']
            cold = outer['checkpoint_cold_recovery']
            operation = owned_id(admitted['operation_id'])
            target = Path(roots) / operation
            claim = source_workspace / 'persistent-checkpoints' / (owned_id(failed_machine['current_operation_id']) + '.cold-claim.json')
            self.progress.update(stage='awaiting_launch', cold_command=outer, target_operation=operation)
            fault.node.resume()
            fault.freeze_launched(target, cold, claim)
            fault.expire_original_grant()
            check(not status().get('receipt'), 'Interrupted launch unexpectedly has completed cold result')
            check(request(route, {'key':secrets.token_hex(16), 'acknowledge_process_loss':True})[0] == 409, 'Expired uncertain launch admitted a duplicate cold owner')
            check(artifact_pins(source_workspace, cid) == source_pins and read_private(source_workspace / 'checkpoint-artifacts' / (cid + '.ownership.json')) == source_ownership, 'Launch fault changed source artifacts or ownership')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE operation_id='" + operation + "' AND source_disk_released_at IS NULL AND receipt IS NULL) THEN RAISE EXCEPTION 'expired cold launch released holds'; END IF; END $$")
            self.progress.update(expiry_retained_all_holds=True, source_unchanged=True)
            fault.kill_exact_helper()
            recovery_route = endpoint + '/' + mid + '/checkpoint-cold-recover-contained'
            check(request(recovery_route, {'key':secrets.token_hex(16)})[0] in (400,409,422), 'Unacknowledged target loss was accepted')
            key = 'cold-dead-launch-' + secrets.token_hex(8)
            recovering = cli('checkpoint-cold-recover-contained', key, True)['cold_recovery']
            check(cli('checkpoint-cold-recover-contained', key, True)['cold_recovery']['contained_recovery_command'] == recovering['contained_recovery_command'], 'Recovery cached admission replay differs')
            fault.resume_worker()
            recovered = wait(lambda: status(True), 'Typed cold launch recovery did not complete', seconds=240)
            fault.verify_restart()
            receipt = recovered['contained_recovery_receipt']
            check(receipt['command'] == recovering['contained_recovery_command'] and receipt['command']['cold'] == cold and receipt['artifacts_removed'] is True, 'Cold launch recovery receipt differs')
            check('no_launch_verified' not in receipt and 'status' not in receipt and 'process' not in receipt, 'Launch recovery invented no-launch or stopped runtime')
            check(receipt['helper_exited'] is True and receipt['kill_issued'] is True and receipt['resources_removed'] is True and receipt['prepared_sha256'] == fault.prepared_sha256 and receipt['containment_sha256'] == fault.containment_sha256 and receipt['helper'] == fault.prepared['helper'] and receipt['cgroup'] == fault.prepared['cgroup'] and receipt['host_boot_id'] == fault.prepared['boot_id'], 'Recovery receipt does not bind observed exact dead owners')
            check(status(True)['contained_recovery_receipt'] == receipt, 'Fresh recovery completion read differs')
            machine = wait(lambda: state('cold_contained_recovered'), 'Recovered state was not published')
            check(machine['desired_state'] == 'suspended' and machine['current_operation_id'] == operation and machine['generation'] == failed_machine['generation'] + 1, 'Recovery rolled back failed cold identity')
            check(not (target / 'persistent-disks' / operation).exists(), 'Launch recovery retained target payload directory')
            check(artifact_pins(source_workspace, cid) == source_pins and read_private(source_workspace / 'checkpoint-artifacts' / (cid + '.ownership.json')) == source_ownership, 'Recovery removed or changed original checkpoint')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NOT NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE operation_id='" + operation + "' AND source_disk_released_at IS NULL AND contained_recovery_receipt IS NOT NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) THEN RAISE EXCEPTION 'cold launch recovery did not preserve source or logical-machine holds'; END IF; END $$")
            for action in ('start', 'resume', 'suspend', 'stop', 'delete'):
                check(request(endpoint + '/' + mid + '/' + action, {'key': secrets.token_hex(16)})[0] == 409, 'Recovered incomplete launched owner admitted ordinary lifecycle: ' + action)
            check(request(route, {'key': secrets.token_hex(16), 'acknowledge_process_loss': True})[0] == 409, 'Recovered cold source admitted a second successor')
            self.progress.update(stage='source_collection', contained_recovery_receipt=receipt, recovered_machine=machine, target_compute_and_disk_released=True, source_and_logical_machine_held=True, generation_preserved=True)
            key = 'recovered-source-delete-' + secrets.token_hex(8)
            deleting = cli('checkpoint-delete', key)['checkpoint']
            def retired():
                code, row = request(checkpoint_route)
                check(code == 200, 'Disposed source checkpoint lookup failed')
                return row if row.get('state') == 'retired' else None
            deleted = wait(retired, 'Disposed source cleanup did not finish', seconds=300)
            cleanup = deleted['cleanup_receipt']
            check(cleanup['command']['contained_recovery'] == receipt and cleanup['command']['abort'] == abort_receipt and cleanup['command']['start_operation_id'] == cold['abort']['command']['resume']['manifest']['source']['start_operation_id'] and cleanup['artifacts_removed'] is True, 'Source cleanup invented a cold runtime exit or changed source identity')
            check(cli('checkpoint-delete', key)['checkpoint']['cleanup_command'] == deleting['cleanup_command'], 'Source cleanup cached admission replay differs')
            wait(lambda: state('deleted'), 'Recovered machine did not reach deleted')
            for workspace in (source_workspace, target):
                for path in workspace.rglob('*'):
                    if path.name in ('memory.bin', 'state.bin', 'checkpoint-memory.bin', 'checkpoint-state.bin', 'root.ext4', 'rootfs.ext4', 'data.ext4'):
                        check(not path.is_file() and not path.is_symlink(), 'Recovery cleanup retained owned payload')
            sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL) THEN RAISE EXCEPTION 'recovered source cleanup retained holds'; END IF; END $$")
            self.progress.update(completed=True, stage='complete', source_cleanup_receipt=cleanup, all_holds_released=True, cold_boot_completed=False, cli_replay_scope='local admission cache plus fresh CP terminal reads', launch_uncertainty_tested=True, grant_expiry_retained_holds=True)
        finally:
            fault.close()

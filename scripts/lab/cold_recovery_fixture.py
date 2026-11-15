"""Explicit cold boot from an aborted checkpoint, with two-owner accounting."""
import json
import secrets
import subprocess

from checkpoint_ack_fixture import read_private
from managed_checkpoint_fixture import check, owned_id
from prelaunch_refusal_fixture import artifact_pins, no_launch


class ColdRecovery:
    def __init__(self, progress):
        self.progress = progress
        self.token = secrets.token_hex(16)
        self.unit = 'ac-cold-volatile-' + self.token
        self.markers = None

    def prepare(self, execute):
        self.markers = execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker'])
        check(len(self.markers) == 64, 'Cold source disk markers missing')
        execute(['/bin/sh', '-c', 'set -eu; printf %s "$1" > /run/ac-cold-volatile; systemd-run --unit="$2" /bin/sleep infinity; systemctl is-active --quiet "$2"', 'sh', self.token, self.unit])
        check(execute(['/bin/cat', '/run/ac-cold-volatile']) == self.token, 'Cold source volatile marker missing')
        self.progress.update(completed=False, stage='source_prepared', transient_unit=self.unit, volatile_marker_present=True)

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
        key = 'cold-source-delete-' + secrets.token_hex(8)
        deleting = cli('checkpoint-delete', key)['checkpoint']
        deleted = wait(lambda: checkpoint_status(True), 'Cold source cleanup did not retire checkpoint', seconds=300)
        cleanup = deleted['cleanup_receipt']
        check(cleanup['artifacts_removed'] is True and cleanup['command']['abort'] == abort_receipt and cleanup['command']['cold'] == receipt, 'Old-source cleanup lacks exact cold binding')
        check(cli('checkpoint-delete', key)['checkpoint']['cleanup_command'] == deleting['cleanup_command'], 'Old-source cleanup cached admission replay differs')
        check(state('stopped'), 'Old-source cleanup changed current stopped owner')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NOT NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE operation_id='" + op + "' AND source_disk_released_at IS NOT NULL AND source_cleanup_receipt IS NOT NULL) THEN RAISE EXCEPTION 'cold staged cleanup accounting differs'; END IF; END $$")
        self.progress.update(stage='delete_current', source_cleanup_receipt=cleanup, source_debt_released_current_disk_held=True)
        check(request(endpoint + '/' + mid + '/delete', {'key': secrets.token_hex(16)})[0] == 202, 'Cold owner ordinary deletion refused')
        wait(lambda: state('deleted'), 'Cold owner did not delete', seconds=180)
        for workspace in (source_workspace, target_workspace):
            for path in workspace.rglob('*'):
                if path.name in ('memory.bin', 'state.bin', 'checkpoint-memory.bin', 'checkpoint-state.bin', 'root.ext4', 'rootfs.ext4', 'data.ext4'):
                    check(not path.is_file() and not path.is_symlink(), 'Cold cleanup retained a disk or RAM payload')
        sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL) THEN RAISE EXCEPTION 'cold cleanup retained holds'; END IF; END $$")
        self.progress.update(completed=True, stage='complete', all_holds_released=True, both_owner_payloads_removed=True, cli_replay_scope='local admission cache plus fresh CP terminal reads', corrupted_ram_tested=False)

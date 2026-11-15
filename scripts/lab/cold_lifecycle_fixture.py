"""Installed cold-owner restart and subsequent same-RAM checkpoint continuity."""
import json
import secrets
import subprocess
import time

from cold_recovery_fixture import ColdRecovery
from managed_checkpoint_fixture import check, owned_id, counter_observation, validate_continuity, exited


def successor(before, after):
    check(after['generation'] == before['generation'] + 1, 'Lifecycle generation did not advance exactly once')
    check(after['assignment_id'] != before['assignment_id'], 'Lifecycle assignment was reused')
    check(after['current_operation_id'] != before['current_operation_id'], 'Lifecycle operation was reused')


class ColdLifecycle(ColdRecovery):
    def before_source_collection(self, *, request, state, endpoint, mid, roots, sql):
        before = state('stopped')
        owners = sorted(p.name for p in roots.iterdir())
        allocation_query = "SELECT json_build_array((SELECT count(*) FROM operations WHERE action='machine.start'),(SELECT count(*) FROM machine_incarnations WHERE machine_id='" + mid + "'))"
        allocations = sql(allocation_query).strip()
        check(request(endpoint + '/' + mid + '/start', {'key': secrets.token_hex(16)})[0] == 409, 'Cold restart accepted uncollected source debt')
        after = state('stopped')
        check(after and all(before[k] == after[k] for k in ('generation', 'assignment_id', 'current_operation_id', 'desired_state', 'observed_state')) and owners == sorted(p.name for p in roots.iterdir()), 'Rejected cold restart changed machine or owners')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries WHERE machine_id='" + mid + "' AND source_disk_released_at IS NULL AND source_cleanup_receipt IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NOT NULL) THEN RAISE EXCEPTION 'rejected restart changed debt'; END IF; END $$")
        check(sql(allocation_query).strip() == allocations, 'Rejected cold restart allocated an operation or incarnation')
        self.progress['uncollected_source_restart_denied'] = True

    def finish_current_owner(self, *, execute, request, wait, state, endpoint, mid, project, vmctl, common, sql, target_workspace, cold_command, cold_receipt, markers, cold_boot, source_cleanup):
        flow = self.progress.setdefault('lifecycle', {'completed': False, 'cycles': []})
        def cli(action, key):
            result = subprocess.run([str(vmctl), 'user', action, *common, '--project', project, '--timeout', '60s', '--machine', mid, '--request', key], capture_output=True, timeout=65)
            check(result.returncode == 0 and len(result.stdout) <= 2 << 20, 'Cold lifecycle CLI failed: ' + action)
            return json.loads(result.stdout)
        def checkpoint(cid, expected):
            code, row = request('/v1/projects/' + project + '/checkpoints/' + owned_id(cid))
            check(code == 200, 'Cold lifecycle checkpoint read failed')
            return row if row['state'] == expected else None
        stopped = state('stopped')
        flow['stage'] = 'restart'
        key = 'cold-owner-start-' + secrets.token_hex(8)
        code, admitted_start = request(endpoint + '/' + mid + '/start', {'key': key})
        check(code == 202, 'Collected cold owner restart refused')
        code, replayed_start = request(endpoint + '/' + mid + '/start', {'key': key})
        check(code == 202 and replayed_start.get('replayed') is True and all(admitted_start['machine'][k] == replayed_start['machine'][k] for k in ('current_operation_id', 'assignment_id', 'generation')), 'Start server idempotency replay changed incarnation')
        current = wait(lambda: state('running'), 'Cold owner restart did not run', seconds=180)
        successor(stopped, current)
        boot = execute(['/bin/cat', '/proc/sys/kernel/random/boot_id']).strip()
        check(boot != cold_boot, 'Restart reused cold guest boot identity')
        check(execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker']) == markers, 'Restart lost cold disk writes')
        flow.update(restarted_machine=current, restart_boot=boot, restart_disk_markers_retained=True, start_server_replay=True, checkpoint_replay_scope='CLI admission cache with fresh CP terminal reads')
        # Counter state lives in the running shell; tmpfs is only its observation.
        script = 'echo $$ > /run/ac-cold-counter.pid; n=200000; while :; do n=$((n+1)); printf "%s\\n" "$n" > /run/ac-cold-counter.next; mv /run/ac-cold-counter.next /run/ac-cold-counter; sleep 1; done'
        execute(['/bin/sh', '-c', 'set -eu; test ! -e /run/ac-cold-counter.pid; umask 077; cat > /run/ac-cold-counter.sh <<\'COUNTER\'\n' + script + '\nCOUNTER\nsystemd-run --quiet --collect --unit=agents-cloud-cold-counter --property=MemoryMax=16777216 --property=TasksMax=16 --property=NoNewPrivileges=yes /bin/sh /run/ac-cold-counter.sh; sleep 2'])
        probe = ['/bin/sh', '-c', 'set -eu; p=$(cat /run/ac-cold-counter.pid); printf "%s\\n" "$p"; awk \'{print $22}\' /proc/$p/stat; cat /run/ac-cold-counter; cat /proc/sys/kernel/random/boot_id; date +%s']
        def observe():
            start = time.time()
            value = counter_observation(execute(probe))
            end = time.time()
            check(start - 3 <= value['unix_time'] <= end + 3, 'Cold descendant guest clock outside exec bracket')
            return dict(value, host_before=start, host_after=end)
        before = observe()
        for cycle in range(2):
            flow['stage'] = 'suspend_' + str(cycle + 1)
            key = 'cold-descendant-suspend-' + secrets.token_hex(8)
            admitted = cli('suspend', key)['checkpoint']
            check(cli('suspend', key)['checkpoint']['id'] == admitted['id'], 'Suspend cached admission replay differs')
            cid = owned_id(admitted['id'])
            suspended = wait(lambda: checkpoint(cid, 'suspended'), 'Cold descendant suspend failed', seconds=300)
            receipt = suspended['suspend_receipt']
            source = receipt['manifest']['source']
            check(source['disk_owner_operation_id'] == cold_command['operation_id'] and source['generation'] == current['generation'] and source['guest_boot_id'] == before['boot_id'], 'Cold descendant source lineage differs')
            check(exited(receipt['source_exit']['runtime']) and state('suspended'), 'Cold descendant source remains live')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NOT NULL) THEN RAISE EXCEPTION 'cold descendant suspend accounting differs'; END IF; END $$")
            flow['stage'] = 'resume_' + str(cycle + 1)
            key = 'cold-descendant-resume-' + secrets.token_hex(8)
            admission = cli('resume', key)['checkpoint']
            check(cli('resume', key)['checkpoint']['resume_command'] == admission['resume_command'], 'Resume cached admission replay differs')
            check(admission['resume_command']['version'] == 5 and admission['resume_command']['action'] == 'machine.resume', 'Cold fallback replaced warm descendant resume')
            resumed = wait(lambda: checkpoint(cid, 'running'), 'Cold descendant resume failed', seconds=300)
            following = wait(lambda: state('running'), 'Cold descendant did not run')
            successor(current, following)
            execute(['/bin/sleep', '2'])
            after = observe()
            validate_continuity(before, after)
            check(execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker']) == markers, 'Cold descendant disk markers changed')
            flow['cycles'].append(dict(machine=following, checkpoint_id=cid, before=before, after=after, source_exit=receipt['source_exit'], resume_receipt=resumed['resume_receipt']))
            before, current = after, following
        flow['stage'] = 'final_cleanup'
        check(request(endpoint + '/' + mid + '/stop', {'key': secrets.token_hex(16)})[0] == 202, 'Cold descendant final stop refused')
        wait(lambda: state('stopped'), 'Cold descendant did not stop', seconds=180)
        check(exited(flow['cycles'][-1]['resume_receipt']['runtime']), 'Cold descendant VMM remains live')
        key = 'cold-descendant-delete-' + secrets.token_hex(8)
        admitted = cli('checkpoint-delete', key)['checkpoint']
        check(admitted['id'] == flow['cycles'][-1]['checkpoint_id'], 'Final cleanup selected historical cold source')
        retired = wait(lambda: checkpoint(admitted['id'], 'retired'), 'Cold descendant cleanup failed', seconds=300)
        check(retired['cleanup_receipt']['artifacts_removed'], 'Cold descendant payload deletion unproven')
        wait(lambda: state('deleted'), 'Cold descendant machine not deleted')
        check(cli('checkpoint-delete', key)['checkpoint']['cleanup_command'] == admitted['cleanup_command'], 'Final cleanup cached admission replay differs')
        flow.update(completed=True, stage='complete', same_ram_process_two_resumes=True, final_cleanup_receipt=retired['cleanup_receipt'], original_source_cleanup=source_cleanup, cold_receipt=cold_receipt)

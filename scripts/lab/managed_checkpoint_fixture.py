"""Owned, no-NIC managed checkpoint acceptance through the normal CLI/API."""
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import time
from pathlib import Path


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


# Two cycles retain immutable stores and capture copies while allocating the
# next resumed private pair/backing. Reflink sharing is not a capacity promise.
# The second-cycle helper admission has required 44160MiB free in the real lab;
# 64GiB at entry leaves conservative headroom for prior cycle allocations and
# the peer. This fixture preflight does not replace live helper disk checks.
MIN_FREE_BYTES = 64 * 1024**3

def preflight_storage(path='/var/lib/agents-cloud'):
    check(shutil.disk_usage(path).free >= MIN_FREE_BYTES,
          'Managed two-cycle checkpoint acceptance requires at least 64 GiB free before installation')


def owned_id(value):
    check(isinstance(value, str) and re.fullmatch('[0-9a-f]{32}', value), 'Invalid managed checkpoint identity')
    return value


def counter_observation(output):
    fields = output.strip().splitlines()
    check(len(fields) == 5 and all(v.isdigit() for v in fields[:3]) and fields[4].isdigit(), 'Invalid RAM counter observation')
    check(re.fullmatch('[0-9a-f-]{36}', fields[3]), 'Invalid guest boot observation')
    pid, ticks, value = map(int, fields[:3])
    check(pid > 1 and ticks > 0 and value > 0, 'Counter not running')
    return dict(pid=pid, start_ticks=ticks, value=value, boot_id=fields[3], unix_time=int(fields[4]))


def validate_continuity(before, after):
    check(all(before[k] == after[k] for k in ('pid', 'start_ticks', 'boot_id')), 'Checkpoint lost running-process identity')
    check(after['value'] > before['value'], 'RAM counter did not continue')
    check(after['unix_time'] >= before['unix_time'], 'Guest clock regressed')


def exited(runtime):
    pid, ticks = runtime.get('pid'), runtime.get('start_ticks')
    check(isinstance(pid, int) and pid > 1 and isinstance(ticks, int) and ticks > 0, 'Invalid source exit identity')
    try:
        raw = Path('/proc') / str(pid) / 'stat'
        fields = raw.read_text().rsplit(')', 1)[1].split()
        return int(fields[19]) != ticks
    except FileNotFoundError:
        return True


def run(*, execute, request, wait, state, roots, endpoint, project, first, peer, vmctl, common, sql, progress, ack_loss=None, cycle_strategy=None, dead_resume=None, admission_retry=None):
    mid, peer_id = owned_id(first['id']), owned_id(peer['id'])
    owner = owned_id(first['operation_id'])
    workspace = Path(roots) / owner
    progress.update(completed=False, cycles=[], machine_id=mid, peer_id=peer_id, stage='ram_counter')
    # This shell's n variable lives in RAM. The tmpfs file is an observation of
    # that running process, not a restart source or counter reconstruction.
    script = 'echo $$ > /run/managed-checkpoint-counter.pid; n=100000; while :; do n=$((n+1)); printf "%s\\n" "$n" > /run/managed-checkpoint-counter.next; mv /run/managed-checkpoint-counter.next /run/managed-checkpoint-counter; sleep 1; done'
    execute(['/bin/sh', '-c', 'set -eu; test ! -e /run/managed-checkpoint-counter.pid; test ! -e /run/managed-checkpoint-counter.sh; umask 077; cat > /run/managed-checkpoint-counter.sh <<\'COUNTER_SCRIPT\'\n' + script + '\nCOUNTER_SCRIPT\nsystemd-run --quiet --collect --unit=agents-cloud-checkpoint-counter --property=MemoryMax=16777216 --property=TasksMax=16 --property=NoNewPrivileges=yes /bin/sh /run/managed-checkpoint-counter.sh; sleep 2'])
    probe = ['/bin/sh', '-c', 'set -eu; p=$(cat /run/managed-checkpoint-counter.pid); printf "%s\\n" "$p"; awk \'{print $22}\' /proc/$p/stat; cat /run/managed-checkpoint-counter; cat /proc/sys/kernel/random/boot_id; date +%s']
    def observe_counter():
        host_before = time.time()
        observed = counter_observation(execute(probe))
        host_after = time.time()
        check(host_before - 3 <= observed['unix_time'] <= host_after + 3, 'Guest clock outside authenticated exec bracket')
        observed.update(host_before=host_before, host_after=host_after)
        return observed
    baseline = observe_counter()
    markers = execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker'])
    peer_boot = execute(['/bin/cat', '/proc/sys/kernel/random/boot_id'], machine_id=peer_id).strip()
    peer_markers = execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker'], machine_id=peer_id)

    def cli(action, request_key=None, checkpoint_id=None):
        args = [str(vmctl), 'user', action, *common, '--project', project, '--timeout', '60s']
        if checkpoint_id:
            args += ['--checkpoint', owned_id(checkpoint_id)]
        else:
            args += ['--machine', mid, '--request', request_key]
        invoke=lambda: subprocess.run(args, capture_output=True, timeout=65)
        result = admission_retry(invoke, action) if admission_retry is not None else invoke()
        check(result.returncode == 0 and len(result.stdout) <= 262144 and len(result.stderr) <= 16384, 'Managed checkpoint CLI failed: ' + action)
        return json.loads(result.stdout)

    def checkpoint_state(cid, expected):
        code, row = request('/v1/projects/' + project + '/checkpoints/' + owned_id(cid))
        check(code == 200, 'Checkpoint status lookup failed')
        return row if row.get('state') == expected else None

    def peer_unchanged():
        check(execute(['/bin/cat', '/proc/sys/kernel/random/boot_id'], machine_id=peer_id).strip() == peer_boot, 'Checkpoint changed peer boot')
        check(execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker'], machine_id=peer_id) == peer_markers, 'Checkpoint changed peer disks')

    def runtime_memory(runtime):
        pid = runtime['pid']
        proc = Path('/proc') / str(pid)
        fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
        check(int(fields[19]) == runtime['start_ticks'], 'Memory observation runtime identity changed')
        lines = (proc / 'cgroup').read_text().splitlines()
        unified = [line[3:] for line in lines if line.startswith('0::')]
        check(len(unified) == 1 and unified[0].startswith('/'), 'Missing runtime unified cgroup')
        path = Path('/sys/fs/cgroup') / unified[0].lstrip('/')
        info = path.stat()
        check(info.st_dev == runtime['cgroup_device'] and info.st_ino == runtime['cgroup_inode'], 'Memory observation cgroup changed')
        values = {name: int((path / name).read_text()) for name in ('memory.current', 'memory.peak')}
        return dict(pid=pid, start_ticks=runtime['start_ticks'], cgroup_device=info.st_dev, cgroup_inode=info.st_ino, **values)

    def current_backing(resumed):
        runtime = resumed['resume_receipt']['runtime']
        manifest = resumed['resume_command']['checkpoint_resume']['manifest']
        jail = workspace / 'persistent-disks' / owned_id(runtime['operation_id']) / 'jails' / 'firecracker' / runtime['operation_id'] / 'root'
        observed = {}
        for name, artifact in (('checkpoint-memory.bin', 'memory'), ('checkpoint-state.bin', 'state')):
            info = (jail / name).lstat()
            check(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o444 and info.st_size == manifest['artifacts'][artifact]['bytes'], 'Current immutable backing missing or changed')
            observed[name] = dict(device=info.st_dev, inode=info.st_ino, bytes=info.st_size, mode=stat.S_IMODE(info.st_mode))
        return observed

    def persist_cycles():
        if not getattr(cycle_strategy, 'collect_historical', False):
            return
        path = Path(cycle_strategy.progress_path)
        temporary = path.with_suffix('.next')
        with temporary.open('w') as output:
            json.dump({'managed_checkpoint': progress, 'workload': cycle_strategy.progress}, output)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    before = baseline
    current = first
    for cycle in range(cycle_strategy.cycles if cycle_strategy else 2):
        cycle_started = time.monotonic()
        progress['stage'] = 'suspend_' + str(cycle + 1)
        persist_cycles()
        key = 'managed-suspend-' + secrets.token_hex(8)
        if cycle_strategy:
            admitted = cycle_strategy.suspend(cycle, cli, current)
        else:
            admitted = cli('suspend', key)['checkpoint']
            check(cli('suspend', key)['checkpoint']['id'] == admitted['id'], 'Suspend exact-key replay changed identity')
        cid = owned_id(admitted['id'])
        suspended = wait(lambda: checkpoint_state(cid, 'suspended'), 'Managed suspend did not complete', seconds=300)
        suspended_at = time.monotonic()
        progress['stage'] = 'resume_' + str(cycle + 1)
        persist_cycles()
        receipt = suspended.get('suspend_receipt') or {}
        check(receipt.get('manifest', {}).get('source', {}).get('guest_boot_id') == before['boot_id'], 'Suspend guest identity mismatch')
        check(exited(receipt['source_exit']['runtime']), 'Source VMM remains alive after suspend')
        check(state('suspended') is not None, 'Machine did not expose suspended state')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NOT NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) THEN RAISE EXCEPTION 'checkpoint suspend accounting mismatch'; END IF; END $$")
        peer_unchanged()
        if cycle == 0 and ack_loss is not None:
            ack_loss.arm(suspended, workspace)
        key = 'managed-resume-' + secrets.token_hex(8)
        if cycle_strategy:
            resumed_admission = cycle_strategy.resume(cycle, cli, suspended)
        else:
            resumed_admission = cli('resume', key)['checkpoint']
            check(cli('resume', key)['checkpoint']['resume_command'] == resumed_admission['resume_command'], 'Resume exact-key replay changed command')
        if cycle == 0 and ack_loss is not None:
            ack_loss.interrupt(resumed_admission, wait, request, project)
        resumed = wait(lambda: checkpoint_state(cid, 'running'), 'Managed resume did not complete', seconds=300)
        current = wait(lambda: state('running'), 'Resumed machine not running')
        resumed_at = time.monotonic()
        check(current['generation'] == first['generation'] + cycle + 1 and current['assignment_id'] != (first if cycle == 0 else progress['cycles'][-1]['machine'])['assignment_id'], 'Resume incarnation did not advance')
        check(resumed['resume_command']['version'] == 5 and resumed['resume_command']['action'] == 'machine.resume', 'Cold fallback used')
        # Allow the restored counter to advance; no process recreation or state write.
        execute(['/bin/sleep', '2'])
        after = observe_counter()
        validate_continuity(before, after)
        check(execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker']) == markers, 'Checkpoint disk markers changed')
        peer_unchanged()
        status = cli('checkpoint', checkpoint_id=cid)
        check(status['resume_receipt'] == resumed['resume_receipt'], 'Status receipt changed')
        progress['cycles'].append(dict(checkpoint_id=cid, machine=current, before=before, after=after, source_exit=receipt['source_exit'], resume_runtime=resumed['resume_receipt']['runtime'], exact_key_replay=cycle_strategy is None or cycle == 1))
        if cycle == 0 and ack_loss is not None:
            ack_loss.progress.update(completed=True, stage='guest_continuity_verified', before=before, after=after, post_restart_authorized_exec=True)
        before = after
        if cycle_strategy:
            cycle_strategy.after_resume(cycle, current)
        if getattr(cycle_strategy, 'collect_historical', False):
            row = progress['cycles'][-1]
            row['timing_seconds'] = dict(suspend=suspended_at-cycle_started, resume=resumed_at-suspended_at, ready_and_verified=time.monotonic()-cycle_started)
            row['runtime_memory'] = runtime_memory(resumed['resume_receipt']['runtime'])
            row['current_backing'] = current_backing(resumed)
            row['free_bytes_before_collection'] = shutil.disk_usage(roots).free
            persist_cycles()
            if cycle > 0:
                old_cid = progress['cycles'][-2]['checkpoint_id']
                key = 'historical-collect-' + secrets.token_hex(8)
                route = '/v1/projects/' + project + '/checkpoints/' + old_cid + '/collect'
                progress['stage'] = 'collect_' + str(cycle)
                persist_cycles()
                collection_started = time.monotonic()
                code, admission = request(route, {'key': key})
                check(code == 202, 'Historical checkpoint collection admission failed')
                code, replay = request(route, {'key': key})
                check(code == 202 and replay['checkpoint']['collect_command'] == admission['checkpoint']['collect_command'], 'Historical collection replay changed command')
                collected = wait(lambda: checkpoint_state(old_cid, 'retired'), 'Historical checkpoint collection failed', seconds=300)
                check(collected.get('collect_receipt', {}).get('artifacts_removed') is True and collected['collect_receipt']['backing_removed'] is True, 'Historical collection lacks typed removal proof')
                row['previous_collection'] = collected['collect_receipt']
                row['timing_seconds']['collection'] = time.monotonic() - collection_started
                sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + old_cid + "' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id='" + cid + "' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL AND compute_released_at IS NULL) THEN RAISE EXCEPTION 'historical collection accounting differs'; END IF; END $$")
                check(state('running')['generation'] == current['generation'], 'Collection changed current runtime generation')
                check(runtime_memory(resumed['resume_receipt']['runtime'])['pid'] == row['runtime_memory']['pid'], 'Collection changed current runtime')
            row['free_bytes_after_collection'] = shutil.disk_usage(roots).free
            check(current_backing(resumed) == row['current_backing'], 'Collection changed current immutable backing')
            progress['stage'] = 'cycle_verified'
            persist_cycles()
    if ack_loss is not None:
        ack_loss.verify_restart_count()
    progress['stage'] = 'stop_and_checkpoint_delete'
    persist_cycles()
    if dead_resume is not None:
        peer_unchanged()
        check(request(endpoint+'/'+peer_id+'/stop',{'key':secrets.token_hex(16)})[0]==202,'Peer stop before helper loss failed')
        wait(lambda:state('stopped',peer_id),'Peer did not stop before helper loss')
        check(request(endpoint+'/'+peer_id+'/delete',{'key':secrets.token_hex(16)})[0]==202,'Peer delete before helper loss failed')
        wait(lambda:state('deleted',peer_id),'Peer did not delete before helper loss')
        from dead_resume_fixture import interrupt
        interrupt(work=dead_resume['work'],workspace=workspace,current=current,checkpoint=status,request=request,wait=wait,state=state,endpoint=endpoint,sql=sql,progress=dead_resume['progress'])
    else:
        check(request(endpoint + '/' + mid + '/stop', {'key': secrets.token_hex(16)})[0] == 202, 'Checkpoint-aware stop rejected')
        wait(lambda: state('stopped'), 'Checkpoint successor did not stop', seconds=180)
    check(exited(progress['cycles'][-1]['resume_runtime']), 'Final successor VMM remains alive')
    key = 'managed-delete-' + secrets.token_hex(8)
    deleting = cli('checkpoint-delete', key)['checkpoint']
    cid = owned_id(deleting['id'])
    deleted = wait(lambda: checkpoint_state(cid, 'retired'), 'Checkpoint cleanup did not complete', seconds=300)
    check(deleted.get('cleanup_receipt', {}).get('artifacts_removed') is True, 'Checkpoint artifact deletion not proven')
    check(cli('checkpoint-delete', key)['checkpoint']['id'] == cid, 'Cleanup exact-key replay changed operation')
    wait(lambda: state('deleted'), 'Checkpoint machine did not become deleted')
    # Metadata tombstones are retained. Payloads/capture copies/backing must not be.
    for path in workspace.rglob('*'):
        if path.name in ('memory.bin', 'state.bin', 'checkpoint-memory.bin', 'checkpoint-state.bin', 'root.ext4', 'rootfs.ext4', 'data.ext4'):
            check(not path.is_file() and not path.is_symlink(), 'Checkpoint payload or backing remains after cleanup')
    sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id='" + mid + "' AND r.released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='" + mid + "' AND released_at IS NULL) THEN RAISE EXCEPTION 'checkpoint cleanup retained holds'; END IF; END $$")
    if dead_resume is None:
        peer_unchanged()
        check(request(endpoint + '/' + peer_id + '/stop', {'key': secrets.token_hex(16)})[0] == 202, 'Peer stop failed')
        wait(lambda: state('stopped', peer_id), 'Peer did not stop')
        check(request(endpoint + '/' + peer_id + '/delete', {'key': secrets.token_hex(16)})[0] == 202, 'Peer delete failed')
        wait(lambda: state('deleted', peer_id), 'Peer did not delete')
    sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE released_at IS NULL) THEN RAISE EXCEPTION 'managed checkpoint fixture retains reservations'; END IF; END $$")
    if dead_resume is not None:dead_resume['progress'].update(completed=True,normal_typed_cleanup=True,cleanup_receipt=deleted['cleanup_receipt'])
    progress.update(completed=True, stage='complete', same_ram_process_two_resumes=len(progress['cycles'])>=2, same_ram_process_all_resumes=True, source_and_successor_exited=True, peer_preserved=True, artifacts_removed=True, reservations_released=True, cleanup_receipt=deleted['cleanup_receipt'], lost_ack_injected=ack_loss is not None)
    persist_cycles()

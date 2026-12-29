"""Owned, no-NIC managed checkpoint acceptance through the normal CLI/API."""
from contextlib import ExitStack
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import time
from pathlib import Path


# The privileged helper keeps the immutable pair, unlike the guest-owned disks.
BACKING_UID = 0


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


HELPER_UNIT = 'shapebox-helper.service'
# The helper's checkpoint_suspend_timing event (C5 of the M5 exit-gate audit,
# CKP-105): one line per suspend that reached the manager. The helper logs it
# with the Go log prefix; journalctl -o cat keeps that prefix.
SUSPEND_TIMING_LINE = re.compile(r'(?:[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} )?(\{"version":1,"event":"checkpoint_suspend_timing",.*\})')
SUSPEND_TIMING_STAGES = ('dispatch', 'lock_wait', 'admission', 'capture_prepare', 'pause', 'snapshot_create', 'capture_copy', 'publish', 'source_exit', 'receipt')
SUSPEND_TIMING_OUTCOMES = ('completed', 'replayed', 'failed')
MAX_TIMING_MS = 3600000
MAX_JOURNAL_BYTES = 4 << 20


def timing_ms(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_TIMING_MS


def suspend_timing_event(line, checkpoint_id):
    """One validated helper timing event for checkpoint_id, or None.

    Anything malformed, for another checkpoint or with unknown fields is not
    this checkpoint's event: the fixture records timing, it never trusts it
    for a pass/fail decision."""
    match = SUSPEND_TIMING_LINE.fullmatch(line)
    if not match:
        return None
    try:
        event = json.loads(match.group(1))
    except ValueError:
        return None
    if not isinstance(event, dict) or event.get('checkpoint_id') != checkpoint_id:
        return None
    if set(event) - {'version', 'event', 'checkpoint_id', 'operation_id', 'command_sha256', 'outcome', 'stage', 'grant_budget_ms', 'total_ms', 'stages_ms'}:
        return None
    stages = event.get('stages_ms')
    if not (isinstance(event.get('operation_id'), str) and re.fullmatch('[0-9a-f]{32}', event['operation_id'])
            and isinstance(event.get('command_sha256'), str) and re.fullmatch('[0-9a-f]{64}', event['command_sha256'])
            and event.get('outcome') in SUSPEND_TIMING_OUTCOMES and event.get('stage') in SUSPEND_TIMING_STAGES
            and timing_ms(event.get('total_ms')) and ('grant_budget_ms' not in event or timing_ms(event['grant_budget_ms']))
            and isinstance(stages, dict) and stages and all(k in SUSPEND_TIMING_STAGES and timing_ms(v) for k, v in stages.items())
            and event['stage'] in stages and sum(stages.values()) <= event['total_ms'] + len(stages)):
        return None
    return event


def helper_suspend_timing(checkpoint_id, since):
    """Read-only: the helper's timing of the suspend that captured checkpoint_id.

    Returns available=False with a reason instead of raising: a release whose
    helper predates the event, or an unreadable journal, must not fail an
    otherwise passing cycle. The I5 report then says the timing is missing."""
    try:
        result = subprocess.run(['journalctl', '-u', HELPER_UNIT, '-o', 'cat', '--no-pager', '-q', '--since', '@%d' % int(since)],
                                capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return dict(available=False, reason='journal_unreadable')
    if result.returncode != 0:
        return dict(available=False, reason='journal_unreadable')
    raw = result.stdout
    truncated = len(raw) > MAX_JOURNAL_BYTES
    events = [e for e in (suspend_timing_event(line, checkpoint_id) for line in raw[-MAX_JOURNAL_BYTES:].decode('utf-8', 'replace').split('\n')) if e]
    completed = [e for e in events if e['outcome'] == 'completed']
    failed = sum(e['outcome'] == 'failed' for e in events)
    if len(completed) != 1:
        return dict(available=False, reason='no_event' if not completed else 'ambiguous', failed_events=failed, journal_truncated=truncated)
    event = completed[0]
    out = dict(available=True, operation_id=event['operation_id'], command_sha256=event['command_sha256'], total_ms=event['total_ms'],
               stages_ms=dict(event['stages_ms']), snapshot_create_ms=event['stages_ms'].get('snapshot_create'), failed_events=failed)
    if 'grant_budget_ms' in event:
        out['grant_budget_ms'] = event['grant_budget_ms']
        out['grant_headroom_ms'] = event['grant_budget_ms'] - event['total_ms']
    return out


def summarize_suspend_timing(cycles):
    """Per-run summary of the recorded suspend timings, for the 30 s grant decision."""
    timed = [c['suspend_timing'] for c in cycles if c.get('suspend_timing', {}).get('available')]
    summary = dict(cycles=len(cycles), timed_cycles=len(timed))
    snapshots = sorted(t['snapshot_create_ms'] for t in timed if t.get('snapshot_create_ms') is not None)
    if snapshots:
        summary['snapshot_create_ms'] = dict(min=snapshots[0], median=snapshots[(len(snapshots) - 1) // 2], max=snapshots[-1])
    if timed:
        summary['max_total_ms'] = max(t['total_ms'] for t in timed)
    headroom = [t['grant_headroom_ms'] for t in timed if 'grant_headroom_ms' in t]
    if headroom:
        summary['min_grant_headroom_ms'] = min(headroom)
    return summary


def exact_key_replay(calls, checkpoint_id, resume_command):
    """Count successful CLI replies per cycle, excluding internal admission retries."""
    for action, expected in (('suspend', checkpoint_id), ('resume', resume_command)):
        replies = calls[action]
        if not expected or len(replies) < 2:
            return False
        key = replies[0][0]
        # Python considers True == 1 and 5 == 5.0, unlike typed command fields.
        encoded = json.dumps(expected, sort_keys=True)
        if not key or any(k != key or json.dumps(value, sort_keys=True) != encoded
                          for k, value in replies):
            return False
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
        reply = json.loads(result.stdout)
        if action in ('suspend', 'resume'):
            field = 'id' if action == 'suspend' else 'resume_command'
            calls[action].append((request_key, reply['checkpoint'][field]))
        return reply

    def checkpoint_state(cid, expected):
        code, row = request('/v1/projects/' + project + '/checkpoints/' + owned_id(cid))
        check(code == 200, 'Checkpoint status lookup failed')
        return row if row.get('state') == expected else None

    def peer_unchanged(mark=None):
        check(execute(['/bin/cat', '/proc/sys/kernel/random/boot_id'], machine_id=peer_id).strip() == peer_boot, 'Checkpoint changed peer boot')
        if mark is not None:
            mark('peer_boot')
        check(execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker'], machine_id=peer_id) == peer_markers, 'Checkpoint changed peer disks')
        if mark is not None:
            mark('peer_markers')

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

    def current_backing(resumed, receipt, checkpoint_id, *, held=None, previous=None):
        runtime = resumed['resume_receipt']['runtime']
        manifest = resumed['resume_command']['checkpoint_resume']['manifest']
        check(manifest['checkpoint_id'] == checkpoint_id and manifest == receipt['manifest'],
              'Backing checkpoint identity mismatch')
        artifacts = manifest['artifacts']
        operation = owned_id(runtime['operation_id'])
        parts = (owner, 'persistent-disks', operation, 'jails', 'firecracker', operation, 'root')
        # Anchor traversal at the fixture root. Keep both files open through
        # verification and check their names again after reading the pair.
        observed = {}
        with ExitStack() as stack:
            parent = None
            opened = []
            def pin(name, flags):
                fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                opened.append((parent, name, fd, info))
                return fd, info

            for part in (roots, *parts):
                parent, _ = pin(part, os.O_RDONLY | os.O_DIRECTORY)
            for name, kind in (('checkpoint-memory.bin', 'memory'), ('checkpoint-state.bin', 'state')):
                expected = artifacts[kind]
                check(type(expected['bytes']) is int and expected['bytes'] > 0
                      and re.fullmatch('[a-f0-9]{64}', expected['sha256']), 'Invalid backing manifest')
                fd, info = pin(name, os.O_RDONLY)
                check(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o444
                      and info.st_uid == BACKING_UID and info.st_nlink == 1
                      and info.st_size == expected['bytes'], 'Current immutable backing missing or changed')
                observed[name] = dict(device=info.st_dev, inode=info.st_ino, bytes=info.st_size, mode=0o444)
                if previous is None:
                    # Admission and its replay can each replace this path.
                    # Keep the original inode alive until the second observation
                    # so a filesystem cannot reuse its number between reads.
                    held.callback(os.close, os.dup(fd))
                else:
                    check(previous[name] == observed[name], 'Collection changed current immutable backing')
                    digest = hashlib.sha256()
                    remaining = info.st_size
                    while remaining:
                        block = os.read(fd, min(remaining, 1 << 20))
                        check(block, 'Short backing read')
                        digest.update(block)
                        remaining -= len(block)
                    check(not os.read(fd, 1) and digest.hexdigest() == expected['sha256'],
                          'Current backing digest mismatch')
            for directory, name, fd, before in opened:
                after = os.fstat(fd)
                check(os.path.samestat(before, os.stat(name, dir_fd=directory, follow_symlinks=False)),
                      'Backing path changed during observation')
                if stat.S_ISREG(before.st_mode):
                    check(after.st_uid == BACKING_UID and after.st_nlink == 1
                          and (before.st_ctime_ns, before.st_mtime_ns) == (after.st_ctime_ns, after.st_mtime_ns),
                          'Backing changed during observation')
        return observed

    if getattr(cycle_strategy, 'collect_historical', False):
        progress['backing_check'] = 'sha256-v1'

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

    # Partition the existing running-to-verified interval without new
    # guest calls. Adjacent spans share the same monotonic boundary.
    def mark(name):
        nonlocal boundary
        if probes is None:
            return
        now = time.monotonic()
        probes[name] = now - boundary
        boundary = now

    before = baseline
    current = first
    for cycle in range(cycle_strategy.cycles if cycle_strategy else 2):
        calls = {'suspend': [], 'resume': []}
        probes = {} if getattr(cycle_strategy, 'collect_historical', False) else None
        cycle_started = time.monotonic()
        cycle_wall = time.time()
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
        resumed_at = boundary = time.monotonic()
        check(current['generation'] == first['generation'] + cycle + 1 and current['assignment_id'] != (first if cycle == 0 else progress['cycles'][-1]['machine'])['assignment_id'], 'Resume incarnation did not advance')
        check(resumed['resume_command']['version'] == 5 and resumed['resume_command']['action'] == 'machine.resume', 'Cold fallback used')
        mark('incarnation')
        # Allow the restored counter to advance; no process recreation or state write.
        execute(['/bin/sleep', '2'])
        mark('guest_sleep')
        after = observe_counter()
        validate_continuity(before, after)
        mark('counter')
        check(execute(['/bin/cat', '/candidate-root-marker', '/data/candidate-data-marker']) == markers, 'Checkpoint disk markers changed')
        mark('primary_markers')
        peer_unchanged(mark)
        status = cli('checkpoint', checkpoint_id=cid)
        check(status['resume_receipt'] == resumed['resume_receipt'], 'Status receipt changed')
        mark('receipt')
        progress['cycles'].append(dict(checkpoint_id=cid, machine=current, before=before, after=after, source_exit=receipt['source_exit'], resume_runtime=resumed['resume_receipt']['runtime'], exact_key_replay=exact_key_replay(calls, cid, resumed['resume_command'])))
        if cycle == 0 and ack_loss is not None:
            ack_loss.progress.update(completed=True, stage='guest_continuity_verified', before=before, after=after, post_restart_authorized_exec=True)
        before = after
        mark('bookkeeping')
        if cycle_strategy:
            cycle_strategy.after_resume(cycle, current)
        if getattr(cycle_strategy, 'collect_historical', False):
            mark('strategy_after_resume')
            row = progress['cycles'][-1]
            row['verification_seconds'] = probes
            row['timing_seconds'] = dict(suspend=suspended_at-cycle_started, resume=resumed_at-suspended_at, ready_and_verified=boundary-cycle_started)
            # The journal's second resolution: start one second early.
            row['suspend_timing'] = helper_suspend_timing(cid, cycle_wall - 1)
            row['runtime_memory'] = runtime_memory(resumed['resume_receipt']['runtime'])
            with ExitStack() as held:
                row['current_backing'] = current_backing(resumed, receipt, cid, held=held)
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
                started = time.monotonic()
                current_backing(resumed, receipt, cid, previous=row['current_backing'])
            runtime_memory(resumed['resume_receipt']['runtime'])
            row['timing_seconds']['backing_rehash'] = time.monotonic() - started
            row['backing_rehashed'] = True
            progress['stage'] = 'cycle_verified'
            persist_cycles()
    if getattr(cycle_strategy, 'collect_historical', False):
        progress['suspend_timing_summary'] = summarize_suspend_timing(progress['cycles'])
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

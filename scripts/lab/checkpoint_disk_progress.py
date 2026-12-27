"""Read-only, redacted observations of the service-split disk fixture.

Run with python3 -I -B checkpoint_disk_progress.py service-split-<12 hex>
[--terminal]. Only the terminal report confirms harness teardown. Neither
mode qualifies the release, verifies provenance or proves continuous coverage.
Use --history on stdin with saved JSON lines ending in a terminal observation
to check gaps between observations. This cannot cover time before the first.
"""
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time

WORK = Path('/opt/agents-cloud-lab')
REPORTS = Path('/var/lib/agents-cloud/reports')
MAX_JSON = 64 << 20
LIMIT = 1024
MAX_RECORDS = 262144
RECORD_BYTES = 4115


class Gap(Exception):
    pass


def check(ok):
    if not ok:
        raise Gap()


def number(value, lower=0):
    check(type(value) is int and lower <= value < 2**63)
    return value


def identity(value):
    check(re.fullmatch('[a-f0-9]{32}', value))
    return value


def confirmed(row, *keys):
    check(all(row[key] is True for key in keys))


@contextmanager
def directory(path, uid):
    check(path.is_absolute() and '..' not in path.parts)
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            parent, fd = fd, os.open(part, flags, dir_fd=fd)
            os.close(parent)
            info = os.fstat(fd)
            check(info.st_uid in (0, uid) and
                  (not info.st_mode & 0o022 or (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)))
        check(info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700)
        yield fd
    finally:
        os.close(fd)


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


def read_json(folder, name, uid):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    try:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == uid
              and not info.st_mode & 0o022 and 0 < info.st_size <= MAX_JSON)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(info.st_size + 1)
        current = os.stat(name, dir_fd=folder, follow_symlinks=False)
        check(len(data) == info.st_size and os.path.samestat(info, current)
              and info.st_ctime_ns == current.st_ctime_ns)
        return json.loads(data.decode('utf-8'), object_pairs_hook=unique)
    finally:
        os.close(fd)


def requests(path, uid):
    # Mirror internal/userclient/storage.go requestBudget, including its
    # separate cap on all entries. Never open a session or request file.
    count = 0
    with directory(path, uid) as fd:
        before = os.fstat(fd)
        with os.scandir(fd) as entries:
            for index, entry in enumerate(entries):
                check(index < 2050)
                if entry.name.startswith('request-') and not entry.name.endswith('.pending'):
                    check(entry.is_file(follow_symlinks=False))
                    count += 1
        check(os.fstat(fd).st_ctime_ns == before.st_ctime_ns)
    return count


def digest(value):
    check(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value))
    return value


def receipt_counts(sample, reserved, cycles, rate):
    live = number(sample['observed'])
    retired = number(sample['retired'])
    sequence = number(sample['sequence'])
    initial = number(sample['initial'])
    initial_live = number(sample['initial_live'])
    cumulative = number(sample['cumulative'], initial)
    digest(sample['binding'])
    check(initial_live + reserved <= LIMIT and initial_live <= initial <= initial_live + retired
          and live + retired == cumulative <= 1 << 53 and cumulative - initial <= reserved
          and number(sample['remaining']) == LIMIT - live and sequence <= retired <= 64 * sequence)
    # Each completed cycle required both writer probes and peer checks.
    check(cumulative - initial >= cycles * (7 if rate == 8 else 4))
    if sequence:
        digest(sample['proof'])
    else:
        check(sample['proof'] is None)


def receipt_sample(row, machine, reserved, cycles, rate):
    check(set(row) == {'owner', 'initial_cumulative', 'initial_live', 'issued_requests',
                       'capacity_wait_seconds', 'retired_count', 'sequence', 'command_sha256',
                       'receipt_sha256', 'live_intents', 'cumulative_intents', 'reserved_additional',
                       'remaining_reserved', 'remaining_helper'})
    scalar(row['capacity_wait_seconds'])
    issued = number(row['issued_requests'])
    check(number(row['remaining_reserved']) == reserved - issued
          and number(row['cumulative_intents']) == number(row['initial_cumulative']) + issued)
    proof = None
    if number(row['sequence']):
        proof = hashlib.sha256((digest(row['command_sha256']) + digest(row['receipt_sha256'])).encode()).hexdigest()
    else:
        check(row['command_sha256'] is None and row['receipt_sha256'] is None)
    sample = dict(binding=hashlib.sha256((machine + row['owner']).encode()).hexdigest(),
                  initial=row['initial_cumulative'], initial_live=row['initial_live'],
                  observed=row['live_intents'], remaining=row['remaining_helper'],
                  cumulative=row['cumulative_intents'], retired=row['retired_count'],
                  sequence=row['sequence'], proof=proof)
    receipt_counts(sample, reserved, cycles, rate)
    return sample


def budgets(managed, budget, total):
    receipts = budget['scope'] == 'disk_reliability_receipt_v2'
    check(set(budget) == {'scope', 'cycles', 'limit_per_owner', 'owner_identity', 'owners'})
    check((receipts or budget['scope'] == 'disk_reliability_only') and number(budget['cycles']) == total
          and number(budget['limit_per_owner']) == LIMIT
          and budget['owner_identity'] == 'original_fleet_operation_id')
    owners = budget['owners']
    check(len(owners) == 2)
    result = {}
    seen = set()
    for role, key, rate in [('primary', 'machine_id', 8), ('peer', 'peer_id', 4)]:
        row = owners[identity(managed[key])]
        seen.add(identity(row['owner']))
        if receipts:
            reserved = rate * total + 32
            check(number(row['reserved_additional']) == reserved)
            result[role] = receipt_sample(row, managed[key], reserved, len(managed['cycles']), rate)
            continue
        initial = number(row['initial_intents'])
        reserved = number(row['reserved_additional'])
        observed = number(row['observed_intents'], initial)
        remaining = number(row['remaining_helper'])
        check(reserved == rate * total + 32 and initial + reserved <= LIMIT
              and number(row['remaining_reserved']) == initial + reserved - observed
              and remaining == LIMIT - observed)
        result[role] = dict(observed=observed, remaining=remaining)
    check(len(seen) == 2)
    return result, 2 if receipts else 1


def scalar(value):
    check(type(value) in (float, int) and math.isfinite(value) and value >= 0)
    return value


def check_verification_intervals(cycles):
    # A single managed loop writes all rows. Older loops emitted no breakdown.
    if not any('verification_seconds' in row for row in cycles):
        return
    fields = {'incarnation', 'guest_sleep', 'counter', 'primary_markers', 'peer_boot',
              'peer_markers', 'receipt', 'bookkeeping', 'strategy_after_resume'}
    for row in cycles:
        probes = row.get('verification_seconds')
        check(type(probes) is dict and probes.keys() == fields)
        timing = row['timing_seconds']
        try:
            elapsed = scalar(timing['ready_and_verified']) - (scalar(timing['suspend']) + scalar(timing['resume']))
            measured = math.fsum(scalar(v) for v in probes.values())
        except OverflowError as exc:
            raise Gap() from exc
        check(elapsed >= 0 and math.isclose(elapsed, measured, rel_tol=0, abs_tol=1e-6))


def process(sample):
    check(re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', sample['boot_id']))
    now = number(sample['unix_time'], 1)
    start, end = scalar(sample['host_before']), scalar(sample['host_after'])
    check(start <= end and start - 3 <= now <= end + 3)
    return number(sample['pid'], 2), number(sample['start_ticks'], 1), sample['boot_id']


def check_current_backing(backing):
    names = ('checkpoint-memory.bin', 'checkpoint-state.bin')
    check(type(backing) is dict and backing.keys() == set(names))
    identities = set()
    for name in names:
        file = backing[name]
        check(type(file) is dict and number(file['mode']) == 0o444)
        identities.add((number(file['device']), number(file['inode'], 1)))
        number(file['bytes'], 1)
    check(len(identities) == len(names))


def measurements(cycle):
    memory = cycle['runtime_memory']
    runtime = cycle['resume_runtime']
    for key in ('pid', 'start_ticks', 'cgroup_device', 'cgroup_inode'):
        check(number(memory[key], 1) == number(runtime[key], 1))
    check(number(memory['memory.peak']) >= number(memory['memory.current']))
    check_current_backing(cycle['current_backing'])
    event = cycle['suspend_timing']
    if event['available'] is False:
        check(event['reason'] in ('no_event', 'journal_unreadable', 'ambiguous'))
    else:
        confirmed(event, 'available')
        number(event['total_ms'])


def runtime_identity(runtime):
    # Mirror checkpoint.RuntimeIdentity. Validate every number before
    # comparing records, since Python would treat 1.0 and True as 1.
    identity(runtime['operation_id'])
    digest(runtime['command_sha256'])
    check(re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', runtime['host_boot_id']))
    number(runtime['pid'], 2)
    for key in ('start_ticks', 'cgroup_device', 'cgroup_inode'):
        number(runtime[key], 1)


def check_runtime_transition(source, resumed):
    runtime_identity(source)
    runtime_identity(resumed)
    # The replacement VMM starts after source exit on the same host boot.
    # Linux reports whole clock ticks, so different PIDs can share a tick.
    check(source['host_boot_id'] == resumed['host_boot_id']
          and source['start_ticks'] <= resumed['start_ticks'])


def sequence(managed, workload, verified):
    # Rebuild the acknowledged prefixes once, incrementally, across all
    # observations, using checkpoint_io_reliability_fixture.record's format.
    prefix = hashlib.sha256()
    ack = 0
    checkpoints, assignments = set(), set()
    owner = identity(workload['helper_exec_budget']['owners'][managed['machine_id']]['owner'])
    operations = {owner}
    processes = set()
    last_counter = last_writer = previous_id = previous_runtime = node = None
    check_verification_intervals(managed['cycles'])
    for i, (cycle, writer) in enumerate(zip(managed['cycles'], workload['cycles'], strict=True), 1):
        machine = cycle['machine']
        check(number(writer['cycle']) == i and machine['id'] == managed['machine_id']
              and number(machine['generation']) == number(writer['machine_generation']) == i + 1)
        # A progressing guest counter alone cannot identify the host VMM.
        # Each exit must name the previous resume, starting at the fleet owner.
        source, resumed = cycle['source_exit']['runtime'], cycle['resume_runtime']
        check_runtime_transition(source, resumed)
        digest(cycle['source_exit']['receipt_sha256'])
        if previous_runtime is None:
            check(source['operation_id'] == owner)
            processes.add((source['pid'], source['start_ticks']))
        else:
            check(source == previous_runtime)
        process_key = (resumed['pid'], resumed['start_ticks'])
        check(process_key not in processes)
        processes.add(process_key)
        placement = (machine['node_id'], digest(machine['node_generation_sha256']))
        check(isinstance(placement[0], str) and placement[0] and (node is None or placement == node))
        check(machine['operation_id'] == owner and machine['observed_state'] == 'running'
              and machine['current_operation_id'] == resumed['operation_id']
              and resumed['operation_id'] not in operations)
        operations.add(resumed['operation_id'])
        previous_runtime, node = resumed, placement
        cid = identity(cycle['checkpoint_id'])
        checkpoints.add(cid)
        assignments.add(identity(machine['assignment_id']))
        check(len(checkpoints) == len(assignments) == i)
        before, after = cycle['before'], cycle['after']
        check(last_counter is None or before == last_counter)
        check(process(before) == process(after) and number(after['value']) > number(before['value'], 1)
              and after['unix_time'] >= before['unix_time'])
        last_counter = after
        for sample in (writer['before'], writer['after']):
            pid = process(sample)
            check(pid[2] == after['boot_id'])
            if last_writer:
                check(pid == process(last_writer) and sample['unix_time'] >= last_writer['unix_time'])
            end = number(sample['ack'], ack + 1)
            check(end < MAX_RECORDS and number(sample['acknowledged_bytes_per_disk']) == end * RECORD_BYTES)
            while ack < end:
                ack += 1
                prefix.update(('%08d:%08d:%04096d\n' % (ack, MAX_RECORDS - ack, ack)).encode())
            check(sample['root_sha256'] == sample['data_sha256'] == prefix.hexdigest())
            last_writer = sample
        measurements(cycle)
        timing = cycle['timing_seconds']
        check(scalar(timing['ready_and_verified']) >= scalar(timing['suspend']) + scalar(timing['resume']))
        number(cycle['free_bytes_before_collection'])
        if i <= verified:
            number(cycle['free_bytes_after_collection'])
            if i > 1:
                scalar(timing['collection'])
                receipt = cycle['previous_collection']
                confirmed(receipt, 'backing_removed', 'artifacts_removed')
                cmd = receipt['command']
                check(cmd['machine_id'] == managed['machine_id']
                      and cmd['target']['manifest']['checkpoint_id'] == previous_id
                      and cmd['successor']['manifest']['checkpoint_id'] == cid)
        previous_id = cid
    return checkpoints


def summarize(candidate, workload, terminal):
    managed = candidate['managed_checkpoint']
    total = number(workload['requested_cycles'], 2)
    check(total <= 100 and workload['disk_activity'] is True and workload['network_activity'] is False)
    check(type(managed['cycles']) is list and type(workload['cycles']) is list)
    n = len(managed['cycles'])
    check(n == len(workload['cycles']) == number(workload.get('verified_cycles', 0)) <= total)
    stage = managed['stage']
    # persist_cycles writes resume_N both before and after the writer probe.
    # An appended last row lacks its collection proof until cycle_verified.
    verified = n
    if terminal:
        check(stage == 'complete' and n == total)
    elif stage in ('complete', 'stop_and_checkpoint_delete'):
        check(n == total)
    elif n and (stage == f'resume_{n}' or (n > 1 and stage == f'collect_{n-1}')):
        verified -= 1
    else:
        check((n and stage == 'cycle_verified') or
              (n < total and stage in (f'suspend_{n+1}', f'resume_{n+1}')))
    check(managed['completed'] is (stage == 'complete') and workload['completed'] is (n == total))
    if n:
        devices = workload['filesystem_devices']
        check(number(devices['root']) != number(devices['data']))
    if n == total:
        confirmed(workload, 'same_writer_all_cycles', 'acknowledged_prefixes_verified')
    budget, version = budgets(managed, workload['helper_exec_budget'], total)
    checkpoints = sequence(managed, workload, verified)
    backing_check = managed.get('backing_check', 'metadata')
    check(backing_check in ('sha256-v1', 'metadata'))
    for i, row in enumerate(managed['cycles']):
        if backing_check == 'sha256-v1' and i < verified:
            confirmed(row, 'backing_rehashed')
            scalar(row['timing_seconds']['backing_rehash'])
        else:
            check('backing_rehashed' not in row and 'backing_rehash' not in row['timing_seconds'])
    if terminal:
        confirmed(candidate, 'completed', 'deleted', 'reservations_released', 'source_images_unchanged')
        check(number(candidate['first_generation']) == 1 and candidate['helper_exec_budget'] == workload['helper_exec_budget'])
    if stage == 'complete':
        confirmed(managed, 'same_ram_process_all_resumes', 'source_and_successor_exited',
                  'peer_preserved', 'artifacts_removed', 'reservations_released')
        receipt = managed['cleanup_receipt']
        confirmed(receipt, 'artifacts_removed')
        cmd = receipt['command']
        pins = cmd['checkpoints']
        check(cmd['machine_id'] == managed['machine_id'] and len(pins) == total
              and {pin['checkpoint_id'] for pin in pins} == checkpoints)
        for pin in pins:
            check(re.fullmatch('[a-f0-9]{64}', pin['manifest_sha256']))
        check(all(row['remaining'] > 0 for row in budget.values()))
    status = ('cycle_evidence_complete' if total == 100 else 'diagnostic_only') if terminal else 'progress'
    return dict(status=status, stage=stage, requested=total, writer_cycles=n,
                verified_cycles=verified, backing_check=backing_check, helper=budget, budget_version=version)


def boot_token():
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    check(re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot))
    return hashlib.sha256(boot.encode()).hexdigest()


def observe(run, terminal=False, *, work=WORK, reports=REPORTS, uid=0):
    check(re.fullmatch('service-split-[0-9a-f]{12}', run))
    path = (reports if terminal else work) / run
    with directory(path, uid) as folder:
        if terminal:
            report = read_json(folder, 'result.json', uid)
            check(report['id'] == run)
            confirmed(report, 'passed', 'cleanup_verified')
            check(report.get('retained_for_recovery', False) is False)
            candidate = report['linux_product_candidate']
            summary = summarize(candidate, candidate['checkpoint_io_reliability'], True)
        else:
            snapshot = read_json(folder, 'checkpoint-io-progress.json', uid)
            count = requests(path / 'candidate-user-state', uid)
            summary = summarize(snapshot, snapshot['workload'], False)
            summary.update(requests=count, near_limit=count >= LIMIT - 64, at_limit=count >= LIMIT)
        with directory(path, uid) as current:
            check(os.path.samestat(os.fstat(current), os.fstat(folder)))
    return dict(summary, run=run, boot=boot_token(), observed_monotonic_ns=time.monotonic_ns())


def history(source):
    # Caller preserves the original observations externally. A terminal
    # report alone says nothing about CLI budget pressure during the run.
    data = source.read((1 << 20) + 1)
    check(len(data) <= 1 << 20)
    rows = [json.loads(line, object_pairs_hook=unique) for line in data.splitlines()]
    check(len(rows) >= 2)
    last = rows[-1]
    total = number(last['requested'], 2)
    check(total <= 100 and last['status'] == ('cycle_evidence_complete' if total == 100 else 'diagnostic_only'))
    check(re.fullmatch('service-split-[0-9a-f]{12}', last['run']) and re.fullmatch('[a-f0-9]{64}', last['boot']))
    previous = None
    peak = verified = writers = 0
    version = number(last.get('budget_version', 1), 1)
    check(version in (1, 2))
    prior = {}
    backing = last.get('backing_check', 'metadata')
    check(backing in ('metadata', 'sha256-v1'))
    for row in rows:
        check(row.get('backing_check', 'metadata') == backing)
        check(row['run'] == last['run'] and row['boot'] == last['boot'] and number(row['requested']) == total)
        instant = number(row['observed_monotonic_ns'])
        if previous is not None:
            check(0 < instant - previous <= 6 * 3600 * 10**9)
        previous = instant
        verified = number(row['verified_cycles'], verified)
        writers = number(row['writer_cycles'], writers)
        check(verified <= writers <= min(total, verified + 1))
        check(number(row.get('budget_version', 1)) == version)
        for role, rate in [('primary', 8), ('peer', 4)]:
            helper = row['helper'][role]
            old = prior.get(role)
            if version == 1:
                check(set(helper) == {'observed', 'remaining'})
                live = number(helper['observed'], old['observed'] if old else 0)
                check(number(helper['remaining'], 1) == LIMIT - live)
            else:
                receipt_counts(helper, rate * total + 32, writers, rate)
                check(helper['remaining'] > 0)
                if old:
                    check(all(helper[key] == old[key] for key in ('initial', 'initial_live', 'binding')))
                    delta = number(helper['sequence'], old['sequence']) - old['sequence']
                    check(helper['cumulative'] >= old['cumulative']
                          and delta <= helper['retired'] - old['retired'] <= 64 * delta
                          and (helper['proof'] != old['proof']) == bool(delta))
            prior[role] = helper
        if row is not last:
            check(row['status'] == 'progress')
            peak = max(peak, number(row['requests']))
            check(peak < LIMIT)
    check(verified == total)
    return dict(status='sampled_only', observations=len(rows)-1, peak_requests=peak, near_limit=peak >= LIMIT-64)


def main(args):
    try:
        if args == ['--history']:
            result = history(sys.stdin.buffer)
        else:
            check(len(args) == 1 or (len(args) == 2 and args[1] == '--terminal'))
            result = observe(args[0], len(args) == 2)
    except (Gap, OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError):
        print('{"status":"invalid_or_missing_evidence"}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

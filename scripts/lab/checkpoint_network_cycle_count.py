"""Exact requested cycle accounting shared by launcher and witness controller."""
import hashlib
import json
import re


def _same(left, right):
    # Both copies are JSON. Ordinary Python equality would admit true for 1.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def _disk_evidence(product, network, expected):
    # Disk-only launchers also import run_budgets. Load these fixture modules
    # only when verifying a joint run, after the network constants exist.
    from checkpoint_disk_progress import Gap, number, process, check
    from checkpoint_io_reliability_fixture import RECORD_BYTES, WRITER_SCRIPT_SHA256, record
    from checkpoint_joint_capacity import joint_limit, RESERVE

    try:
        workload = product['checkpoint_io_reliability']
        check(type(workload) is dict and _same(workload, network['disk_workload']))
        check(workload['completed'] is True and workload['stage'] == 'cycle_verified'
              and workload['same_writer_all_cycles'] is True and workload['acknowledged_prefixes_verified'] is True
              and workload['disk_activity'] is True and workload['network_activity'] is False
              and type(workload['cycles']) is list
              and number(workload['requested_cycles']) == number(workload['verified_cycles'])
              == len(workload['cycles']) == expected)
        capacity = network['joint_capacity']
        before, after = capacity['before'], capacity['after']
        limit = joint_limit(before, after, capacity['client_bytes'])
        # An initial ACK precedes the first active sample. Two samples
        # per cycle must then advance, leaving one record below the stop.
        check(limit >= 2 * expected + 2 and number(capacity['max_records']) == number(workload['max_records']) == limit
              and number(workload['max_bytes_per_disk']) == limit * RECORD_BYTES)
        check(_same(network['ledger_disk_preflight'], dict(
            root_available_bytes=before['root']['available_bytes'],
            data_available_bytes=before['data']['available_bytes'],
            max_bytes_per_ledger=MAX_NETWORK_LEDGER_BYTES, reserve_bytes_per_filesystem=RESERVE)))
        # joint_limit already requires identical devices in both observations.
        check(_same(workload['filesystem_devices'], {key: before[key]['device'] for key in ('root', 'data')}))

        # Build each deterministic record only once across all 200 observations.
        digest = hashlib.sha256()
        generation = number(product['first_generation'], 1)
        identity = None
        ack = last_time = 0
        for index, (writer, net) in enumerate(zip(workload['cycles'], network['cycles']), 1):
            check(number(writer['cycle']) == index
                  and number(writer['machine_generation']) == net['machine_generation'] == generation + index)
            for phase in ('before', 'after'):
                sample = writer[phase]
                current = process(sample)
                check((identity is None or identity == current) and current[2] == net[phase]['boot_id']
                      and last_time <= sample['unix_time'] and number(sample['max_records']) == limit
                      and sample['writer_script_sha256'] == WRITER_SCRIPT_SHA256)
                identity, last_time = current, sample['unix_time']
                end = number(sample['ack'], max(2, ack + 1))
                check(end < limit and number(sample['acknowledged_bytes_per_disk']) == end * RECORD_BYTES)
                while ack < end:
                    ack += 1
                    digest.update(record(ack))
                check(sample['root_sha256'] == sample['data_sha256'] == digest.hexdigest())
        check(_same(workload['before'], workload['cycles'][-1]['before']))
    except (Gap, KeyError, TypeError, OverflowError, RecursionError, ValueError) as exc:
        raise ValueError('Incomplete or inconsistent joint disk evidence') from exc


def _runtime_evidence(managed):
    # The guest processes survive each restore, but their host VMM must
    # change. Include the first exited process in the set of used identities.
    from checkpoint_disk_progress import Gap, check, check_runtime_transition, digest, identity

    try:
        previous = None
        processes = set()
        operations, assignments = set(), set()
        placement = None
        for cycle in managed['cycles']:
            source = cycle['source_exit']['runtime']
            resumed = cycle['resume_runtime']
            digest(cycle['source_exit']['receipt_sha256'])
            check_runtime_transition(source, resumed)
            if previous is None:
                owner = source['operation_id']
                operations.add(owner)
                processes.add((source['pid'], source['start_ticks']))
            else:
                check(_same(source, previous))
            machine = cycle['machine']
            current = (machine['node_id'], digest(machine['node_generation_sha256']))
            check(isinstance(current[0], str) and current[0] and (placement is None or placement == current))
            placement = current
            assignment = identity(machine['assignment_id'])
            check(assignment not in assignments and machine['id'] == managed['machine_id'])
            assignments.add(assignment)
            check(machine['operation_id'] == owner and machine['observed_state'] == 'running'
                  and machine['current_operation_id'] == resumed['operation_id']
                  and resumed['operation_id'] not in operations)
            process = (resumed['pid'], resumed['start_ticks'])
            check(process not in processes)
            operations.add(resumed['operation_id'])
            processes.add(process)
            previous = resumed
    except (Gap, KeyError, TypeError, RecursionError, ValueError) as exc:
        raise ValueError('Incomplete or inconsistent joint runtime evidence') from exc


def validate_cycle_count(report, expected):
    if type(expected) is not int or expected not in (2,100):
        raise ValueError('Expected network cycles must be 2 or 100')
    product = report.get('linux_product_candidate')
    if type(product) is not dict:
        raise ValueError('Missing network candidate')
    managed, network = product.get('managed_checkpoint'), product.get('checkpoint_network')
    for value in (managed, network):
        if (type(value) is not dict or value.get('completed') is not True
                or type(value.get('cycles')) is not list or len(value['cycles']) != expected):
            raise ValueError('Requested managed/network cycle count not completed')
    if type(network.get('verified_cycles')) is not int or network['verified_cycles'] != expected:
        raise ValueError('Network verification count differs')
    # The guest can check consecutive paired observations before publishing
    # its count. The controller also verifies each restore and witness receipt.
    for i, (cycle, net) in enumerate(zip(managed['cycles'], network['cycles']), 1):
        if (type(cycle) is not dict or type(cycle.get('machine')) is not dict
                or type(net) is not dict or type(net.get('cycle')) is not int or net['cycle'] != i
                or type(net.get('machine_generation')) is not int
                or type(cycle['machine'].get('generation')) is not int
                or cycle['machine']['generation'] != net['machine_generation']
                or any(type(net.get(key)) is not dict or not net[key] for key in ('before', 'after', 'network_restore'))):
            raise ValueError('Incomplete managed/network cycle pair')
    _disk_evidence(product, network, expected)
    _collection_evidence(managed)
    _cleanup_evidence(report, product, managed)
    _runtime_evidence(managed)
    return expected

MAX_NETWORK_REQUESTS=200000
MAX_NETWORK_LEDGER_BYTES=128<<20
MAX_WITNESS_SAMPLE_BYTES=128<<20

def run_budgets(cycles):
    if type(cycles) is not int or cycles not in (2,100):raise ValueError('Network cycle budget must be 2 or 100')
    fixture=1800+360*cycles
    launcher=fixture+1800
    controller=launcher+600
    return dict(fixture=fixture,launcher=launcher,controller=controller,sampler=controller+120)

MAX_SAMPLER_SECONDS=run_budgets(100)['sampler']
MAX_WITNESS_SAMPLE_ROWS=MAX_SAMPLER_SECONDS*10+1


def _cleanup_evidence(report, product, managed):
    # Also called before forwarding cleanup, when cleanup_verified does not
    # exist yet. The launcher and controller require that final flag separately.
    from checkpoint_disk_progress import Gap, check, confirmed, digest, identity, number

    try:
        check(report.get('retained_for_recovery', False) is False
              and not any(k in report for k in ('retained_work', 'retained_schema', 'retention_errors',
                                                'cleanup_error', 'cleanup_errors')))
        confirmed(product, 'completed', 'deleted', 'reservations_released', 'source_images_unchanged')
        confirmed(managed, 'source_and_successor_exited', 'artifacts_removed', 'reservations_released')
        check(product['stage'] == managed['stage'] == 'complete')
        machine, peer = identity(managed['machine_id']), identity(managed['peer_id'])
        check(machine != peer and product['machine_id'] == machine and product['machine_ids'] == [machine, peer])

        # The joint strategy stops a successfully resumed guest. Neither the
        # first start nor an earlier resume can stand in for its final runtime.
        final = managed['cycles'][-1]
        runtime = final['resume_runtime']
        receipt = managed['cleanup_receipt']
        command, deleted = receipt['command'], receipt['deleted']
        confirmed(receipt, 'artifacts_removed')
        confirmed(deleted, 'runtime_stopped', 'disks_removed')
        check(number(receipt['version']) == number(deleted['version']) == 1
              and deleted['scope'] == 'persistent_linux_delete'
              and command['machine_id'] == machine == final['machine']['id']
              and command['node_id'] == final['machine']['node_id']
              and command['node_generation_sha256'] == final['machine']['node_generation_sha256']
              and identity(command['operation_id']) == deleted['delete_operation_id']
              and command['operation_id'] != command['start_operation_id']
              and command['start_operation_id'] == deleted['original_operation_id'] == identity(runtime['operation_id'])
              and command['start_command_sha256'] == deleted['command_sha256'] == digest(runtime['command_sha256'])
              and digest(command['profile_sha256']) == deleted['profile_sha256'])
    except (Gap, KeyError, TypeError) as exc:
        raise ValueError('Incomplete or inconsistent joint cleanup evidence') from exc


def _collection_evidence(managed):
    # The joint strategy collects the previous backing after every successor.
    # Final cleanup still pins all manifests, including the retired checkpoints.
    from checkpoint_disk_progress import Gap, check, check_current_backing, check_verification_intervals, confirmed, scalar

    try:
        cycles = managed['cycles']
        check_verification_intervals(cycles)
        check(managed['backing_check'] == 'sha256-v1')
        for cycle in cycles:
            confirmed(cycle, 'backing_rehashed')
            check_current_backing(cycle['current_backing'])
            scalar(cycle['timing_seconds']['backing_rehash'])
        cleanup = managed['cleanup_receipt']['command']
        pins = cleanup['checkpoints']
        ids = [row['checkpoint_id'] for row in cycles]
        check(type(pins) is list and len(pins) == len(set(ids)) == len(ids)
              and all(re.fullmatch('[0-9a-f]{32}', cid) for cid in ids)
              and [pin['checkpoint_id'] for pin in pins] == sorted(ids))
        hashes = {pin['checkpoint_id']: pin['manifest_sha256'] for pin in pins}
        check(all(re.fullmatch('[0-9a-f]{64}', value) for value in hashes.values()))
        previous_successor = None
        for prior, current in zip(cycles, cycles[1:]):
            receipt = current['previous_collection']
            confirmed(receipt, 'artifacts_removed', 'backing_removed')
            command = receipt['command']
            resume, successor = command['resume'], command['successor']
            target = command['target']['manifest']
            check(command['machine_id'] == cleanup['machine_id'] == current['machine']['id']
                  and target['checkpoint_id'] == prior['checkpoint_id']
                  and successor['manifest']['checkpoint_id'] == current['checkpoint_id']
                  and (previous_successor is None or _same(previous_successor, target))
                  and _same(resume['command']['manifest'], target)
                  and resume['command']['manifest_sha256'] == hashes[prior['checkpoint_id']]
                  and _same(resume['runtime'], prior['resume_runtime'])
                  and _same(successor['source_exit'], current['source_exit']))
            _collection_result(receipt, prior)
            previous_successor = successor['manifest']
    except (Gap, KeyError, TypeError, OverflowError, RecursionError, ValueError) as exc:
        raise ValueError('Incomplete or inconsistent checkpoint collection evidence') from exc


def _collection_result(receipt, prior):
    # Compare the stored result with the command as in CheckpointCollectResult.ValidFor.
    # This checks duplicate evidence, without deriving Go's canonical hashes.
    from checkpoint_disk_progress import check, number

    command, collection = receipt['command'], receipt['collection']
    owner, resume = collection['ownership'], command['resume']
    identity, runtime = resume['command']['identity'], resume['runtime']
    version = number(command['version'])
    disposals = command.get('resume_disposals', [])
    check(number(receipt['version']) == 1 and version in (1, 2)
          and version == number(collection['version']) == number(owner['version'])
          and collection.get('integrity') is None
          and type(disposals) is list and bool(disposals) == (version == 2)
          and _same(collection.get('resume_disposals', []), disposals)
          and _same(collection['manifest'], command['target']['manifest'])
          and owner['phase'] == 'retired' and owner['checkpoint_id'] == prior['checkpoint_id']
          and owner['manifest_sha256'] == resume['command']['manifest_sha256']
          and _same(command['target']['source_exit'], prior['source_exit'])
          and _same(owner['source_exit'], prior['source_exit'])
          and _same(owner['runtime'], runtime)
          and _same(owner['resume_exit'], command['successor']['source_exit']))
    # ResumeCommand.ResumeIdentity fills the initially empty digest from the
    # command hash. The same digest appears on the running process.
    machine = prior['machine']
    check(identity['command_sha256'] == '' and identity['operation_id'] == runtime['operation_id']
          and identity['assignment_id'] == machine['assignment_id']
          and number(identity['assignment_epoch']) == 1
          and number(identity['machine_generation'], 1) == machine['generation']
          and identity['node_generation_sha256'] == machine['node_generation_sha256']
          and _same(owner['resume'], dict(identity, command_sha256=runtime['command_sha256'])))

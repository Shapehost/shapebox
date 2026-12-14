"""Exact requested cycle accounting shared by launcher and witness controller."""
import hashlib
import json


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

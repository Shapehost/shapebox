"""Per-cycle network evidence shared by controller acceptance and offline replay."""
import hashlib
import ipaddress
import json
import re

from checkpoint_network_cycle_count import MAX_NETWORK_LEDGER_BYTES, MAX_NETWORK_REQUESTS
from checkpoint_network_fixture import WITNESS_PAYLOAD_BYTES, canonical, canonical_utc, payload, validate_network_restore


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def positive(value):
    return type(value) is int and value > 0


def rebind_digest(request):
    # guestprotocol.NetworkRebindRequest.SHA256 marshals Go struct fields in
    # declaration order. The report can reorder JSON keys at any depth.
    fields = ('version', 'resume_operation_id', 'resume_command_sha256', 'runtime_id',
              'guest_boot_id', 'agent_epoch', 'generation', 'claim_sha256')
    ordered = {k: request[k] for k in fields}
    for key in ('source_config', 'target_config'):
        config = request[key]
        slot, gateway_mac = config['slot'], config['gateway_mac']
        require(positive(slot) and slot <= 32 and config['guest_cidr'] == f'10.252.0.{slot*4+2}/30'
                and config['gateway'] == f'10.252.0.{slot*4+1}' and config['mac'] == f'06:00:fc:00:{slot:02x}:02'
                and re.fullmatch('[0-9a-f][02468ace](?::[0-9a-f]{2}){5}', gateway_mac)
                and gateway_mac not in ('00:00:00:00:00:00', config['mac']), 'Invalid network config')
        ordered[key] = {k: config[k] for k in ('slot', 'guest_cidr', 'gateway', 'mac', 'gateway_mac')}
    require(ordered == request, 'Unexpected rebind request fields')
    return digest(canonical(ordered))


def same_record(left, right):
    # JSON object order is immaterial, but true must never match 1.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def check_restore(restore, runtime, client, previous):
    request, ack = restore['request'], restore['acknowledgement']
    observed = ack['observed']
    require(all(type(row['version']) is int and row['version'] == 1
                for row in (restore, request, ack, restore['stage'], restore['activation']))
            and request['runtime_id'] == runtime['operation_id']
            and re.fullmatch('[0-9a-f]{32}', request['agent_epoch'])
            and re.fullmatch('[0-9a-f]{64}', request['claim_sha256'])
            and re.fullmatch('[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', request['guest_boot_id'])
            and positive(request['generation']) and request['generation'] <= 1024
            and positive(ack['generation']) and positive(observed['ifindex'])
            and same_record(observed['config'], request['target_config'])
            and same_record(restore['activation']['stage'], restore['stage'])
            and ack['request_sha256'] == rebind_digest(request), 'Invalid rebind acknowledgement')
    # The report retains the proof, not the source manifest. Seed the first
    # rebind from its request and check every later one against the last ack.
    if previous is None:
        previous = dict(config=request['source_config'], rebind_sequence=0,
                        agent_epoch=request['agent_epoch'], ifindex=observed['ifindex'])
    source = dict(network=previous, source=dict(guest_boot_id=client['boot_id']))
    status = dict(state='running', network_mode='restricted_ipv4_egress',
                  command_sha256=runtime['command_sha256'], evidence=dict(checkpoint_network=restore))
    try:
        validate_network_restore(source, dict(status=status))
    except RuntimeError as err:
        raise ValueError('Inconsistent network restore') from err
    return dict(config=observed['config'], rebind_sequence=ack['generation'],
                agent_epoch=ack['agent_epoch'], ifindex=observed['ifindex'])


def check_counter(cycle, prior, boot):
    # managed_checkpoint_fixture.observe_counter brackets the guest's integer
    # Unix time with two host samples, then carries after into the next cycle.
    before, after = cycle.get('before'), cycle.get('after')
    for sample in (before, after):
        require(type(sample) is dict and positive(sample.get('pid')) and sample['pid'] > 1
                and positive(sample.get('start_ticks')) and sample.get('boot_id') == boot
                and positive(sample.get('value')) and positive(sample.get('unix_time')),
                'Invalid managed counter observation')
        start, end = sample.get('host_before'), sample.get('host_after')
        require(all(type(v) in (int, float) and 0 < v < 2**63 for v in (start, end))
                and start <= end and start - 3 <= sample['unix_time'] <= end + 3,
                'Invalid managed counter clock bracket')
    require((prior is None or same_record(prior['after'], before))
            and before['pid'] == after['pid'] and before['start_ticks'] == after['start_ticks']
            and after['value'] > before['value'] and after['unix_time'] >= before['unix_time'],
            'Broken managed counter continuity')


def check_ledger_growth(receipt, previous, growth):
    # internal/labnetwork/client.go appends one compact JSON object plus LF
    # per sequence. All fields are fixed width within a run except the
    # sequence and the optional fractional seconds of the UTC timestamp.
    fields = ('version', 'run_id', 'sequence', 'payload_bytes', 'payload_sha256',
              'response_sha256', 'committed_at', 'mac')
    require(set(receipt) == set(fields), 'Unexpected ledger receipt fields')
    current = receipt['sequence']
    row_bytes = len(canonical(receipt)) + 1
    fixed = row_bytes - len(str(current)) - len(receipt['committed_at'])
    skipped = current - previous - 1
    # Each skipped number contributes one digit per power of ten it
    # reaches. Count whole ranges, even for a gap of nearly 200,000 rows.
    digits = sum(max(0, current - max(previous + 1, 10**i))
                 for i in range(len(str(MAX_NETWORK_REQUESTS))))
    minimum = row_bytes + skipped * (fixed + 20) + digits
    # RFC3339Nano adds either nothing or a dot and one to nine digits.
    extra = growth - minimum
    require(0 <= extra <= 10 * skipped and extra != 1, 'Invalid ledger byte growth')


def check_cycles(product, proof):
    managed, network = product['managed_checkpoint'], product['checkpoint_network']
    run = proof['run_id']
    require(managed.get('same_ram_process_all_resumes') is True and managed.get('peer_preserved') is True,
            'Incomplete managed process evidence')
    require(network['authenticated_receipt_progress'] is True and network['durable_ledger_prefixes_verified'] is True
            and type(network['verified_cycles']) is int
            and len(managed['cycles']) == len(network['cycles']) == network['verified_cycles'] == proof['requested_cycles'],
            'Incomplete network cycle evidence')
    checkpoints, operations, assignments = set(), set(), set()
    previous_network = None
    prior = process = None
    ledger_hashes = set()
    last_probe = None
    sequence = length = 0
    for i, (cycle, net) in enumerate(zip(managed['cycles'], network['cycles']), 1):
        runtime, machine = cycle['resume_runtime'], cycle['machine']
        request = net['network_restore']['request']
        checkpoint, op = cycle['checkpoint_id'], runtime['operation_id']
        require(type(net['cycle']) is int and net['cycle'] == i and positive(machine['generation'])
                and positive(net['machine_generation']) and net['machine_generation'] == machine['generation']
                and re.fullmatch('[0-9a-f]{32}', machine['assignment_id']) and machine['assignment_id'] not in assignments
                and positive(runtime['pid']) and positive(runtime['start_ticks'])
                and re.fullmatch('[0-9a-f]{32}', checkpoint) and checkpoint not in checkpoints
                and re.fullmatch('[0-9a-f]{32}', op) and op not in operations
                and re.fullmatch('[0-9a-f]{64}', runtime['command_sha256'])
                and op == machine['current_operation_id'] == request['resume_operation_id']
                and runtime['command_sha256'] == request['resume_command_sha256'], 'Cycle identity mismatch')
        check_counter(cycle, prior, request['guest_boot_id'])
        # The managed counter is read before each writer probe. Its post-resume
        # reading doubles as the next baseline, so only visit that sample once.
        writer = product['checkpoint_io_reliability']['cycles'][i-1]
        if last_probe is None:
            last_probe = cycle['before']
        for probe in (writer['before'], cycle['after'], writer['after']):
            require(last_probe['host_after'] <= probe['host_before']
                    and last_probe['unix_time'] <= probe['unix_time'],
                    'Inconsistent managed probe order')
            last_probe = probe
        previous_network = check_restore(net['network_restore'], runtime, net['before'], previous_network)
        assignments.add(machine['assignment_id'])
        checkpoints.add(checkpoint)
        operations.add(op)
        if prior is not None:
            previous = prior['machine']
            require(machine['generation'] == previous['generation'] + 1
                    and all(machine[k] == previous[k] for k in ('id', 'node_id', 'node_generation_sha256'))
                    and same_record(cycle['source_exit']['runtime'], prior['resume_runtime']),
                    'Broken managed resume chain')
        prior = cycle
        for client in (net['before'], net['after']):
            receipt = client['receipt']
            identity = tuple(client[k] for k in ('pid', 'start_ticks', 'boot_id', 'process_started_at', 'pinned_ipv4'))
            require(positive(client['pid']) and client['pid'] > 1 and positive(client['start_ticks'])
                    and all(type(v) is str and v for v in identity[2:])
                    and canonical_utc(client['process_started_at'])
                    and ipaddress.IPv4Address(client['pinned_ipv4']).is_global
                    and client['boot_id'] == request['guest_boot_id']
                    and (process is None or identity == process), 'Network client identity changed')
            process = identity
            seq, size = client['sequence'], receipt['payload_bytes']
            require(type(receipt['version']) is int and receipt['version'] == 1
                    and re.fullmatch('[0-9a-f]{64}', receipt['mac'])
                    and canonical_utc(receipt['committed_at'])
                    and positive(seq) and sequence < seq <= MAX_NETWORK_REQUESTS
                    and positive(client['ledger_bytes']) and length < client['ledger_bytes'] <= MAX_NETWORK_LEDGER_BYTES
                    and re.fullmatch('[0-9a-f]{64}', client['ledger_sha256'])
                    and positive(receipt['sequence']) and receipt['sequence'] == seq and receipt['run_id'] == run
                    and positive(size) and size == WITNESS_PAYLOAD_BYTES,
                    'Invalid client progress')
            for direction, key in [('request', 'payload_sha256'), ('response', 'response_sha256')]:
                count = client['verified_' + direction + '_payload_bytes']
                require(positive(count) and count == seq * size
                        and receipt[key] == digest(payload(run, seq, direction, size)),
                        'Invalid deterministic receipt')
            check_ledger_growth(receipt, sequence, client['ledger_bytes'] - length)
            require(client['ledger_sha256'] not in ledger_hashes, 'Reused network ledger prefix digest')
            ledger_hashes.add(client['ledger_sha256'])
            sequence, length = seq, client['ledger_bytes']
    # Each stream already pins its process across all cycles. The fixture
    # starts three concurrent guest services, in this order, before suspend.
    first = network['cycles'][0]
    counter = managed['cycles'][0]['before']
    client = first['before']
    writer = product['checkpoint_io_reliability']['cycles'][0]['before']
    require(len({counter['pid'], client['pid'], writer['pid']}) == 3
            and counter['start_ticks'] <= client['start_ticks'] <= writer['start_ticks'],
            'Inconsistent joint process startup')
    # suspend() reads a positive sequence, then waits for a newer one.
    require(client['sequence'] >= 2, 'Missing initial network progress')
    require(first['before']['sequence'] <= proof['held_sequence'] <= first['after']['sequence'],
            'Held sequence outside first cycle')
    return sequence

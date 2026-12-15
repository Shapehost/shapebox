"""Offline R8 step 7 review after the five-minute stop watch expires.

Pipe one or more newline-delimited JSON observations to stdin. Use only
coherent snapshots for the same ordinary persistent start, authorized stop
and boot, before delete or reboot, without concurrent manager close. Match identities and verify receipts
privately before reducing the evidence. Never send IDs or journal contents.
Use a direct operation read after timeout, not the last watch event.
Time is milliseconds since watch start. Count all failed runtime_stop calls
for this stop alone, cumulatively through each observation. For each resource, true means still present. stop_intent and
stopped_receipt refer to the persistent lifecycle journal, not the separate
shutdown request. node_status and node_completion refer to the node stop
outbox. Set journal flags only for verified matching records. False requires
verified absence. An unreadable or unchecked record is not evidence.

Example of a pending stop despite resource absence (one line on stdin):
{"elapsed_ms":300000,"action":"machine.stop","status":"pending","revision":0,
 "desired":"stopped","observed":"running","helper_failures":1,
 "vmm":false,"namespace":false,"veth":false,"cgroup":false,
 "stop_intent":false,"stopped_receipt":false,"node_status":false,"node_completion":false}

Exit 1 rejects incomplete, contradictory or unsupported observations. Exit 2
reports unresolved evidence. Exit 0 means the final sample reports both a
successful operation and durable completion. This cannot authenticate the
source, diagnose a timeout, replace a succeeded watch or authorize deletion.
"""
import json
import sys


MAX_LINE = 1024
MAX_SAMPLES = 256
# persistentSession.Stop waits for VMM exit, closes the pool network,
# deletes the namespace and verifies network absence before cgroup removal.
RESOURCES = ('vmm', 'veth', 'namespace', 'cgroup')
# PersistentManager.stopLocked writes the local terminal. stopRuntimeLockedFor
# then persists status, reports runtime state and finally saves the CP reply.
RECORDS = ('stop_intent', 'stopped_receipt', 'node_status', 'node_completion')
FIELDS = {'elapsed_ms', 'action', 'status', 'revision', 'desired', 'observed',
          'helper_failures', *RESOURCES, *RECORDS}


def require(condition):
    if not condition:
        raise ValueError('incomplete stop evidence')


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def parse(line):
    require(len(line) <= MAX_LINE and line.endswith(b'\n'))
    row = json.loads(line.decode('utf-8'), object_pairs_hook=unique)
    require(type(row) is dict and set(row) == FIELDS)
    require(all(type(row[k]) is bool for k in RESOURCES + RECORDS))
    require(type(row['elapsed_ms']) is int and 300_000 <= row['elapsed_ms'] < 2**63)
    require(type(row['helper_failures']) is int and 0 <= row['helper_failures'] < 2**31)
    require(row['action'] == 'machine.stop' and row['desired'] == 'stopped')
    require(row['observed'] in ('running', 'stopped'))
    # CompleteStop commits running and succeeded together. Only the original
    # pending and committed revisions are in scope for this direct read.
    require(type(row['revision']) is int and (row['status'], row['revision'])
            in (('pending', 0), ('succeeded', 2)))
    for earlier, later in zip(RESOURCES, RESOURCES[1:]):
        require(not row[earlier] or row[later])
    for earlier, later in zip(RECORDS, RECORDS[1:]):
        require(not row[later] or row[earlier])
    # Ordinary StopAuthorized runs backend.Shutdown to completion before
    # stopLocked writes the lifecycle intent. Generic close is out of scope.
    if row['stop_intent']:
        require(not any(row[k] for k in RESOURCES))
    if row['observed'] == 'stopped':
        require(row['node_status'])
    if row['status'] == 'succeeded':
        require(row['observed'] == 'stopped')
    else:
        require(not row['node_completion'])
    return row


def review(stream):
    previous = None
    samples = 0
    while line := stream.readline(MAX_LINE + 1):
        samples += 1
        require(samples <= MAX_SAMPLES)
        row = parse(line)
        if previous is not None:
            require(previous['elapsed_ms'] < row['elapsed_ms'])
            require(previous['revision'] <= row['revision'])
            require(previous['helper_failures'] <= row['helper_failures'])
            # The node replays a saved status without another helper call.
            if previous['node_status']:
                require(previous['helper_failures'] == row['helper_failures'])
            require(previous['observed'] != 'stopped' or row['observed'] == 'stopped')
            require(all(not previous[k] or row[k] for k in RECORDS))
            require(all(previous[k] or not row[k] for k in RESOURCES))
        previous = row
    require(previous is not None)
    row = previous
    if not row['stopped_receipt']:
        phase = 'pending_without_terminal'
    elif row['status'] == 'pending':
        phase = 'pending_with_terminal'
    elif not row['node_completion']:
        phase = 'succeeded_without_node_completion'
    else:
        phase = 'succeeded_with_node_completion'
    return dict(scope='sanitized_stop_observations_only', samples=samples, phase=phase,
                helper_failures=row['helper_failures'], resources_absent=not any(row[k] for k in RESOURCES),
                cause='undetermined', delete_authorized=False)


def main(argv, stream):
    try:
        require(not argv)
        report = review(stream)
    except (OSError, ValueError, RecursionError):
        print('Incomplete R8 stop evidence. Preserve the private records.', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0 if report['phase'] == 'succeeded_with_node_completion' else 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))

"""Offline R8 step 6 review of a failed ordinary create during artifact work.

Supply one newline-terminated JSON object on binary stdin. Privately verify
the original watch, direct operation, journals and reservations for one
isolated create on one boot. Exclude retries, duplicate launches, service
restarts and overlapping work. The artifact event carries no identifiers.
Never send raw logs, IDs, paths or private receipts.

Use the node runtime_start helper_call outcome and duration_ms as
node_outcome and node_elapsed_ms. Copy the timing fields, msg, path and
step from the helper artifact event, including all five interval fields
when present. Only legacy events omit all five. Set artifact to null
when unavailable. Take create before cleanup stop or delete, using the
verified stopped terminal for cleanup_verified and guest_ready. Take delete
only after separately authorized deletion, with a matching receipt, direct
status, reservation check and independent resource inspection. Use null
until that evidence is available. False requires verified absence.

Exit 1 rejects malformed or unsupported evidence. Exit 2 means cancellation,
timing or deletion evidence remains incomplete. Exit 0 means the supplied
observations are consistent. This cannot authenticate evidence, diagnose a
timeout, establish an elapsed-time bound, or authorize cleanup or retries.
"""
from collections import Counter
import json
import sys


MAX_LINE = 2048
MAX_MS = (2**63 - 1) // 1_000_000  # Go time.Duration in whole milliseconds


# Match startPersistentSessionGuardedBoot, bootArtifacts and
# reflinkPinnedTimed for a fresh create. The optional initrd follows
# both disks. Including it gives the largest possible copy count.
def disk_steps(item):
    return (('setup', item), ('clone', item), ('sync', item),
            (item + '_verify', item), ('setup', item), ('sync', item))


LAUNCH = (('setup', 'workspace'), ('copy', 'firecracker'), ('copy', 'jailer'),
          ('setup', 'workspace'), ('copy', 'kernel'), *disk_steps('root'),
          *disk_steps('data'), ('copy', 'initrd'), ('sync', 'directories'),
          ('setup', 'workspace'))
STEPS = tuple(dict.fromkeys(step for step, _ in LAUNCH))
INTERVAL_FIELDS = {'active_item', 'active_ms', 'longest_step', 'longest_item', 'longest_ms'}
STEP_FIELDS = tuple(step + '_ms' for step in STEPS)
LEGACY_FIELDS = {'msg', 'path', 'step', 'entry_budget_ms', 'elapsed_ms', 'unwind_ms', *STEP_FIELDS}
CREATE = dict(action='machine.create', status='failed', revision=1,
              watch_status='failed', watch_revision=1, desired='running',
              observed='stopped', started_receipt=False, cleanup_verified=True,
              guest_ready=False, compute_released=True, disk_released=False)
DELETE = dict(status='succeeded', receipt=True, resources_released=True,
              disk_absent=True, vmm=False, veth=False, namespace=False, cgroup=False)


def require(condition):
    if not condition:
        raise ValueError('unsupported create evidence')


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def require_snapshot(row, expected):
    require(type(row) is dict and row == expected)
    # JSON booleans must not stand in for revision numbers, or vice versa.
    require(all(type(row[k]) is type(v) for k, v in expected.items()))


def check_intervals(event, prefix, visits):
    step, item = event['step'], event['active_item']
    other, other_item = event['longest_step'], event['longest_item']
    require((other, other_item) in prefix)
    active, longest = event['active_ms'], event['longest_ms']
    require(type(active) is int and type(longest) is int and 0 <= active <= longest <= MAX_MS)
    require(active <= event[step + '_ms'] and longest <= event[other + '_ms'])
    if step == other:
        if item == other_item and prefix.count((step, item)) == 1:
            require(active == longest)
        # Repeated labels can describe different intervals. Equal rounded
        # durations with the same label might describe just one interval.
        if item != other_item or active != longest:
            require(active + longest <= event[step + '_ms'])

    # Each interval is strictly shorter than longest + 1 ms. The active
    # interval has its own tighter bound. Category totals are floored only
    # after addition, so several sub-millisecond intervals can sum to 1 ms.
    for name, count in visits.items():
        limit = count * (longest + 1)
        if name == step:
            limit -= longest - active
        require(event[name + '_ms'] < limit)


def check_artifact(event):
    require(type(event) is dict and set(event) in (LEGACY_FIELDS, LEGACY_FIELDS | INTERVAL_FIELDS))
    require(event['path'] == 'start' and event['step'] in STEPS)
    require(event['msg'] in ('runtime_artifacts_failed', 'runtime_artifacts_canceled'))
    budget = event['entry_budget_ms']
    require(type(budget) is int and -1 <= budget <= 90_000)
    for k in ('elapsed_ms', 'unwind_ms', *STEP_FIELDS):
        require(type(event[k]) is int and 0 <= event[k] <= MAX_MS)
    # launchStageTimer sums each category before flooring to milliseconds.
    # The six category totals partition elapsed time, excluding unwind.
    # A blocking call can outlast the remaining budget.
    # Repeated labels and legacy totals do not identify a unique stop
    # position. Use the latest possible one so every earlier stop fits.
    matches = [i for i, (step, item) in enumerate(LAUNCH, 1)
               if step == event['step'] and ('active_item' not in event or item == event['active_item'])]
    require(matches)
    prefix = LAUNCH[:matches[-1]]
    visits = Counter(step for step, _ in prefix)
    require(all(event[step + '_ms'] == 0 for step in STEPS if step not in visits))
    require(0 <= event['elapsed_ms'] - sum(event[k] for k in STEP_FIELDS) < len(visits))
    if 'active_item' in event:
        check_intervals(event, prefix, visits)


def review(stream):
    line = stream.readline(MAX_LINE + 1)
    require(len(line) <= MAX_LINE and line.endswith(b'\n') and not stream.read(1))
    row = json.loads(line.decode('utf-8'), object_pairs_hook=unique)
    require(type(row) is dict and set(row) == {
        'node_outcome', 'node_elapsed_ms', 'artifact', 'create', 'delete'})
    outcome, elapsed = row['node_outcome'], row['node_elapsed_ms']
    require(outcome in ('canceled', 'failure'))
    require(type(elapsed) is int and 0 <= elapsed <= MAX_MS)
    require_snapshot(row['create'], CREATE)
    deleted = row['delete'] is not None
    if deleted:
        require_snapshot(row['delete'], DELETE)
    event = row['artifact']
    complete = False
    if event is not None:
        check_artifact(event)
        # The node counts a deadline as canceled. The helper records a
        # deadline alone as failed. Neither duration identifies the cause.
        canceled = outcome == 'canceled' or event['msg'] == 'runtime_artifacts_canceled'
        complete = canceled and deleted and event['entry_budget_ms'] >= 0
    return dict(scope='sanitized_create_observations_only', cause='undetermined',
                delete_authorized=False, node_outcome=outcome, node_elapsed_ms=elapsed,
                artifact=event, deletion_observed=deleted, complete=complete)


def main(argv, stream):
    try:
        require(not argv)
        report = review(stream)
    except (OSError, ValueError, RecursionError):
        print('Incomplete R8 create evidence. Preserve the private records.', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0 if report['complete'] else 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))

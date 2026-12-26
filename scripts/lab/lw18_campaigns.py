"""Offline cross-check of the five cycle rows in the lab qualification report.

Read a bounded JSON array in run order, optionally wrapped with a tier 2
pair selection. References are opaque and are never opened or printed.
An internally consistent ledger may record only failed or interrupted
attempts. It cannot establish acceptance or admission.
"""
import json
import re
import sys


LIMIT = 1 << 20
BUDGET = {'linux_disk_100': 100, 'linux_network_2': 2, 'linux_network_100': 100,
          'android_2': 2, 'android_100': 100}
FIRST = {'linux_network_100': 'linux_network_2', 'android_100': 'android_2'}
COUNTS = ('attempted', 'passed', 'failed', 'unverified')
REFERENCES = ('host', 'profile', 'release', 'harness', 'run', 'assertions', 'cleanup')
OPTIONAL = {'failure', 'diagnosis', 'rerun_of'}
CONFIGURATION = ('profile', 'release', 'harness')


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate field')
        result[key] = value
    return result


def reference(value):
    return (type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', value)
            and value.lower() not in ('pending', 'unknown', 'none', 'null'))


def configuration_key(record):
    return tuple(record[field] for field in CONFIGURATION)


def check_row(row):
    require(type(row) is dict and type(row.get('campaign')) is str
            and row['campaign'] in BUDGET, 'unknown campaign')
    campaign = row['campaign']
    required = {'campaign', 'cleanup_ok', *REFERENCES, *COUNTS}
    if campaign == 'android_2':
        required.add('cold_ready')
    require(required <= row.keys() <= required | OPTIONAL, 'missing or unexpected field')
    require(all(reference(row[key]) for key in (*REFERENCES, *OPTIONAL.intersection(row))),
            'invalid reference')
    require(type(row['cleanup_ok']) is bool and type(row.get('cold_ready', True)) is bool,
            'invalid readiness or cleanup result')
    require(all(type(row[k]) is int and 0 <= row[k] <= BUDGET[campaign] for k in COUNTS),
            'invalid cycle count')
    require(row['attempted'] == row['passed'] + row['failed'] + row['unverified'],
            'cycle counts do not reconcile')
    complete = (row['passed'] == BUDGET[campaign] and row['cleanup_ok']
                and row.get('cold_ready', True))
    require(complete or 'failure' in row, 'missing failure or interruption reference')
    require('diagnosis' not in row or 'failure' in row, 'diagnosis without a finding')
    return complete and 'failure' not in row


def review(stream):
    raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT, 'oversize ledger')
    try:
        rows = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError('invalid JSON or duplicate field') from None
    selection = None
    selected = {}
    selection_keys = {}
    if type(rows) is dict:
        require(rows.keys() == {'selection', 'runs'}, 'invalid ledger envelope')
        selection, rows = rows['selection'], rows['runs']
        required = {'host_a', 'host_b', *CONFIGURATION}
        require(type(selection) is dict
                and required <= selection.keys() <= required | {'android', 'linux_network'}
                and all(reference(selection[key]) for key in required)
                and selection['host_a'] != selection['host_b'], 'invalid pair selection')
        if 'android' in selection:
            android = selection['android']
            require(type(android) is dict and android.keys() == set(CONFIGURATION)
                    and all(reference(value) for value in android.values()),
                    'invalid Android selection')
            selected['android_100'] = (selection['host_b'], *configuration_key(android))
        if 'linux_network' in selection:
            network = selection['linux_network']
            require(type(network) is dict and network.keys() == {'host', *CONFIGURATION}
                    and all(reference(value) for value in network.values())
                    and network['host'] in (selection['host_a'], selection['host_b']),
                    'invalid Linux network selection')
            selected['linux_network_100'] = (network['host'], *configuration_key(network))
        for role in ('host_a', 'host_b'):
            context = (selection[role], *configuration_key(selection))
            selection_keys['linux_disk_100', context] = f'linux_disk_100_{role}'
        for campaign, context in selected.items():
            for name in (FIRST[campaign], campaign):
                selection_keys[name, context] = name
    require(type(rows) is list and rows, 'expected a nonempty array')
    cleanup = {key: dict(failed_runs=0, latest_ok=None) for key in selection_keys.values()}
    attempts = {key: dict(incomplete_runs=0, latest_complete=None, latest_counts=None)
                for key in selection_keys.values()}
    runs, assertions = {}, set()
    complete, contexts = set(), set()
    # LW18 §7 calls for a full Linux disk run on each host in tier 2.
    # Distinct aliases alone cannot establish physical independence.
    disk_hosts = set()
    disk_hosts_by_context = {}
    after_pilot = set()
    selected_missing = dict.fromkeys(selected, 0)
    undiagnosed = set()
    incomplete = missing_context = 0
    for number, row in enumerate(rows, 1):
        try:
            finished = check_row(row)
            campaign = row['campaign']
            require(row['run'] not in runs, 'reused run')
            require(row['assertions'] not in assertions, 'reused run evidence')
            configuration = configuration_key(row)
            context = (row['host'], *configuration)
            # A missing link or one to an older finding cannot bypass LW18 §7.
            require((campaign, context) not in undiagnosed,
                    'repeat attempt before diagnosis in the same context')
            if 'rerun_of' in row:
                previous = runs.get(row['rerun_of'])
                require(previous is not None and previous['campaign'] == campaign,
                        'missing or unrelated earlier attempt')
                require('diagnosis' in previous, 'rerun without earlier diagnosis')
        except ValueError as exc:
            raise ValueError(f'row {number}: {exc}') from None

        runs[row['run']] = row
        assertions.add(row['assertions'])
        key = selection_keys.get((campaign, context))
        if key is not None:
            # Keep the latest attempt distinct from historical completion.
            # Only counts leave the ledger, never evidence references.
            attempts[key]['latest_complete'] = finished
            attempts[key]['latest_counts'] = {field: row[field] for field in COUNTS}
            if not finished:
                attempts[key]['incomplete_runs'] += 1
            # A later clean run says nothing about an earlier run's resources.
            cleanup[key]['latest_ok'] = row['cleanup_ok']
            if not row['cleanup_ok']:
                cleanup[key]['failed_runs'] += 1
        # Context differences need review, e.g. a new release after a fix.
        # Neither an earlier attempt nor another host contributes any cycles.
        if campaign in FIRST and (FIRST[campaign], context) not in contexts:
            missing_context += 1
            if selected.get(campaign) == context:
                selected_missing[campaign] += 1
        if finished:
            # A later pilot cannot validate an earlier 100-cycle run.
            if selected.get(campaign) == context and (FIRST[campaign], context) in contexts:
                after_pilot.add(campaign)
            contexts.add((campaign, context))
            complete.add(campaign)
            if campaign == 'linux_disk_100':
                disk_hosts.add(row['host'])
                disk_hosts_by_context.setdefault(configuration, set()).add(row['host'])
        else:
            incomplete += 1
            if 'diagnosis' not in row:
                undiagnosed.add((campaign, context))
    result = dict(scope='campaign_consistency_only', runs=len(runs), incomplete_runs=incomplete,
                  undiagnosed_runs=len(undiagnosed), missing_prior_two_cycle_context=missing_context,
                  campaigns_without_complete_run=sorted(BUDGET.keys() - complete),
                  linux_disk_100_complete_host_aliases=len(disk_hosts),
                  linux_disk_100_max_host_aliases_per_context=max(map(len, disk_hosts_by_context.values()), default=0),
                  admission=False, qualification=False)
    if selection is not None:
        result['selected_cleanup'] = cleanup
        result['selected_attempts'] = attempts
        pair = {selection['host_a'], selection['host_b']}
        disk = configuration_key(selection)
        matching = disk_hosts_by_context.get(disk, set())
        result['selected_linux_disk_100_complete_host_count'] = len(pair & matching)
        # Historical completions can coexist with later unexplained failures.
        result['selected_linux_disk_100_undiagnosed_runs'] = sum(
            ('linux_disk_100', (host, *disk)) in undiagnosed for host in pair)
    for campaign, context in selected.items():
        pilot = FIRST[campaign]
        result[f'selected_{campaign}_missing_prior_two_cycle_context'] = selected_missing[campaign]
        result[f'selected_{pilot}_complete'] = (pilot, context) in contexts
        result[f'selected_{campaign}_after_2_complete'] = campaign in after_pilot
        for name in (pilot, campaign):
            result[f'selected_{name}_undiagnosed_runs'] = int((name, context) in undiagnosed)
    return result


def main(argv, stream):
    try:
        require(not argv, 'expected stdin only')
        result = review(stream)
    except ValueError as exc:
        print(f'Campaign review refused: {exc}', file=sys.stderr)
        return 1
    except OSError:
        print('Cannot read campaign ledger.', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))

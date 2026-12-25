"""Offline comparison of installer account and empty lab baseline requirements.

Read one sanitized JSON observation on stdin (64 KiB maximum). See the adjacent
tests for the schema. No host probes, commands, account changes or apply mode.
A zero exit covers only the observed baseline subset. The caller must separately
validate host identity, evidence provenance, storage, issuer and current holds.
For lab02 use --require-v2 with teardown-baseline stdout and exit status.
For offline format 4 default-mount fixtures use --require-v3 APPROVAL SHA256.
Only the approved target and mount are checked from the approval here.
Use default-mount-markers for the v3 marker portion of a host observation.
The default also accepts historical v1 flags without checking marker counts.

Use only results of completed probes. For paths, absent means lstat returned
ENOENT. protected_data_reports_runs means root:root 0700 DATA, reports and
runs with root:root non-writable-by-others directory ancestors. Check full NSS
records match by name and number before sanitizing them for this input.
verification is the output of teardown-verify for that exact receipt, or null
if unavailable. Any retained marker still blocks the baseline, even with
a verified report. The output-only retained_review records the limits of
this check. Neither marker counts nor a receipt prove installation ownership
or separate two-administrator approval. Never supply secrets.

matches_preprovisioned covers account shape only. T3 retains this account and
the installer verifies it. The fresh lab harness requires absence and creates
its own account. Prior archive anchors block subsequent teardown planning.
Preserve all evidence and use a separately verified clean baseline.
"""
import json
import sys
from pathlib import Path


LIMIT = 64 << 10
# internal/nodeteardown scans three fixed system roots and DATA independently.
MAX_LISTING = 65536
DATA = '/var/lib/agents-cloud'
PRODUCTS = ('shapebox', 'agents-cloud')
UNITS = {f'{product}-{role}.service' for product in PRODUCTS for role in ('node', 'helper', 'network')}
DATA_NAMES = ('service-agent', 'service-install', 'node-agent', 'install-journal', 'service-network')
SHARED_PATHS = set()
for product in PRODUCTS:
    SHARED_PATHS.update(prefix + product + suffix for prefix, suffix in (
        ('/opt/', '-services'), ('/etc/', '-services'), ('/opt/', '-node'),
        ('/etc/', '-node'), ('/var/lib/', '-node'), ('/run/', '-helper')))
for unit in UNITS:
    SHARED_PATHS.update(('/etc/systemd/system/' + unit, '/etc/systemd/system/' + unit + '.d',
                         '/etc/systemd/system/multi-user.target.wants/' + unit,
                         '/sys/fs/cgroup/system.slice/' + unit))

PATHS = SHARED_PATHS | {DATA + '/' + name for name in DATA_NAMES}
DEFAULT_DATA = '/var/lib/shapebox'
DEFAULT_NAMES = DATA_NAMES + ('service-upgrade', 'workspace', 'recovery-registry', 'release-n-runtime')
DEFAULT_PATHS = SHARED_PATHS | {DATA} | {DEFAULT_DATA + '/' + name for name in DEFAULT_NAMES}

# Sanitized projections of independent name and numeric lookups. A null result
# means authoritative absence, never an unavailable NSS source or lookup error.
USER = dict(name='shapebox', uid=61002, gid=61002, home='/nonexistent', shell='/usr/sbin/nologin')
GROUP = dict(name='shapebox', gid=61002, members=[])
LOOKUPS = {'shapebox_user', 'shapebox_group', 'uid_61002', 'gid_61002',
           'legacy_user', 'legacy_group'}


def require(ok):
    if not ok:
        raise ValueError('incomplete or invalid observation')


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def keys(value, expected):
    require(type(value) is dict and value.keys() == expected)


def account(observed):
    keys(observed, LOOKUPS | {'initgroups', 'home_absent', 'numeric_records_match'})
    if observed['home_absent'] is not True:
        return 'refuse'
    if all(observed[k] is None for k in LOOKUPS):
        require(observed['initgroups'] is None and observed['numeric_records_match'] is None)
        return 'absent'
    if observed['legacy_user'] is not None or observed['legacy_group'] is not None:
        return 'refuse'
    # The lab account review additionally requires an empty explicit member list.
    for field, expected in (('shapebox_user', USER), ('uid_61002', USER),
                            ('shapebox_group', GROUP), ('gid_61002', GROUP)):
        row = observed[field]
        if row != expected or any(type(row[k]) is not type(expected[k]) for k in expected):
            return 'refuse'
    groups = observed['initgroups']
    if observed['numeric_records_match'] is not True or type(groups) is not list or not groups or \
            any(type(g) is not int or g != 61002 for g in groups):
        return 'refuse'
    return 'matches_preprovisioned'


def marker_flags(prior, version):
    if version == 1:
        keys(prior, {'archive_anchor_present', 'journal_present', 'verification'})
        for field in ('archive_anchor_present', 'journal_present'):
            require(type(prior[field]) is bool)
        return prior['archive_anchor_present'], prior['journal_present']

    keys(prior, {'marker_rc', 'markers', 'verification'})
    markers = prior['markers'] if version == 2 else prior['markers']['counts']
    keys(markers, {'system_anchors', 'data_anchors', 'teardown_journal_present'})
    system = markers['system_anchors']
    data = markers['data_anchors']
    journal = markers['teardown_journal_present']
    require(type(journal) is bool)
    # The required DATA mount point occupies one non-anchor slot under /var/lib.
    require(type(system) is int and 0 <= system < 3 * MAX_LISTING)
    # The journal also consumes one entry from DATA's directory listing.
    require(type(data) is int and 0 <= data <= MAX_LISTING - int(journal))
    anchors = system > 0 or data > 0
    require(type(prior['marker_rc']) is int and prior['marker_rc'] == int(anchors or journal))
    return anchors, journal


def default_mount(o, approval_path, approval_pin):
    # Load format 4 only for v3. Historical checks can still run standalone.
    lab = str(Path(__file__).resolve().parent)
    if not sys.path or sys.path[0] != lab:
        sys.path.insert(0, lab)
    import release_n_lab02_install_v4 as v4
    try:
        require(v4.build.SHA_RE.fullmatch(approval_pin))
        approval = v4.document(approval_path, approval_pin)
        require(type(approval) is dict and approval.get('data_dir', v4.DATA) == v4.DATA)
        target = approval.get('target')
        v4.check_target(target)
        storage, prior = o['storage'], o['teardown']
        keys(storage, {'free_bytes', 'protected_data_reports_runs', 'data_dir', 'target'})
        keys(prior, {'marker_rc', 'markers', 'verification'})
        observation = prior['markers']
        keys(observation, {'version', 'data_dir', 'target', 'legacy_root_absent', 'counts'})
        require(type(observation['version']) is int and observation['version'] == 3)
        for record in (observation, storage):
            v4.check_target(record['target'])
            require(record['data_dir'] == v4.DATA and record['target'] == target)
        # A legacy tree, even an empty directory or dangling symlink, requires
        # review. Never look through it to salvage a fresh default-root result.
        require(observation['legacy_root_absent'] is True)
    except v4.Refused as exc:
        raise ValueError('invalid target evidence') from exc

    require(DEFAULT_DATA == v4.DATA)
    return DEFAULT_PATHS


def assess(raw, *, require_v2=False, default_approval=None):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    o = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    keys(o, {'version', 'account', 'paths', 'units', 'storage', 'teardown'})
    require(type(o['version']) is int)
    if default_approval is not None:
        require(not require_v2 and o['version'] == 3)
        paths = default_mount(o, *default_approval)
    else:
        require(o['version'] in (1, 2) and (not require_v2 or o['version'] == 2))
        keys(o['storage'], {'free_bytes', 'protected_data_reports_runs'})
        paths = PATHS
    identity = account(o['account'])
    keys(o['paths'], paths)
    keys(o['units'], UNITS)
    # lstat must find no entry, including dangling links. Never treat a missing
    # observation as an absent path, or a stopped service as an absent unit.
    blocked = sorted(p for p, status in o['paths'].items() if status != 'absent')
    for name, state in o['units'].items():
        keys(state, {'load_state', 'active_state', 'main_pid', 'fragment_path', 'drop_ins', 'unit_file_state'})
        if (state['load_state'] != 'not-found' or state['active_state'] != 'inactive'
                or type(state['main_pid']) is not int or state['main_pid'] != 0
                or state['fragment_path'] != '' or state['drop_ins'] != [] or state['unit_file_state'] != ''):
            blocked.append(name)

    storage = o['storage']
    require(type(storage['free_bytes']) is int and 0 <= storage['free_bytes'] < 2**64)
    if storage['protected_data_reports_runs'] is not True or storage['free_bytes'] < (64 << 30):
        blocked.append('storage')

    prior = o['teardown']
    anchors, journal = marker_flags(prior, o['version'])
    report = prior['verification']
    if anchors or journal or report is not None:
        # A previous archive can be perfectly verified while preventing future
        # teardown. Never authorize moving anchors or removing the old account.
        if not (anchors and journal):
            blocked.append('incomplete_teardown_evidence')
        if report is None:
            blocked.append('missing_verification')
        else:
            keys(report, {'status', 'checked', 'problems'})
            if (report['status'] != 'verified' or type(report['checked']) is not int
                    or report['checked'] <= 0 or report['problems'] != []):
                blocked.append('failed_verification')
        blocked.append('previous_teardown_requires_review')
    if identity != 'absent':
        blocked.append('dedicated_account')
    scope = 'offline-default-mount-baseline-v3' if o['version'] == 3 else 'offline-baseline-subset'
    result = {'scope': scope, 'applicable': False, 'account': identity,
              'blockers': sorted(blocked)}
    if 'previous_teardown_requires_review' in blocked:
        # Never infer the number of installations from matching names or
        # report the status of approvals outside this observation.
        result['retained_review'] = {
            'installation_attribution': 'not_verified',
            'two_admin_approval_per_installation': 'not_verified',
            'archive_changes_authorized': False,
        }
    return result


def main():
    try:
        args = sys.argv[1:]
        approval = None
        if len(args) == 3 and args[0] == '--require-v3':
            approval = Path(args[1]), args[2]
        else:
            require(args in ([], ['--require-v2']))
        result = assess(sys.stdin.buffer.read(LIMIT + 1), require_v2=args == ['--require-v2'],
                        default_approval=approval)
    except (OSError, ValueError, RecursionError):
        print('invalid baseline observation', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 2 if result['blockers'] else 0


if __name__ == '__main__':
    sys.exit(main())

"""Review a retained stdio-v1 persistent workflow result offline. No installed credit."""
import hashlib
import json
import re
import sys

LIMIT = 1024 * 1024
ID = re.compile('[0-9a-f]{32}')
SHA = re.compile('[0-9a-f]{64}')
BOOT = re.compile('[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')
INSTALLED = 'install ok installed'
PHASES = {'initial', 'reconnected', 'cold'}
LIVE_CHECKS = set("""
desktop_rendered control_input viewer_rendered viewer_input_refused renewed_over_40_seconds
firefox_launched console_clean disconnect_closed revocation_closed terminal_authenticated
file_upload_download_hash cross_project_attach_denied cross_project_ticket_denied
cross_project_terminal_ticket_denied cross_project_terminal_attach_denied package_version_visible
data_marker_visible
""".split())


def require(ok):
    if not ok:
        raise ValueError('inconsistent persistence evidence')


def check_install(job, run, package, version):
    require(job['package'] == package and job['requested_version'] == version)
    require(re.fullmatch('[a-z0-9][a-z0-9+.-]{0,127}', package))
    require(re.fullmatch('[A-Za-z0-9.+:~_-]{1,128}', version))
    initial = job['initial']
    require(initial == dict(status='absent', version='') or
            re.fullmatch('[a-z]+ ok (not-installed|config-files)', initial['status']))
    require(job['final'] == dict(status=INSTALLED, version=version))
    require(job['job_id'] == 'agents-cloud-workflow-install-' + run + '.service')
    require(job['job_dir'] == '/var/lib/agents-cloud-workflow/' + run)
    require(type(job['exit_code']) is int and job['exit_code'] == 0 and job['result'] == 'success')
    require(ID.fullmatch(job['invocation_id']))
    state = job['last_state']
    for key, value in dict(Id=job['job_id'], InvocationID=job['invocation_id'], LoadState='loaded',
                           ActiveState='active', SubState='exited', Result='success',
                           ExecMainCode='1', ExecMainStatus='0').items():
        require(state[key] == value)
    for key, limit in (('bound_seconds', 600), ('guest_runtime_max_seconds', 660), ('poll_interval_seconds', 5)):
        require(type(job[key]) is int and job[key] == limit)
    start, elapsed = job['start_seconds'], job['elapsed_seconds']
    require(type(start) in (int, float) and type(elapsed) in (int, float))
    require(0 <= start <= elapsed < job['bound_seconds'])
    require(type(job['polls']) is int and 1 <= job['polls'] <= 150)
    require(job['states'].keys() <= {
        'active/exited', 'activating/start', 'active/running', 'deactivating/stop-sigterm',
        'deactivating/stop-sigkill', 'deactivating/stop-post', 'deactivating/final-sigterm',
        'deactivating/final-sigkill',
    })
    require(all(type(n) is int and n > 0 for n in job['states'].values()))
    require(job['states']['active/exited'] == 1 and sum(job['states'].values()) == job['polls'])


def check_lifecycle(data, project, machine):
    first = data['first_generation']
    require(type(first) is int and first > 0)
    life = data['lifecycle']
    require(set(life) == {'create', 'stop', 'start', 'delete'})
    operations = {row['operation_id'] for row in life.values()}
    require(len(operations) == 4 and all(ID.fullmatch(op) for op in operations))
    for action, launch, generation, state in (
            ('create', 'create', first, 'running'), ('stop', 'create', first, 'stopped'),
            ('start', 'start', first + 1, 'running'), ('delete', 'start', first + 1, 'deleted')):
        row = life[action]
        require(type(row['generation']) is int and row['generation'] == generation)
        require(row['current_operation_id'] == life[launch]['operation_id'] and row['observed_state'] == state)

    browser = data['browser']
    expected = {
        'initial': LIVE_CHECKS | {'reconnected_stream_active'},
        'cold_restart': LIVE_CHECKS | {'lifecycle_stream_closed', 'stale_generation_refused'},
        'deleted': {'lifecycle_stream_closed', 'deleted_machine_attach_denied', 'executor_owned_sessions_closed'},
    }
    require(browser.keys() == expected.keys())
    receipts = set()
    for phase, checks in expected.items():
        row = browser[phase]
        require(row.keys() == {'project_id', 'machine_id', 'generation', 'phase', 'receipt_id', 'checks'})
        require(ID.fullmatch(row['receipt_id']) and row['receipt_id'] not in receipts)
        receipts.add(row['receipt_id'])
        require(row['project_id'] == project and row['machine_id'] == machine and row['phase'] == phase)
        require(type(row['generation']) is int and row['generation'] == (first if phase == 'initial' else first + 1))
        require(set(row['checks']) == checks and all(v is True for v in row['checks'].values()))


def review(raw, pin, runner, vmctl, executor, project, template, machine, package, version):
    require(0 < len(raw) <= LIMIT and hashlib.sha256(raw).hexdigest() == pin)
    data = json.loads(raw.decode('utf-8'))
    # Match persistent_user_workflow.save, including its whitespace. Duplicate keys cannot round-trip.
    require(raw == (json.dumps(data, indent=2, allow_nan=False) + '\n').encode())
    require(type(data['version']) is int and data['version'] == 1 and data['stage'] == 'complete')
    require(not {'failure_type', 'failure_reason', 'machine_may_remain', 'evidence_retained'} & data.keys())
    for key in ('completed', 'cleanup_completed', 'installation_retained', 'runtime_acceptance',
                'machine_deletion_observed', 'installation_session_verified_after_cleanup',
                'browser_live_before_stop', 'browser_live_before_delete'):
        require(data[key] is True)
    require(data['cleanup_scope'] == 'normal API deletion of exact created machine; no independent host-resource audit')
    for key, value in [('runner_sha256', runner), ('vmctl_sha256', vmctl), ('browser_executor_sha256', executor)]:
        require(SHA.fullmatch(value) and data[key] == value)
    for key, value in [('project_id', project), ('template_id', template), ('machine_id', machine)]:
        require(ID.fullmatch(value) and data[key] == value)
    run = data['run_id']
    require(ID.fullmatch(run) and data['create_request'] == run + '-create')
    require(data['data_path'] == '/data/workflow-' + run and SHA.fullmatch(data['file_sha256']))
    check_install(data['package_install'], run, package, version)
    check_lifecycle(data, project, machine)

    boots = data['guest_boot_ids']
    require(boots.keys() == PHASES and all(BOOT.fullmatch(v) for v in boots.values()))
    require(boots['initial'] == boots['reconnected'] != boots['cold'])
    require(data['persistence'].keys() == PHASES)
    name = 'workflow-' + run
    paths = {'/data', '/data/workspace', '/data/.agents-cloud-file-stream',
             '/data/' + name, '/data/workspace/' + name}
    for row in data['persistence'].values():
        devices = row['guest_devices']
        require(devices.keys() == paths | {'/', '/dev/vda', '/dev/vdb'})
        require(all(type(v) is int and 0 < v < 2**64 for v in devices.values()))
        require(devices['/'] == devices['/dev/vda'] != devices['/dev/vdb'])
        require(all(devices[path] == devices['/dev/vdb'] for path in paths))
        require(row['marker_verified'] is True and row['file_sha256'] == data['file_sha256'])
        require(row['package_status'] == INSTALLED and row['package_version'] == version)

    require(data['persistence']['initial']['guest_devices'] == data['persistence']['reconnected']['guest_devices'])
    check_steps(data['steps'], data['package_install']['polls'])


def check_steps(steps, polls):
    require(isinstance(steps, list))
    index = 0

    def take(action, role='operator', denied=False):
        nonlocal index
        require(index < len(steps))
        row = steps[index]
        require(row['action'] == action and row['role'] == role)
        code = row['exit_code']
        require(type(code) is int and (code != 0 if denied else code == 0))
        index += 1

    def lifecycle(action):
        take(action)
        for poll in ('operation', 'machines'):
            take(poll)
            while index < len(steps) and steps[index]['action'] == poll:
                take(poll)

    for role in ('operator', 'viewer', 'foreign'):
        take('session', role)
        take('projects', role)
    take('templates')
    take('machines')
    lifecycle('create')
    # Absent, start, unit polls, evidence, installed and marker write.
    for _ in range(5 + polls):
        take('exec')
    for phase in ('initial', 'reconnected', 'cold'):
        if phase == 'cold':
            lifecycle('stop')
            lifecycle('start')
        for _ in range(3):  # boot, package and marker
            take('exec')
        if phase == 'initial':
            take('file-upload')
        take('exec')  # guest storage placement
        take('file-download')
        if phase == 'initial':
            take('machines', 'foreign', denied=True)
    lifecycle('delete')
    take('session')
    require(index == len(steps))


if __name__ == '__main__':
    try:
        review(sys.stdin.buffer.read(LIMIT + 1), *sys.argv[1:])
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OSError):
        sys.exit('Persistence review refused')
    print('Persistence receipt consistent. Installed acceptance remains separate.')

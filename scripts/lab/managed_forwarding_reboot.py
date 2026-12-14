"""Opt-in isolated-VM forwarding acceptance across a root-orchestrated reboot.
Private checkpoints are credentials, never public reports. No production API.
"""
from lab_identity import require_lab
import base64
import copy
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

DATA = Path('/var/lib/agents-cloud')
CONFIG = Path('/etc/shapebox-services')
UNIT_ROOT = Path('/etc/systemd/system')
UNITS = ['shapebox-node.service', 'shapebox-helper.service', 'shapebox-network.service']
STATE = DATA / 'service-agent/identity.json'


def require(value, message):
    if not value:
        raise RuntimeError(message)


def oneshot_node_unit(unit, command):
    """Lab oneshot copy of the node unit that runs `command` once instead of `run`.

    The node unit counts exit 77 (revoked `run`) as success and never restarts on
    it (#472). A oneshot copy must not inherit that: systemd would report a
    command that exits 77 as `Finished`/`Result=success` and, after garbage
    collection, `ExecMainStatus=0`. The product already exits 1 for every
    command but `run`; dropping both lines is the second guard."""
    kept = [line for line in unit.split('\n')
            if not line.lstrip().startswith(('SuccessExitStatus=', 'RestartPreventExitStatus='))]
    converted = '\n'.join(kept).replace('Type=simple', 'Type=oneshot').replace(
        ' run --ensure-enrolled ', ' ' + command + ' ').replace('Restart=on-failure', 'Restart=no')
    require(' ' + command + ' ' in converted and 'Type=oneshot' in converted and 'Restart=no' in converted,
        'Oneshot node unit conversion failed')
    return converted


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def boot():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


class ForwardingRecoveryFailure(RuntimeError):
    """Only fixed categories and the process status may enter lab reports."""

    def __init__(self, reason, returncode=None):
        self.reason = reason
        self.returncode = returncode
        status = '' if returncode is None else f' (exit {returncode})'
        super().__init__('Forwarding cleanup failed at node network-recover: ' + reason + status)


def run(*args, check=True):
    command = [str(a) for a in args]
    recovery = check and Path(command[0]).name == 'shapebox' and command[1:3] == ['node', 'network-recover']
    try:
        result = subprocess.run(command, capture_output=True, timeout=150)
    except subprocess.TimeoutExpired:
        if recovery:
            raise ForwardingRecoveryFailure('timeout') from None
        raise
    except OSError:
        if recovery:
            raise ForwardingRecoveryFailure('launch_failed') from None
        raise
    if recovery and result.returncode:
        # Never pass through stderr, config paths, addresses or command arguments.
        reasons = {
            b'stop managed services before forwarding recovery': 'services_active',
            b'split service installation requires explicit recovery': 'explicit_recovery_required',
            b'fixed installed network config required': 'configuration_refused',
            b'root required': 'root_required',
            b'context deadline exceeded': 'deadline_exceeded',
        }
        reason = 'signal' if result.returncode < 0 else reasons.get(result.stderr.strip(), 'unclassified')
        raise ForwardingRecoveryFailure(reason, result.returncode)
    require(not check or result.returncode == 0, 'Scoped reboot fixture command failed: ' + Path(args[0]).name)
    return result


def private(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2).encode() + b'\n'
    with open(path, 'xb') as stream:
        os.chmod(path, 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def observe(template):
    """Use only the production plan/journal's bounded, validated key inventory."""
    require(boot() == template['boot_id'] and os.readlink('/proc/self/ns/net') == template['namespace'] and
            Path('/proc/sys/kernel/osrelease').read_text().strip() == template['kernel'], 'Forwarding fixture generation changed')
    folders = sorted(p.name for p in Path('/proc/sys/net/ipv4/conf').iterdir())
    require(folders == sorted(['all', 'default'] + list(template['interfaces'])), 'Forwarding interface inventory changed')
    require(0 < len(template['values']) <= 9000 and len(folders) <= 258, 'Forwarding observation exceeds bound')
    for name, index in template['interfaces'].items():
        require(re.fullmatch(r'[a-zA-Z0-9_.:-]{1,15}', name) and int(Path('/sys/class/net', name, 'ifindex').read_text()) == index,
                'Forwarding interface identity changed')
    for name in folders:
        expected = {key.split('/')[1] for key in template['values'] if key.startswith(name + '/')}
        require({p.name for p in Path('/proc/sys/net/ipv4/conf', name).iterdir()} == expected, 'IPv4 key inventory changed')
    current = copy.deepcopy(template)
    for key in template['values']:
        require(key == 'ip_forward' or re.fullmatch(r'[a-zA-Z0-9_.:-]{1,15}/[a-z0-9_]+', key), 'Unsafe forwarding key')
        path = Path('/proc/sys/net/ipv4') / ('ip_forward' if key == 'ip_forward' else 'conf/' + key)
        current['values'][key] = int(path.read_text())
    return current


def transition(before, enabled):
    """Fresh same-boot fixture transition; never replays old-boot interfaces."""
    require(enabled in (0, 1) and observe(before) == before, 'Forwarding fixture baseline drift')
    expected = copy.deepcopy(before)
    def write(key, value):
        nonlocal expected
        require(observe(expected) == expected, 'Forwarding fixture changed before write')
        if expected['values'][key] == value:
            return
        after = copy.deepcopy(expected)
        after['values'][key] = value
        if key == 'ip_forward':
            for candidate in after['values']:
                if candidate.endswith('/forwarding'):
                    after['values'][candidate] = value
            after['values']['all/accept_redirects'] = 1 - value
        require(key in ('ip_forward', 'all/accept_redirects'), 'Fixture write outside bounded transition')
        path = Path('/proc/sys/net/ipv4') / ('ip_forward' if key == 'ip_forward' else 'conf/' + key)
        path.write_text(str(value))
        require(observe(after) == after, 'Unexpected kernel forwarding side effect; retain fixture')
        expected = after
    write('ip_forward', enabled)
    write('all/accept_redirects', before['values']['all/accept_redirects'])
    return expected


def establish_zero(ctx):
    require(not (DATA / 'service-network').exists() and not (DATA / 'service-network').is_symlink() and
            not (UNIT_ROOT / UNITS[2]).exists() and not (UNIT_ROOT / UNITS[2]).is_symlink(),
            'Existing forwarding ownership must not be adopted')
    work, binary = ctx['work'], ctx['BIN'] / 'shapebox'
    baseline_plan = work / 'forwarding-baseline-plan.json'
    run(binary, 'node', 'service-plan', '--config', work / 'installer.json', '--output', baseline_plan)
    before = json.loads(baseline_plan.read_text())['forwarding']['before']
    require(before['values']['ip_forward'] == 1 and all(v == 1 for k, v in before['values'].items() if k.endswith('/forwarding')),
            'Fixture requires original uniformly enabled forwarding')
    private(work / 'forwarding-fixture-original.json', before)
    zero = transition(before, 0)
    private(work / 'forwarding-fixture-zero.json', zero)
    return before


def require_account():
    import pwd, grp
    user = pwd.getpwnam('shapebox')
    group = grp.getgrnam('shapebox')
    require((user.pw_uid, user.pw_gid, user.pw_dir, user.pw_shell) ==
            (61002, 61002, '/nonexistent', '/usr/sbin/nologin') and
            pwd.getpwuid(61002) == user and grp.getgrgid(61002) == group and group.gr_gid == 61002 and
            not group.gr_mem and set(os.getgrouplist('shapebox', 61002)) == {61002},
            'Service account or group changed')


def protected(path, mode, *, directory=False, owner=0):
    info = path.lstat()
    kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    require(kind and info.st_uid == info.st_gid == owner and stat.S_IMODE(info.st_mode) == mode
            and path.resolve(strict=True) == path, 'Unsafe forwarding fixture path: '+str(path))
    return info


def installed_files():
    files = {}
    for unit in UNITS:
        path = UNIT_ROOT / unit
        protected(path, 0o644)
        files[str(path)] = digest(path)
    protected(CONFIG, 0o700, directory=True)
    for path in CONFIG.iterdir():
        protected(path, 0o600)
        files[str(path)] = digest(path)
    return files


def require_loaded_units(plan):
    for name, content in zip(UNITS, (plan['node_unit'], plan['helper_unit'], plan['forwarding']['unit'])):
        path = UNIT_ROOT / name
        require(path.read_text() == content, 'Unit differs from the original installer plan')
        state = run('systemctl','show',name,'--all','--property=FragmentPath,DropInPaths,NeedDaemonReload')
        require(set(state.stdout.decode().splitlines()) ==
                {'FragmentPath='+str(path), 'DropInPaths=', 'NeedDaemonReload=no'},
                'Loaded service differs from the owned unit')


def installed_roots(ident, runtime):
    """Pin each removal target's inode. Device numbers can change across reboot."""
    require(runtime == DATA/'runs'/('managed-'+ident), 'Unexpected runtime cleanup path')
    roots = [Path('/opt/shapebox-services'), CONFIG, DATA/'service-agent', DATA/'service-install',
             DATA/'service-network', Path('/var/lib/shapebox-node'), runtime]
    return {str(path): protected(path, 0o755 if path == roots[0] else 0o700, directory=True,
                                  owner=61002 if path == DATA/'service-agent' else 0).st_ino
            for path in roots}


def verify_installation(cp):
    require_account()
    roots = installed_roots(cp['id'], Path(cp['runtime_root']))
    require(roots == cp['installed_roots'] and installed_files() == cp['installed_files'],
            'Installed ownership/configuration changed')
    require(cp['runtime_profile']['workspace'] == str(Path(cp['runtime_root'])/'runtime') and
            cp['runtime_profile']['cgroup_root'] == '/sys/fs/cgroup/system.slice/shapebox-helper.service',
            'Unexpected runtime profile')
    require_loaded_units(cp['plan'])
    return [Path(path) for path in roots]


def resume_database(work, schema):
    cfg = json.loads((work/'server.json').read_text())
    require(cfg['database_url_file'] == str(work/'database.url'), 'Unexpected private DSN path')
    dsn = urllib.parse.urlsplit((work/'database.url').read_text().strip())
    query = urllib.parse.parse_qs(dsn.query, keep_blank_values=True, strict_parsing=True)
    require(dsn.scheme in ('postgres', 'postgresql') and dsn.hostname in ('127.0.0.1', 'localhost')
            and dsn.port in (None, 5432) and dsn.path == '/agents_cloud_test' and not dsn.fragment
            and query in ({'search_path':[schema]}, {'search_path':[schema], 'sslmode':['disable']}),
            'Unowned database configuration')
    from service_split_smoke import TEST_DATABASE_ENV
    env = {k:v for k,v in os.environ.items() if not k.startswith('PG') and k != TEST_DATABASE_ENV}
    pg = dict(env, PGHOST=dsn.hostname, PGPORT='5432', PGUSER=urllib.parse.unquote(dsn.username or ''),
              PGPASSWORD=urllib.parse.unquote(dsn.password or ''), PGDATABASE='agents_cloud_test', PGCONNECT_TIMEOUT='5')
    if 'sslmode' in query:
        pg['PGSSLMODE'] = 'disable'
    return env, pg


def prepare_checkpoint(ctx):
    work, report = ctx['work'], ctx['report']
    require_account()
    roots = installed_roots(ctx['ident'], ctx['runtime_fixture'].root)
    installed_files()
    require_loaded_units(ctx['plan'])
    run('systemctl', 'stop', UNITS[0])
    ctx['stop']()
    identity = json.loads(STATE.read_text())
    require(identity.get('qualification', {}).get('accepted'), 'Pre-reboot qualification absent')
    journals = DATA / 'service-network' / boot()
    intent = json.loads((journals / 'intent.json').read_text())
    complete = json.loads((journals / 'complete.json').read_text())
    require(intent['before']['values']['ip_forward'] == 0 and complete['after']['values']['ip_forward'] == 1,
            'Managed install did not prove 0 to 1')
    require(observe(complete['after']) == complete['after'], 'Managed transition changed unowned settings')
    for name in UNITS[:2]:
        require(run('systemctl', 'is-enabled', name).stdout.strip() == b'enabled', 'Boot activation not enabled')
    node_config = CONFIG / 'node.json'
    value = json.loads(node_config.read_text())
    value['lifecycle_reconciliation'] = True
    node_config.write_text(json.dumps(value)); node_config.chmod(0o600)
    checkpoint = {
        'version': 1, 'phase': 'awaiting_reboot', 'id': ctx['ident'], 'work': str(work), 'report': str(report),
        'schema': ctx['schema'], 'origin': ctx['origin'], 'boot_id': boot(), 'plan': ctx['plan'],
        'installed_roots': roots, 'browser_password': ctx['browser_password'], 'identity': identity, 'installed_files': installed_files(),
        'runtime_profile': ctx['runtime_fixture'].profile, 'runtime_root': str(ctx['runtime_fixture'].root),
        'network_before': ctx['runtime_fixture'].network_before,
        'source_hashes': {name: digest(Path(__file__).parent / name) for name in
                          ['managed_forwarding_reboot.py', 'managed_smoke.py', 'service_split_smoke.py']},
        'binary_hashes': ctx['result']['binary_sha256'],
        'old_journal_hashes': {p.name: digest(p) for p in journals.iterdir()},
        'private_file_hashes': {str(p): digest(p) for p in work.rglob('*') if p.is_file()},
        'original_forwarding': ctx['forwarding_original'],
    }
    path = work / 'forwarding-checkpoint.json'
    private(path, checkpoint)
    ctx['result'].update(phase='awaiting_reboot', passed=False, cleanup_deferred=True,
                         checkpoint_sha256=digest(path), first_boot_forwarding={'boot_id': boot(), 'transition': '0_to_1'})
    (report / 'result.json').write_text(json.dumps(ctx['result'], indent=2) + '\n')
    print(json.dumps({'id': ctx['ident'], 'phase': 'awaiting_reboot', 'checkpoint': str(path),
                      'checkpoint_sha256': digest(path), 'passed': False}), flush=True)


def stop_owned_services(ctx):
    """Clear only failed state of exact owned, stopped services, never a PID."""
    owned=[]
    for unit,key in zip(UNITS[:2],('node_unit','helper_unit')):
        path=UNIT_ROOT/unit
        if not path.exists() and not path.is_symlink():
            state=run('systemctl','show',unit,'--property=LoadState','--value',check=False)
            require(state.stdout.strip()==b'not-found','Missing owned unit is still loaded')
            continue
        info=path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022 and path.read_text()==ctx['plan'][key],'Managed unit changed before forwarding cleanup')
        owned.append(unit)
    for unit in owned:
        run('systemctl','stop',unit)
        def observe_service():
            output=run('systemctl','show',unit,'--property=MainPID','--property=ActiveState').stdout.decode('ascii')
            fields=dict(line.split('=',1) for line in output.splitlines() if '=' in line)
            require(set(fields)=={'MainPID','ActiveState'} and fields['MainPID']=='0','Managed service still has a process')
            return fields['ActiveState']
        state=observe_service()
        require(state in ('inactive','failed'),'Managed service has not stopped')
        if state=='failed':
            run('systemctl','reset-failed',unit)
            require(observe_service()=='inactive','Managed failed state did not clear')


def before_cleanup(ctx):
    """Prepare-phase failure cleanup; original same-boot state only."""
    work = ctx['work']
    if not (work / 'forwarding-fixture-original.json').exists():
        return
    original = json.loads((work / 'forwarding-fixture-original.json').read_text())
    stop_owned_services(ctx)
    if (CONFIG / 'network.json').exists():
        run(ctx['BIN'] / 'shapebox', 'node', 'network-recover', '--config', CONFIG / 'network.json')
    now = observe(original)
    restored = transition(now, original['values']['ip_forward'])
    require(restored == original, 'Initial forwarding baseline not restored')
    for unit in UNITS[:2]:
        run('systemctl', 'disable', unit, check=False)
    if (UNIT_ROOT / UNITS[2]).exists():
        require((UNIT_ROOT / UNITS[2]).read_text() == ctx['plan']['forwarding']['unit'], 'Network unit changed')
        run('systemctl', 'stop', UNITS[2], check=False)
        (UNIT_ROOT / UNITS[2]).unlink()
    if (DATA / 'service-network').exists():
        shutil.copytree(DATA / 'service-network', ctx['report'] / 'forwarding-journals')
        shutil.rmtree(DATA / 'service-network')


def resume(path, binary_directory):
    require_lab()
    path = Path(path).absolute()
    require(path.name == 'forwarding-checkpoint.json' and path.parent.parent == Path('/opt/agents-cloud-lab') and
            re.fullmatch(r'service-split-[a-f0-9]{12}', path.parent.name), 'Unexpected checkpoint path')
    protected(path.parent, 0o700, directory=True)
    protected(path, 0o600)
    require(path.stat().st_size <= 4 * 1024 * 1024, 'Checkpoint exceeds bound')
    cp = json.loads(path.read_text())
    require(cp['version'] == 1 and cp['phase'] == 'awaiting_reboot' and cp['boot_id'] != boot() and
            cp['work'] == str(path.parent) and cp['id'] == path.parent.name, 'Invalid reboot checkpoint')
    work, report, binaries = path.parent, Path(cp['report']), Path(binary_directory)
    require(report == DATA / 'reports' / cp['id'] and report.is_dir() and not report.is_symlink(), 'Unexpected report path')
    require(re.fullmatch(r'node_smoke_[a-f0-9]{12}', cp['schema']), 'Invalid owned schema')
    protected(report, 0o700, directory=True)
    require(set(cp['binary_hashes']) == {'control-plane','node-agent','shapebox'}, 'Wrong service binaries')
    require(set(cp['source_hashes']) == {'managed_forwarding_reboot.py','managed_smoke.py','service_split_smoke.py'},
            'Incomplete harness source pins')
    for name, sha in cp['source_hashes'].items():
        require(digest(Path(__file__).parent / name) == sha, 'Harness changed across reboot')
    for name, sha in cp['binary_hashes'].items():
        require(digest(binaries / name) == sha, 'Binary changed across reboot')
    verify_installation(cp)
    for filename, sha in cp['private_file_hashes'].items():
        item = Path(filename)
        require(item.is_relative_to(work) and item.resolve(strict=True) == item and item.is_file()
                and item.stat().st_uid == 0 and digest(item) == sha, 'Retained private input changed')
    env, pg = resume_database(work, cp['schema'])
    private(work / 'resume-intent.json', {'version': 1, 'boot_id': boot(), 'checkpoint_sha256': digest(path)})
    result = {'id': cp['id'], 'passed': False, 'cleanup_verified': False, 'phase': 'resuming',
              'checkpoint_sha256': digest(path), 'previous_boot_id': cp['boot_id'], 'boot_id': boot()}
    process = None
    log = None
    guest = None
    cleanup_safe = False
    try:
        for unit in UNITS[:2]:
            require(run('systemctl', 'is-enabled', unit).stdout.strip() == b'enabled', 'Installed boot activation missing')
        require(run('systemctl', 'is-enabled', UNITS[2]).stdout.strip() == b'static', 'Network unit should be dependency-activated')
        state = run('systemctl', 'show', UNITS[2], '--property=ActiveState,SubState').stdout.decode()
        require('ActiveState=active' in state and 'SubState=exited' in state, 'Network unit did not prepare automatically')
        require(run('systemctl', 'is-active', UNITS[1]).stdout.strip() == b'active', 'Helper did not activate automatically')
        old_dir = DATA / 'service-network' / cp['boot_id']
        require({p.name: digest(p) for p in old_dir.iterdir()} == cp['old_journal_hashes'], 'Previous boot journal changed')
        journal = DATA / 'service-network' / boot()
        intent = json.loads((journal / 'intent.json').read_text())
        complete = json.loads((journal / 'complete.json').read_text())
        require(intent['config_sha256'] == complete['config_sha256'] == digest(CONFIG / 'network.json'), 'New boot journal config mismatch')
        fresh = complete['after']
        require(fresh['boot_id'] == boot() and fresh['values']['ip_forward'] == 1 and observe(fresh) == fresh,
                'New boot forwarding preparation incomplete')
        result['automatic_forwarding'] = {'before': intent['before']['values']['ip_forward'], 'after': 1,
                                          'new_boot_journal': True, 'network_unit_static': True}
        journal_before = {p.name: digest(p) for p in journal.iterdir()}
        rejected = run(binaries / 'shapebox', 'node', 'network-recover', '--config', CONFIG / 'network.json', check=False)
        require(rejected.returncode != 0 and observe(fresh) == fresh and
                {p.name: digest(p) for p in journal.iterdir()} == journal_before,
                'Recovery while helper active was not refused without mutations')
        result['recovery_active_service_rejected'] = True
        from managed_smoke import network_state
        network_baseline = network_state()
        current_identity = json.loads(STATE.read_text())
        for key in ['node_id', 'key_pem', 'certificate_pem']:
            require(current_identity[key] == cp['identity'][key], 'Enrollment identity changed across boot')
        run('systemctl', 'stop', UNITS[0])
        context = ssl.create_default_context(cafile=str(work / 'tls.pem'))
        browser = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),
                    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        csrf = ''
        def request(endpoint, body=None):
            headers = {'Origin': cp['origin']}
            if body is not None:
                headers.update({'Content-Type': 'application/json', 'X-CSRF-Token': csrf})
            req = urllib.request.Request(cp['origin'] + endpoint, data=None if body is None else json.dumps(body).encode(), headers=headers)
            try:
                response = browser.open(req, timeout=15)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                raw = response.read(65537)
                require(len(raw) <= 65536, 'CP response exceeds bound')
                return response.status, json.loads(raw) if raw else {}
        log = open(report / 'resume-control-plane.log', 'ab')
        process = subprocess.Popen([str(binaries / 'control-plane'), '--config', str(work / 'server.json')],
                                   stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            require(process.poll() is None, 'Retained control plane failed')
            try:
                if request('/healthz')[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(.2)
        else:
            raise RuntimeError('Retained control plane not healthy')
        code, session = request('/v1/login', {'email': 'node-lab@example.test', 'password': cp['browser_password']})
        require(code == 200, 'Retained browser account login failed')
        csrf = session['csrf']
        node_unit = UNIT_ROOT / UNITS[0]
        original_unit = node_unit.read_text()
        recovery = oneshot_node_unit(original_unit, 'qualification-recover')
        require(recovery != original_unit, 'Qualification recovery unit transformation failed')
        try:
            node_unit.write_text(recovery)
            run('systemctl', 'daemon-reload')
            run('systemctl', 'reset-failed', UNITS[0], check=False)
            run('systemctl', 'start', UNITS[0])
        finally:
            run('systemctl', 'stop', UNITS[0], check=False)
            node_unit.write_text(original_unit)
            run('systemctl', 'daemon-reload')
        require(not json.loads(STATE.read_text()).get('qualification'), 'Old qualification not explicitly retired')
        run('systemctl', 'start', UNITS[0])
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            identity = json.loads(STATE.read_text())
            qualification = identity.get('qualification', {})
            if qualification.get('accepted'):
                code, nodes = request('/v1/nodes')
                if code == 200 and nodes['nodes'][0].get('linux_smoke_current'):
                    break
            time.sleep(.25)
        else:
            raise RuntimeError('Fresh boot qualification not accepted')
        require(qualification['key'] != cp['identity']['qualification']['key'] and
                qualification['generation'] != cp['identity']['qualification']['generation'] and
                qualification['receipt']['host_generation']['boot_id'] == boot() and
                identity['sequence'] > cp['identity']['sequence'], 'Reboot reused stale qualification/sequence')
        result['identity_preserved'] = True
        result['fresh_qualification'] = {'generation': qualification['generation'], 'new_challenge': True}
        code, policy = request('/v1/node-artifact-policies', {'pool': 'lab', 'key': secrets.token_hex(16),
                               'artifacts': qualification['receipt']['host_generation']['artifacts']})
        require(code == 200, 'Artifact policy approval failed')
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            code, inventory = request('/v1/nodes')
            matching = [n for n in inventory.get('nodes', []) if n['id'] == identity['node_id']]
            if code == 200 and len(matching) == 1 and matching[0]['state'] == 'Ready' and matching[0].get('linux_smoke_current'):
                break
            time.sleep(.25)
        else:
            raise RuntimeError('Qualified node did not become Ready after policy approval')
        code, projects = request('/v1/projects')
        require(code == 200 and len(projects['projects']) == 1, 'Owned project missing')
        project = projects['projects'][0]['id']
        node = identity['node_id']
        require(request('/v1/node-capacities/' + node, {'vcpus': 2, 'memory_mib': 1536, 'disk_mib': 1536, 'maintenance': False})[0] == 204,
                'Node capacity setup failed')
        require(request('/v1/project-quotas/' + project, {'pool': 'lab', 'machines': 1, 'vcpus': 1, 'memory_mib': 768, 'disk_mib': 768})[0] == 204,
                'Project quota setup failed')
        spec = {'name': 'reboot-network', 'pool': 'lab', 'artifact_policy_id': policy['id'], 'vcpus': 1,
                'memory_mib': 256, 'overhead_mib': 512, 'disk_mib': 256, 'snapshot_mib': 512,
                'network_mode': 'restricted_ipv4_egress'}
        code, template = request('/v1/machine-templates', {'key': secrets.token_hex(16), 'spec': spec})
        require(code == 200, 'Restricted network template rejected')
        endpoint = '/v1/projects/' + project + '/machines'
        code, item = request(endpoint, {'key': secrets.token_hex(16), 'template_id': template['template']['id']})
        require(code == 202, 'Post-reboot machine admission failed')
        guest = item['machine']
        def await_state(wanted):
            deadline = time.monotonic() + 100
            while time.monotonic() < deadline:
                code, listing = request(endpoint)
                matches = [m for m in listing.get('machines', []) if m['id'] == guest['id']]
                if code == 200 and len(matches) == 1 and matches[0]['observed_state'] == wanted:
                    return matches[0]
                time.sleep(.25)
            raise RuntimeError('Post-reboot machine did not reach ' + wanted)
        running = await_state('running')
        status_path = Path(cp['runtime_profile']['workspace']) / 'fleet' / guest['operation_id'] / 'persistent' / (running['current_operation_id'] + '.started.json')
        status = json.loads(status_path.read_text())
        require(status['network_mode'] == 'restricted_ipv4_egress' and status['evidence']['network']['http'] and
                status['evidence']['network']['tcp_443'] and status['evidence']['network']['metadata_denied'], 'Real guest network evidence incomplete')
        result['restricted_guest'] = {'machine_id': guest['id'], 'operation_id': running['current_operation_id'],
                                      'guest_boot_id': status['guest_boot_id'], 'network': status['evidence']['network']}
        require(request(endpoint + '/' + guest['id'] + '/stop', {'key': secrets.token_hex(16)})[0] == 202, 'Guest stop request failed')
        await_state('stopped')
        require(request(endpoint + '/' + guest['id'] + '/delete', {'key': secrets.token_hex(16)})[0] == 202, 'Guest delete request failed')
        await_state('deleted')
        verify_installation(cp)
        stop_owned_services(cp)
        run(binaries / 'shapebox', 'node', 'network-recover', '--config', CONFIG / 'network.json')
        require((journal / 'rolled-back.json').is_file(), 'Forwarding recovery tombstone missing')
        require(observe(intent['before']) == intent['before'], 'Same-boot forwarding recovery mismatch')
        restored = transition(observe(intent['before']), cp['original_forwarding']['values']['ip_forward'])
        require(restored['values']['ip_forward'] == 1, 'Original global forwarding policy not restored')
        result['explicit_recovery'] = {'rolled_back': True, 'restored_original_global_policy': 1,
                                       'same_boot': boot(), 'no_old_boot_interface_replay': True}
        require(network_state() == network_baseline, 'Current-boot network resources changed after cleanup')
        cleanup_safe = True
        result['passed'] = True
    except BaseException as error:
        result['error'] = str(error)
        raise
    finally:
        if not cleanup_safe:
            # Stop only the owned services; retain disks/journals for explicit recovery.
            result['failure_services_stopped'] = False
            try:
                verify_installation(cp)
                stop_owned_services(cp)
                result['failure_services_stopped'] = True
            except Exception as error:
                result['stop_refused'] = str(error)
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=5)
                cleanup_safe = False
                result['passed'] = False
        if log:
            log.close()
        if cleanup_safe:
            try:
                roots = verify_installation(cp)
                for unit in UNITS:
                    logs = run('journalctl', '-u', unit, '-n', '100', '--no-pager', '-o', 'cat', check=False)
                    (report / (unit + '.resume.log')).write_bytes(logs.stdout)
                shutil.copytree(DATA / 'service-network', report / 'forwarding-journals')
                shutil.copytree(DATA / 'service-install', report / 'install-journal')
                runtime = Path(cp['runtime_root'])
                require(runtime == DATA / 'runs' / ('managed-' + cp['id']) and not runtime.is_symlink(), 'Unexpected runtime cleanup path')
                diagnostic_files = list((runtime / 'runtime').glob('**/*.json'))
                require(len(diagnostic_files) <= 512, 'Runtime diagnostics exceed file count bound')
                require(all(not p.is_symlink() and p.is_file() and p.stat().st_size <= 4 * 1024 * 1024 for p in diagnostic_files),
                        'Unsafe or oversized runtime diagnostic')
                require(sum(p.stat().st_size for p in diagnostic_files) <= 32 * 1024 * 1024, 'Runtime diagnostics exceed total bound')
                for source in diagnostic_files:
                    if source.is_file():
                        destination = report / 'runtime-diagnostics' / source.relative_to(runtime)
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(source, destination)
                verify_installation(cp)
                for unit in UNITS[:2]:
                    run('systemctl', 'disable', unit)
                run('systemctl', 'stop', UNITS[2])
                for unit in UNITS:
                    (UNIT_ROOT / unit).unlink()
                run('systemctl', 'daemon-reload')
                run('systemctl', 'reset-failed', *UNITS, check=False)
                for owned in roots:
                    require(owned.is_dir() and not owned.is_symlink() and owned.stat().st_ino == cp['installed_roots'][str(owned)],
                            'Unexpected owned cleanup path')
                    shutil.rmtree(owned)
                require_account()
                run('userdel', 'shapebox')
                import grp
                try:
                    group = grp.getgrnam('shapebox')
                except KeyError:
                    pass
                else:
                    require(group.gr_gid == 61002 and not group.gr_mem, 'Refuse foreign service group')
                    run('groupdel', 'shapebox')
                completed = subprocess.run(['psql', '-X', '-v', 'ON_ERROR_STOP=1', '-c', 'DROP SCHEMA ' + cp['schema'] + ' CASCADE'],
                                           env=pg, capture_output=True, timeout=15)
                require(completed.returncode == 0, 'Owned schema cleanup failed')
                shutil.rmtree(work)
                result['cleanup_verified'] = True
            except BaseException as error:
                result.update(passed=False, retained_for_recovery=True, cleanup_error=str(error))
                raise
            finally:
                (report / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        else:
            result['retained_for_recovery'] = True
            (report / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps({k: result[k] for k in ('id', 'passed', 'cleanup_verified')}), flush=True)

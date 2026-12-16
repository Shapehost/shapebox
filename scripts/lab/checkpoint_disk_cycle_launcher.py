"""One disk-only QGA attempt on pinned lab02. Never retry a lost launch."""
import argparse
import ast
import base64
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from checkpoint_network_cycle_count import run_budgets
from checkpoint_network_two_cycle_launcher import PARENT
from checkpoint_network_witness_controller import SSHReader, document, require, unique, write_json
from lab_identity import LABS


def read_owned(path, limit, *, mode=None):
    for parent in path.parents:
        s = parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022, 'Unsafe parent')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and
                not s.st_mode & 0o022 and s.st_size <= limit and
                (mode is None or stat.S_IMODE(s.st_mode) == mode), 'Unsafe file')
        data = f.read(s.st_size + 1)
        after = os.fstat(f.fileno())
        require(len(data) == s.st_size and after.st_ctime_ns == s.st_ctime_ns, 'Changed file')
        return data


def verify_bundle(root, initrd, pin, commit):
    # The source inventory includes a copy of the independently verified LW1
    # manifest. The launcher checks its bindings, not release key custody.
    manifest = root / 'source-sha256.json'
    raw = read_owned(manifest, 1 << 20)
    require(hashlib.sha256(raw).hexdigest() == pin and stat.S_IMODE(root.lstat().st_mode) == 0o700,
            'Bundle pin or permissions differ')
    files = document(raw, 1 << 20)
    require(0 < len(files) <= 10000 and 'source-sha256.json' not in files, 'Invalid inventory')
    seen = set()
    for path in root.rglob('*'):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            require(info.st_uid == 0 and not info.st_mode & 0o022 and path.name != '__pycache__',
                    'Unsafe directory')
        elif path != manifest:
            require(stat.S_ISREG(info.st_mode) and path.suffix not in ('.pyc', '.pyo'), 'Unsafe entry')
            seen.add(str(path.relative_to(root)))
    require(seen == set(files) and 'bin/vmctl' not in files, 'Incomplete or legacy inventory')
    binaries = ('control-plane', 'node-agent', 'shapebox', 'guest-agent')
    init = str(initrd.relative_to(root))
    scripts = ('service_split_smoke', 'managed_smoke', 'linux_product_fixture', 'managed_checkpoint_fixture')
    required = {'scripts/lab/' + name + '.py' for name in (*scripts, 'lab_identity', 'network', 'boot_smoke',
                'desktop_fixture', 'browser_machine_fixture', 'managed_forwarding_reboot', 'checkpoint_disk_progress',
                'local_helper_smoke', 'runtime_ownership_fixture', 'runtime_install_fixture',
                'paired_snapshot_fixture', 'checkpoint_io_reliability_fixture', 'checkpoint_exec_budget',
                'checkpoint_exec_retirement_budget', 'checkpoint_retirement_admission',
                'cli_failure_evidence', 'failure_cp_summary')}
    required.update({'bin/' + name for name in binaries})
    required.update({init, 'release-manifest.json', 'candidate-sha256.json'})
    require(required <= seen, 'Missing bundle input')
    remaining = 512 << 20
    for name, digest in files.items():
        data = read_owned(root / name, min((64 if name == init else 128) << 20, remaining),
                          mode=0o755 if name.startswith('bin/') else None)
        remaining -= len(data)
        require(hashlib.sha256(data).hexdigest() == digest and (data or name not in required),
                'Changed or empty bundle input')
    release = document(read_owned(root / 'release-manifest.json', 1 << 20), 1 << 20)
    require(release['format'] == 4 and release['product'] == 'shapebox' and release['os'] == 'linux'
            and release['arch'] == 'amd64' and release['source_commit'] == commit, 'Wrong release')
    entries = unique((entry['path'], entry) for entry in release['files'])
    for name in binaries:
        key = 'bin/' + name
        entry = entries[key]
        require(entry['sha256'] == files[key] and entry['mode'] == 0o755 and
                entry['size'] == (root / key).stat().st_size, 'Wrong binary')
    # Never alias vmctl or rewrite teardown paths in a pinned harness.
    for module in scripts:
        source = read_owned(root / 'scripts/lab' / (module + '.py'), 2 << 20)
        literals = {node.value for node in ast.walk(ast.parse(source))
                    if isinstance(node, ast.Constant) and isinstance(node.value, str)}
        legacy = ('agents-cloud-node', 'agents-cloud-helper', 'agents-cloud-services')
        require(not literals.intersection({'vmctl', 'agents-cloud'}) and
                not any(old in value for old in legacy for value in literals),
                'Legacy fixture requires migration')
        if module == 'linux_product_fixture':
            calls = {node.func.id for node in ast.walk(ast.parse(source))
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
            require('DiskHelperExecBudget' in calls and 'HelperExecBudget' not in calls,
                    'Receipt-aware disk fixture required')
            require({'checkpoint_lifecycle_admission', 'request_adapter', 'retry_cli'} <= calls,
                    'Retirement admission handling required')
        if module == 'service_split_smoke':
            require({'shapebox', 'shapebox-node.service', 'shapebox-helper.service',
                     '/opt/shapebox-services', '/etc/shapebox-services', '/var/lib/shapebox-node',
                     '/run/shapebox-helper/helper.sock'} <= literals, 'Unknown service paths')
    return {name: files['bin/' + name] for name in binaries if name != 'guest-agent'}


def validate_result(summary, result, cycles, binaries):
    require(type(cycles) is int and cycles in (2, 100), 'Invalid count')
    require(re.fullmatch('service-split-[0-9a-f]{12}', summary['id']) and result['id'] == summary['id']
            and all(row['passed'] is True and row['cleanup_verified'] is True for row in (summary, result))
            and result['binary_sha256'] == binaries, 'Unverified fixture result')
    product = result['linux_product_candidate']
    managed = product['managed_checkpoint']
    require('checkpoint_network' not in product and type(managed['cycles']) is list and
            len(managed['cycles']) == cycles and all(managed[k] is True for k in
            ('completed', 'reservations_released', 'same_ram_process_all_resumes', 'artifacts_removed')),
            'Unverified disk cycles')
    from checkpoint_disk_progress import summarize, Gap
    try:
        evidence = summarize(product, product['checkpoint_io_reliability'], True)
        require(evidence['backing_check'] == 'sha256-v1', 'Full backing comparison required')
        require(evidence['budget_version'] == 2, 'Receipt-aware disk evidence required')
    except (Gap, KeyError, TypeError, IndexError, ValueError):
        raise ValueError('Missing or inconsistent writer evidence') from None
    return dict(id=result['id'], passed=True, cleanup_verified=True, reservations_released=True,
                checkpoint_disk_cycles=cycles)


def lab_database(raw, key, database_path):
    fields = shlex.split(raw.decode(), comments=True)
    if fields[:1] == ['export']:
        fields.pop(0)
    require(len(fields) == 1 and fields[0].startswith(key + '='), 'Unexpected database environment')
    value = fields[0].split('=', 1)[1]
    dsn = urlsplit(value)
    require(dsn.scheme in ('postgres', 'postgresql') and dsn.hostname in ('localhost', '127.0.0.1')
            and dsn.port in (None, 5432) and dsn.path == database_path
            and dsn.query in ('', 'sslmode=disable') and not dsn.fragment, 'Foreign database')
    return value


def verify_candidate(root, candidate):
    pins = document(read_owned(root / 'candidate-sha256.json', 4096), 4096)
    require(set(pins) == {'build-manifest.json', 'SHA256SUMS'}, 'Missing candidate pins')
    for name, digest in pins.items():
        data = read_owned(candidate / name, 1 << 20)
        require(data and hashlib.sha256(data).hexdigest() == digest, 'Candidate pin mismatch')


def run_fixture(root, candidate, initrd, cycles, pin, commit, reports):
    binaries = verify_bundle(root, initrd, pin, commit)
    verify_candidate(root, candidate)
    require(hashlib.sha256(read_owned(candidate / 'guest-agent', 128 << 20)).digest() ==
            hashlib.sha256(read_owned(root / 'bin/guest-agent', 128 << 20)).digest(),
            'Guest agent mismatch')
    existing = {p.name for p in reports.iterdir()}
    sys.path.insert(0, str(root / 'scripts/lab'))
    sys.argv = ['service_split_smoke.py', '--runtime-install-policy', '--linux-product-candidate',
                str(candidate), '--managed-checkpoint', '--checkpoint-io-reliability',
                '--checkpoint-io-cycles', str(cycles), '--snapshot-initrd', str(initrd)]
    # Capture file descriptors too, including output from child processes.
    with tempfile.TemporaryFile() as capture:
        os.dup2(capture.fileno(), 1)
        os.dup2(capture.fileno(), 2)
        try:
            import service_split_smoke as lab
            secret = Path('/opt/agents-cloud-lab/secrets/postgres-test.env')
            os.environ[lab.TEST_DATABASE_ENV] = lab_database(
                read_owned(secret, 16384, mode=0o600), lab.TEST_DATABASE_ENV, lab.TEST_DATABASE_PATH)
            lab.BIN = root / 'bin'
            lab.main()
            sys.stdout.flush()
            require(capture.tell() <= 32 << 20, 'Excess fixture output')
            capture.seek(0)
            summary = document(capture.read().strip().splitlines()[-1], 4096)
        finally:
            verify_bundle(root, initrd, pin, commit)
            verify_candidate(root, candidate)
    require(re.fullmatch('service-split-[0-9a-f]{12}', summary['id']) and summary['id'] not in existing,
            'Invalid or reused report ID')
    result = document(read_owned(reports / summary['id'] / 'result.json', 32 << 20), 32 << 20)
    return validate_result(summary, result, cycles, binaries)


def guest():
    vm, uuid, bundle, candidate, initrd, pin, commit, count = sys.argv[1:]
    require(os.geteuid() == 0 and socket.gethostname() == vm and
            Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == uuid, 'Foreign lab')
    import fcntl
    # Hold a single guest-wide lock even for launches from different coordinators.
    lock = os.open(Path(bundle).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    result = run_fixture(Path(bundle), Path(candidate), Path(initrd), int(count), pin, commit,
                         Path('/var/lib/agents-cloud/reports'))
    os.write(output, json.dumps(result).encode())


GUEST = """import ast,hashlib,json,os,re,shlex,socket,stat,sys,tempfile
from pathlib import Path
from urllib.parse import urlsplit
""" + '\n'.join(inspect.getsource(fn) for fn in (
    require, unique, document, read_owned, verify_bundle, validate_result, lab_database, verify_candidate, run_fixture, guest)) + """
output = os.dup(1)
try:
    guest()
except BaseException as exc:
    # Only numeric source locations, never arguments, messages or locals.
    tb = exc.__traceback__
    lines = []
    while tb and len(lines) < 12:
        lines.append(tb.tb_lineno)
        tb = tb.tb_next
    os.write(output, json.dumps(dict(failure_lines=lines)).encode())
    os._exit(1)
"""


def guest_command(bundle, candidate, initrd, pin, commit, cycles, vm, uuid):
    require(vm == 'agents-cloud-m0-02' and LABS[vm] == uuid, 'Pinned lab02 required')
    for path in (bundle, candidate, initrd):
        require(re.fullmatch('/[A-Za-z0-9_./-]+', path) and not path.startswith('//') and
                str(Path(path)) == path and '..' not in Path(path).parts, 'Canonical absolute path required')
    require(Path(bundle).parent == Path('/opt/agents-cloud-lab') and Path(bundle).name.startswith('disk-cycles-')
            and Path(candidate).parent == Path('/var/lib/agents-cloud/linux-images') and
            re.fullmatch(r'candidate-[A-Za-z0-9]{8}', Path(candidate).name) and
            Path(bundle) in Path(initrd).parents, 'Unexpected lab paths')
    require(re.fullmatch('[0-9a-f]{64}', pin) and re.fullmatch('[0-9a-f]{40}', commit) and
            type(cycles) is int and cycles in (2, 100), 'Expected pinned inputs and exactly 2 or 100 cycles')
    args = ['-I', '-B', '-c', GUEST, vm, uuid, bundle, candidate, initrd, pin, commit, str(cycles)]
    return dict(execute='guest-exec', arguments={'path': '/usr/bin/python3', 'arg': args, 'capture-output': True})


def observe(call, handle, directory, timeout, cycles, sleep=time.sleep, monotonic=time.monotonic):
    end = monotonic() + timeout
    while monotonic() < end:
        row = call(dict(execute='guest-exec-status', arguments=dict(pid=handle['pid'])))
        if row.get('exited') is True:
            ok = (type(row.get('exitcode')) is int and row['exitcode'] == 0 and 'signal' not in row
                  and not row.get('out-truncated') and not row.get('err-truncated') and not row.get('err-data'))
            write_json(directory / 'terminal.json', dict(exited=True, clean_exit=ok))
            if not ok and row.get('out-data'):
                failure = document(base64.b64decode(row['out-data'], validate=True), 4096)
                lines = failure.get('failure_lines')
                if type(lines) is list and 0 < len(lines) <= 12 and all(
                        type(n) is int and 0 < n <= 100000 for n in lines):
                    write_json(directory / 'failure-lines.json', dict(lines=lines))
            require(ok, 'Guest launcher failed')
            result = document(base64.b64decode(row['out-data'], validate=True), 4096)
            require(re.fullmatch('service-split-[0-9a-f]{12}', result['id']) and
                    type(result.get('checkpoint_disk_cycles')) is int and result == dict(
                        id=result['id'], passed=True, cleanup_verified=True, reservations_released=True,
                        checkpoint_disk_cycles=cycles) and all(result[key] is True for key in
                        ('passed', 'cleanup_verified', 'reservations_released')), 'Invalid terminal summary')
            return result
        sleep(2)
    raise TimeoutError('Retain handle for observation without restart')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('parent-ssh-target', 'lab-vm', 'lab-vm-uuid', 'bundle', 'candidate', 'snapshot-initrd',
                 'source-manifest-sha256', 'source-commit', 'state-directory'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--cycles', type=int, choices=(2, 100), required=True)
    parser.add_argument('--timeout', type=int)
    a = parser.parse_args()
    timeout = run_budgets(a.cycles)['launcher'] if a.timeout is None else a.timeout
    directory = Path(a.state_directory)
    require(directory.is_absolute() and 30 <= timeout <= run_budgets(100)['launcher'], 'Unsafe state or timeout')
    payload = guest_command(a.bundle, a.candidate, a.snapshot_initrd, a.source_manifest_sha256,
                            a.source_commit, a.cycles, a.lab_vm, a.lab_vm_uuid)
    parent = SSHReader(a.parent_ssh_target)

    def call(request):
        encoded = base64.b64encode(json.dumps(request).encode()).decode()
        cmd = parent.command('if not __debug__: raise RuntimeError()\n' + PARENT,
                             (a.lab_vm, a.lab_vm_uuid, encoded))
        return document(subprocess.check_output(cmd, timeout=35, stderr=subprocess.DEVNULL), 262144)

    directory.mkdir(mode=0o700)
    write_json(directory / 'launch-intent.json', dict(vars(a), launch_may_be_live=True))
    try:
        with parent.warm():
            pid = call(payload)['pid']
            require(type(pid) is int and pid > 0, 'Unknown guest handle')
            handle = dict(pid=pid, vm=a.lab_vm, uuid=a.lab_vm_uuid, launch_time=time.time())
            write_json(directory / 'live-handle.json', handle)
            summary = observe(call, handle, directory, timeout, a.cycles)
            write_json(directory / 'summary.json', summary)
        print(json.dumps(summary))
    except BaseException:
        write_json(directory / 'observation-failure.json', dict(automatic_restart=False,
                   may_be_live=not (directory / 'terminal.json').exists()))
        raise SystemExit('Retain state and reconcile the original handle. Do not restart.') from None


if __name__ == '__main__':
    main()

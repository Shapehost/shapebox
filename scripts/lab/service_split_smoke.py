#!/usr/bin/env python3
"""Disposable real-process TLS enrollment test, only on a pinned isolated lab VM."""
from lab_identity import require_lab
import argparse
import hashlib
import http.cookiejar
import json
import os
import re
from pathlib import Path
import secrets
import select
import signal
import shutil
import socket
import ssl
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = Path('/opt/agents-cloud-lab')
BIN = BASE / 'service-split-bin'
DATA = Path('/var/lib/agents-cloud')
REPORTS = DATA / 'reports'
TEST_DATABASE_ENV = 'AGENTS_CLOUD_TEST_DATABASE_URL'
TEST_DATABASE_PATH = '/agents_cloud_test'


def file_stream_enabled(options, *, android=False):
    return android or any(getattr(options, name, False) for name in ('file_stream','browser_file_stream','checkpoint_file_io','checkpoint_network'))


def file_transfer_control_plane_flags(options, *, android=False):
    return ['--file-stream-relay'] if file_stream_enabled(options, android=android) else []


def file_transfer_node_flags(options, *, android=False):
    flags = {}
    if file_stream_enabled(options, android=android):
        flags['file_stream_relay'] = True
    if getattr(options, 'checkpoint_network', False):
        flags['file_reconciliation'] = True
    return flags


def response_limit(path, body, managed_checkpoint):
    # Match the existing userclient document cap only for authenticated checkpoint
    # status reads, whose nested immutable receipts exceed the generic 64 KiB cap.
    if managed_checkpoint and body is None and re.fullmatch(r'/v1/projects/[0-9a-f]{32}/(?:checkpoints/[0-9a-f]{32}|machines/[0-9a-f]{32}/checkpoint-cold-recover)', path):
        return 2 << 20
    return 65536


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


def require_lab_storage(path):
    """Pre-existing protected harness storage is an explicit lab prerequisite."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'Lab storage directory path must be canonical and absolute')
    try:
        for parent in (path, *path.parents):
            metadata = parent.lstat()
            require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == 0 and metadata.st_gid == 0 and
                    not metadata.st_mode & 0o022, 'Unsafe lab storage directory or ancestor; lab setup must prepare protected storage')
            if parent == path:
                require(stat.S_IMODE(metadata.st_mode) == 0o700, 'Lab storage directory must be root:root mode0700')
    except FileNotFoundError:
        raise RuntimeError('Lab storage directory prerequisite missing: ' + str(path) + '; lab setup must create root:root mode0700 storage') from None


def require_no_persistent_namespaces(path=Path('/run/netns')):
    """An absent namespace directory is empty; unexpected objects fail closed."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    require(stat.S_ISDIR(metadata.st_mode), 'Unexpected namespace directory; retain fixture')
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with os.scandir(descriptor) as entries:
            require(not any(entry.name.startswith(('ac-persistent-', 'ac-qualification-')) for entry in entries),
                    'Persistent namespace remains; retain fixture')
    finally:
        os.close(descriptor)


def validate_generation_metrics(raw):
    require(len(raw) <= 65536, 'Generation metrics exceed bound')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'Duplicate generation metric field')
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    expected = {
        'scope': 'process_lifetime_fresh_generation_validation',
        'operation_labels': ['observation', 'export', 'import', 'other'],
        'artifact_role_labels': ['firecracker', 'jailer', 'kernel', 'rootfs', 'data', 'initrd', 'helper'],
        'outcome_labels': ['success', 'error', 'canceled', 'deadline'],
        'duration_bucket_upper_nanoseconds': [1000000, 10000000, 100000000, 1000000000, 10000000000, 60000000000, 600000000000],
    }
    require(type(value) is dict and set(value) == set(expected) | {'measurement'}, 'Unknown generation metric fields')
    for key, item in expected.items():
        require(value[key] == item, 'Unknown generation metric labels or buckets')
    measurement = value['measurement']
    require(type(measurement) is dict and set(measurement) == {'version', 'operations', 'artifacts', 'active', 'max_active'} and type(measurement['version']) is int and measurement['version'] == 1, 'Invalid generation measurement schema')
    def uint(item):
        require(type(item) is int and 0 <= item < 2**64, 'Invalid generation metric counter')
    for key in ('active', 'max_active'):
        uint(measurement[key])
    require(measurement['active'] <= measurement['max_active'], 'Invalid generation concurrency')
    def metric(item):
        require(type(item) is dict and set(item) == {'count', 'bytes', 'nanoseconds', 'outcomes', 'duration_buckets', 'cancellation_nanoseconds', 'cancellation_samples'}, 'Invalid generation metric shape')
        for key in ('count', 'bytes', 'nanoseconds', 'cancellation_nanoseconds', 'cancellation_samples'):
            uint(item[key])
        for key, size in (('outcomes', 4), ('duration_buckets', 8)):
            require(type(item[key]) is list and len(item[key]) == size, 'Invalid generation metric bucket count')
            for count in item[key]:
                uint(count)
            require(sum(item[key]) == item['count'], 'Inconsistent generation metric count')
        require(item['cancellation_samples'] <= item['count'], 'Invalid cancellation samples')
    require(type(measurement['operations']) is list and len(measurement['operations']) == 4 and type(measurement['artifacts']) is list and len(measurement['artifacts']) == 4, 'Invalid operation cardinality')
    for item in measurement['operations']:
        metric(item)
    for roles in measurement['artifacts']:
        require(type(roles) is list and len(roles) == 7, 'Invalid artifact cardinality')
        for item in roles:
            metric(item)
    return value


def generation_helper_identity(expected_sha256):
    pid = int(subprocess.check_output(['systemctl', 'show', 'shapebox-helper.service', '--property=MainPID', '--value'], text=True, timeout=5))
    require(pid > 0, 'Generation measurement helper absent')
    proc = Path('/proc') / str(pid)
    def start_ticks():
        raw = (proc / 'stat').read_text()
        return int(raw[raw.rfind(')') + 2:].split()[19])
    ticks = start_ticks()
    fields = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines() if ':' in line)
    require(set(fields['Uid'].split()) == {'0'}, 'Generation measurement helper not root')
    expected = Path('/opt/shapebox-services/releases') / expected_sha256 / 'node-agent'
    require(os.readlink(proc / 'exe') == str(expected), 'Generation measurement helper executable changed')
    digest = hashlib.sha256()
    with (proc / 'exe').open('rb') as executable:
        total = 0
        for block in iter(lambda: executable.read(1 << 20), b''):
            total += len(block)
            require(total <= 128 << 20, 'Helper executable exceeds measurement bound')
            digest.update(block)
    require(digest.hexdigest() == expected_sha256 and start_ticks() == ticks, 'Generation measurement helper identity changed')
    return {'pid': pid, 'start_ticks': ticks, 'executable_sha256': digest.hexdigest(), 'mount_namespace': os.readlink(proc / 'ns/mnt'), 'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}


GENERATION_METRICS_CONNECT = """def connect_metrics(wait_initial):
    deadline=time.monotonic()+10
    while True:
        client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        client.settimeout(max(.001,min(10,deadline-time.monotonic())) if wait_initial else 10)
        try:
            client.connect('/run/shapebox-helper/helper.sock')
            client.settimeout(10)
            return client
        except OSError as error:
            client.close()
            if not wait_initial or error.errno not in (errno.ENOENT,errno.ECONNREFUSED):
                raise
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise TimeoutError('helper initial connect deadline') from None
            time.sleep(min(.05,remaining))

def read_metrics(connection, expected_pid):
    # The helper itself listens as root. Verify the connected peer before
    # sending any HTTP bytes. A refused peer is never a startup retry.
    try:
        connection.auto_open = False
        raw = connection.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        pid, uid, _ = struct.unpack('=iII', raw)
        if pid != expected_pid or uid != 0:
            sys.exit(2)
        connection.request('GET','/v1/linux-smoke/generation-metrics')
        response = connection.getresponse()
        body = response.read(65537)
        if response.status != 200 or len(body) > 65536 or response.getheader('Cache-Control') != 'no-store':
            sys.exit(2)
        return body
    finally:
        connection.close()
"""


def capture_generation_metrics(expected_sha256, baseline=None):
    """Read existing counters as node UID, binding the same installed helper.

    The caller captures after the fixture intentionally restarts its helper, before
    qualification/runtime work, and after successful
    completion, before helper cleanup. These aggregate deltas include concurrent
    helper generation checks; logical read bytes are not physical disk I/O and
    wall time is not isolated CPU hash time or a performance qualification.
    """
    # This fixed GET only reads aggregates. It never requests generation validation.
    identity = generation_helper_identity(expected_sha256)
    if baseline is not None:
        require(identity == baseline['helper_identity'], 'Helper changed during generation measurement')
    script = ("import http.client,socket,sys,errno,time,struct\n" + GENERATION_METRICS_CONNECT +
              "\nconnection=http.client.HTTPConnection('helper',timeout=10)\n"
              "connection.sock=connect_metrics(" + str(baseline is None) + ")\n"
              "sys.stdout.buffer.write(read_metrics(connection, int(sys.argv[1])))\n")
    def demote():
        os.setgroups([61002]); os.setgid(61002); os.setuid(61002)
    started = time.monotonic_ns()
    response = subprocess.run(['/usr/bin/python3', '-c', script, str(identity['pid'])], capture_output=True, timeout=25 if baseline is None else 15, preexec_fn=demote, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'})
    require(response.returncode == 0, 'Allowed node UID could not read generation metrics')
    metrics = validate_generation_metrics(response.stdout)
    require(generation_helper_identity(expected_sha256) == identity, 'Helper changed while reading generation metrics')
    if baseline is not None:
        previous = baseline['metrics']['measurement']
        current = metrics['measurement']
        for old, new in zip(previous['operations'] + [item for roles in previous['artifacts'] for item in roles], current['operations'] + [item for roles in current['artifacts'] for item in roles]):
            for key in old:
                require(all(b >= a for a, b in zip(old[key], new[key])) if type(old[key]) is list else new[key] >= old[key], 'Generation counters decreased')
        require(current['max_active'] >= previous['max_active'], 'Generation concurrency peak decreased')
    return {'helper_identity': identity, 'metrics': metrics, 'observed_unix_ns': time.time_ns(), 'read_elapsed_ns': time.monotonic_ns() - started, 'reader_uid': 61002}


class GenerationMetricsCapture:
    """One baseline after the intentional restart, one same-process final read."""
    def __init__(self, expected_sha256, evidence):
        self.expected_sha256 = expected_sha256
        self.evidence = evidence
        self.started = False

    def after_helper_restart(self):
        require(not self.started, 'Generation baseline callback invoked twice')
        self.started = True
        self.evidence['before'] = capture_generation_metrics(self.expected_sha256)

    def finish(self):
        require(self.started and 'before' in self.evidence, 'Generation baseline callback missing or incomplete')
        require(not self.evidence.get('completed'), 'Generation final capture invoked twice')
        self.evidence['after'] = capture_generation_metrics(self.expected_sha256, self.evidence['before'])
        self.evidence['completed'] = True


def lab_node_memory_policy():
    return {'version':1,'node':{'memory_max_bytes':256<<20,'swap_max_bytes':0,'transfer_slots':1},'host':{'system_reserve_bytes':2<<30,'helper_reserve_bytes':256<<20,'node_reserve_bytes':256<<20,'runtime_budget_bytes':2<<30}}


def verify_lab_node_memory(command, plan, unit_pid):
    leaf=Path('/sys/fs/cgroup/system.slice/shapebox-node.service')
    limit=leaf/'memory.max'
    pid=unit_pid()
    require(pid>0,'Memory policy node PID missing')
    def identity():
        require(unit_pid()==pid,'Memory policy node restarted')
        return Path('/proc/'+str(pid)+'/stat').read_text().rsplit(') ',1)[1].split()[19]
    before=identity()
    original=limit.read_text().strip()
    require(original==str(256<<20) and (leaf/'memory.swap.max').read_text().strip()=='0','Effective node memory limits differ')
    require(Path('/proc/'+str(pid)+'/cgroup').read_text().strip()=='0::/system.slice/shapebox-node.service','Node cgroup membership differs')
    unit=subprocess.check_output(['systemctl','show','shapebox-node.service','--property=MemoryMax,MemorySwapMax,ControlGroup'],timeout=10).decode()
    require(set(unit.strip().splitlines())=={'MemoryMax='+original,'MemorySwapMax=0','ControlGroup=/system.slice/shapebox-node.service'},'Systemd memory policy differs')
    try:
        # Raise only this owned leaf limit; never reduce below current usage.
        limit.write_text(str(512<<20))
        require(command(str(BIN/'shapebox'),'node','service-apply','--plan',str(plan),check=False)!=0,'Replay accepted kernel limit drift')
        require(identity()==before,'Rejected replay restarted the node')
    finally:
        limit.write_text(original)
    command(str(BIN/'shapebox'),'node','service-apply','--plan',str(plan))
    require(identity()==before and limit.read_text().strip()==original,'Memory policy replay did not preserve process and limit')
    return {'completed':True,'mode':'inventory_only_experimental','memory_max_bytes':256<<20,'memory_swap_max_bytes':0,'pid':pid,'start_ticks':before,'replay_preserved_process':True,'kernel_drift_rejected':True,'runtime_capacity_bytes':0,'qualification_capacity_bytes':0,'compressed_v2_qualified':False}


def verify_runtime_children_before_stop(runtime_fixture,result):
    for name in ('smoke','persistent'):
        path=runtime_fixture.cgroup_root/name
        require(path.is_dir() and not path.is_symlink() and not any(p.is_dir() or p.is_symlink() for p in path.iterdir()),'Delegated runtime children remain before helper stop')
    result['delegated_cgroups']['runtime_children_empty_before_helper_stop']=True


def forwarding_cleanup_with_runtime_proof(result,runtime_fixture,command,cleanup,context):
    verified=False
    checkpoint = context.get('applied') and context['options'].managed_checkpoint
    if checkpoint:
        require(result.get('passed') is True and not context['terminal_cleanup_failures'] and runtime_fixture is not None,
                'Checkpoint attempt incomplete; retain for typed recovery')
    if result.get('passed') and runtime_fixture is not None:
        command('systemctl','stop','shapebox-node.service')
        verify_runtime_children_before_stop(runtime_fixture,result)
        if checkpoint:
            verify_checkpoint_cleanup(result, runtime_fixture, context)
        verified=True
    cleanup(context)
    return verified


def cleanup_preview_after_forwarding_failure(stop, service_log, hosts_guard, result):
    """Attempt exact host restoration even when process stop or log close fails."""
    try:
        stop()
    except BaseException:
        result['preview_gateway_stop_failed']=True
    finally:
        try:
            if service_log is not None:
                service_log.close()
        except BaseException:
            result['preview_gateway_log_close_failed']=True
        finally:
            if hosts_guard is not None:
                try:
                    hosts_guard.close()
                    if not hosts_guard.restored:
                        result['preview_hosts_restore_failed']=True
                except BaseException:
                    result['preview_hosts_restore_failed']=True
                finally:
                    result['preview_hosts']=hosts_guard.evidence


def configure_execution_signer(options,work,config,run):
    """All runtime candidates require the same fresh protected signing input."""
    if not (options.persistent_runtime or options.linux_product_candidate or options.desktop_candidate):
        return
    key=work/'execution-key.pem'
    require(not key.exists() and not key.is_symlink(),'Execution signing input already exists')
    run('openssl','genpkey','-algorithm','ED25519','-out',str(key))
    key.chmod(0o600)
    config['execution_signing_key_file']=str(key)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node-memory-policy',action='store_true')
    parser.add_argument('--runtime-install-policy',action='store_true')
    parser.add_argument('--resource-envelope',action='store_true')
    parser.add_argument('--desktop-candidate',metavar='DIRECTORY')
    parser.add_argument('--node-memory-pressure',action='store_true')
    parser.add_argument('--publication-memory-pressure',action='store_true')
    parser.add_argument('--publication-memory-cancel',action='store_true')
    parser.add_argument('--runtime-smoke',action='store_true')
    parser.add_argument('--restricted-network',action='store_true')
    parser.add_argument('--qualification',action='store_true')
    parser.add_argument('--auto-qualification',action='store_true')
    parser.add_argument('--readiness-policy',action='store_true')
    parser.add_argument('--journal-inspection',action='store_true')
    parser.add_argument('--qualification-recovery',action='store_true')
    parser.add_argument('--qualification-fencing',action='store_true')
    parser.add_argument('--machine-admission',action='store_true')
    parser.add_argument('--command-delivery',action='store_true')
    parser.add_argument('--persistent-runtime',action='store_true')
    parser.add_argument('--runtime-reconciliation',action='store_true')
    parser.add_argument('--machine-deletion',action='store_true')
    parser.add_argument('--lifecycle-controller',action='store_true')
    parser.add_argument('--cold-restart',action='store_true')
    parser.add_argument('--running-delete',action='store_true')
    parser.add_argument('--concurrent-runtime',action='store_true')
    parser.add_argument('--browser-machine-ui',action='store_true')
    parser.add_argument('--user-cli',action='store_true')
    parser.add_argument('--fleet-qualification',action='store_true')
    parser.add_argument('--guest-exec',action='store_true')
    parser.add_argument('--guest-files',action='store_true')
    parser.add_argument('--guest-exec-api',action='store_true')
    parser.add_argument('--guest-files-api',action='store_true')
    parser.add_argument('--file-stream',action='store_true')
    parser.add_argument('--preview-helper',action='store_true')
    parser.add_argument('--preview-gateway',action='store_true')
    parser.add_argument('--file-stream-faults',action='store_true')
    parser.add_argument('--file-stream-retention',action='store_true')
    parser.add_argument('--file-stream-replay',action='store_true')
    parser.add_argument('--file-stream-integrity',action='store_true')
    parser.add_argument('--browser-file-stream',action='store_true')
    # Validated after parsing; browser mode owns a separate acceptance hold.
    parser.add_argument('--guest-pty',action='store_true')
    parser.add_argument('--terminal-relay',action='store_true')
    parser.add_argument('--browser-terminal',action='store_true')
    parser.add_argument('--terminal-gateway-crash',action='store_true')
    parser.add_argument('--terminal-node-crash',action='store_true')
    parser.add_argument('--terminal-guest-crash',action='store_true')
    parser.add_argument('--helper-crash-recovery',action='store_true')
    parser.add_argument('--graceful-shutdown',action='store_true')
    parser.add_argument('--paired-snapshots',action='store_true')
    parser.add_argument('--managed-checkpoint',action='store_true')
    parser.add_argument('--idle-wake',action='store_true')
    parser.add_argument('--preview-idle',action='store_true')
    parser.add_argument('--checkpoint-resume-ack',action='store_true')
    parser.add_argument('--checkpoint-file-io',action='store_true')
    parser.add_argument('--checkpoint-network',action='store_true')
    parser.add_argument('--checkpoint-network-config',help='Private JSON witness paths and exact five-binary/source pins')
    parser.add_argument('--checkpoint-io-reliability',action='store_true')
    parser.add_argument('--checkpoint-io-cycles',type=int,help='Reliability cycles (2..100, default 100); fewer than 100 is diagnostic only')
    parser.add_argument('--checkpoint-dead-resume',action='store_true')
    parser.add_argument('--checkpoint-prelaunch-refusal',action='store_true')
    parser.add_argument('--checkpoint-cold-lifecycle',action='store_true')
    parser.add_argument('--checkpoint-integrity-recovery',choices=('memory','state'))
    parser.add_argument('--checkpoint-cold-recovery',action='store_true')
    parser.add_argument('--checkpoint-cold-disposal',action='store_true')
    parser.add_argument('--checkpoint-cold-launch-recovery',action='store_true')
    parser.add_argument('--checkpoint-cold-contained-recovery',action='store_true')
    parser.add_argument('--snapshot-publication',action='store_true')
    parser.add_argument('--publication-worker-crash',action='store_true')
    parser.add_argument('--publication-cancellation',action='store_true')
    parser.add_argument('--publication-managed-restore',action='store_true')
    parser.add_argument('--publication-import-abort',action='store_true')
    parser.add_argument('--snapshot-initrd')
    parser.add_argument('--explicit-runtime-profile',action='store_true')
    parser.add_argument('--managed-forwarding-reboot', choices=('prepare','resume'))
    parser.add_argument('--checkpoint')
    parser.add_argument('--generation-metrics',action='store_true')
    parser.add_argument('--linux-product-candidate', metavar='DIRECTORY')
    parser.add_argument('--android-managed-config', help='Private pinned Android candidate/APK/initrd and exact 2/100 cycles')
    parser.add_argument('--android-api-config', help='Exclusive pinned single Android API/browser fixture; no checkpoint cycles')
    options=parser.parse_args()
    android_config=None
    if options.android_managed_config:
        if any(value for key,value in vars(options).items() if key!='android_managed_config'):
            parser.error('--android-managed-config is an exclusive complete fixture mode')
        from android_managed_fixture import load as load_android_config
        android_config=load_android_config(options.android_managed_config,BIN)
        options.linux_product_candidate=android_config['candidate']
        options.snapshot_initrd=android_config['snapshot_initrd']
        options.runtime_install_policy=True
        options.managed_checkpoint=True
        options.checkpoint_io_reliability=True
        options.checkpoint_io_cycles=android_config['cycles']
    if options.android_api_config:
        if any(value for key,value in vars(options).items() if key!='android_api_config'):
            parser.error('--android-api-config is an exclusive complete fixture mode')
        from android_api_fixture import load as load_android_api
        android_config=load_android_api(options.android_api_config,BIN)
        options.linux_product_candidate=android_config['candidate']
        options.runtime_install_policy=True
    del options.android_api_config
    del options.android_managed_config
    if options.checkpoint_network != bool(options.checkpoint_network_config):parser.error('--checkpoint-network requires --checkpoint-network-config and vice versa')
    if options.checkpoint_network and not (options.checkpoint_io_reliability and options.managed_checkpoint):parser.error('--checkpoint-network requires --managed-checkpoint --checkpoint-io-reliability')
    if options.checkpoint_io_cycles is not None and (not options.checkpoint_io_reliability or not 2<=options.checkpoint_io_cycles<=100):parser.error('--checkpoint-io-cycles requires reliability mode and a count from 2 through 100')
    if options.checkpoint_io_reliability and (not options.managed_checkpoint or any((options.checkpoint_file_io,options.preview_idle,options.idle_wake,options.checkpoint_resume_ack,options.checkpoint_dead_resume,options.checkpoint_prelaunch_refusal,options.checkpoint_cold_recovery,options.checkpoint_cold_disposal,options.checkpoint_cold_launch_recovery,options.checkpoint_cold_contained_recovery,options.checkpoint_cold_lifecycle,options.checkpoint_integrity_recovery))):parser.error('--checkpoint-io-reliability requires isolated managed checkpoint mode')
    if options.checkpoint_file_io and (not options.managed_checkpoint or options.preview_idle or options.idle_wake or options.checkpoint_resume_ack):parser.error('--checkpoint-file-io requires managed checkpoint and excludes preview/idle/ACK modes')
    if options.checkpoint_cold_contained_recovery and (not options.checkpoint_cold_recovery or options.checkpoint_cold_launch_recovery or options.checkpoint_cold_disposal or options.checkpoint_cold_lifecycle or options.checkpoint_integrity_recovery):parser.error('--checkpoint-cold-contained-recovery requires cold recovery and excludes other cold modes')
    if options.checkpoint_integrity_recovery and (not options.checkpoint_cold_recovery or options.checkpoint_cold_lifecycle or options.checkpoint_cold_disposal or options.checkpoint_cold_launch_recovery):parser.error('--checkpoint-integrity-recovery requires cold recovery and excludes other cold fault modes')
    if options.checkpoint_cold_lifecycle and (not options.checkpoint_cold_recovery or options.checkpoint_cold_disposal or options.checkpoint_cold_launch_recovery):parser.error('--checkpoint-cold-lifecycle requires cold recovery and excludes interrupted-launch fixtures')
    if options.checkpoint_cold_launch_recovery and (not options.checkpoint_cold_recovery or options.checkpoint_cold_disposal):parser.error('--checkpoint-cold-launch-recovery requires cold recovery and excludes disposal')
    if options.checkpoint_cold_disposal and not options.checkpoint_cold_recovery:parser.error('--checkpoint-cold-disposal requires --checkpoint-cold-recovery')
    if options.checkpoint_cold_recovery and not options.checkpoint_prelaunch_refusal:parser.error('--checkpoint-cold-recovery requires --checkpoint-prelaunch-refusal')
    if options.checkpoint_prelaunch_refusal and (not options.managed_checkpoint or options.checkpoint_dead_resume or options.checkpoint_file_io or options.preview_idle or options.idle_wake or options.checkpoint_resume_ack):parser.error('--checkpoint-prelaunch-refusal requires isolated managed checkpoint mode')
    if options.checkpoint_dead_resume and (not options.managed_checkpoint or options.checkpoint_file_io or options.preview_idle or options.idle_wake or options.checkpoint_resume_ack):parser.error('--checkpoint-dead-resume requires isolated managed checkpoint mode')
    preview_mode=options.preview_gateway or options.preview_idle
    if options.preview_idle and (not options.managed_checkpoint or options.idle_wake or options.checkpoint_resume_ack):parser.error('--preview-idle requires managed checkpoint and excludes idle/ACK modes')
    if options.idle_wake and (not options.managed_checkpoint or options.checkpoint_resume_ack):parser.error('--idle-wake requires --managed-checkpoint and excludes ACK fault mode')
    if options.checkpoint_resume_ack and not options.managed_checkpoint:parser.error('--checkpoint-resume-ack requires --managed-checkpoint')
    if options.managed_checkpoint and (not (options.runtime_install_policy and options.linux_product_candidate and options.snapshot_initrd) or any(value for name,value in vars(options).items() if name not in ('checkpoint_network','checkpoint_network_config','managed_checkpoint','checkpoint_io_reliability','checkpoint_io_cycles','checkpoint_integrity_recovery','checkpoint_cold_lifecycle','checkpoint_cold_contained_recovery','checkpoint_cold_launch_recovery','checkpoint_cold_disposal','checkpoint_cold_recovery','checkpoint_prelaunch_refusal','checkpoint_dead_resume','checkpoint_file_io','idle_wake','preview_idle','checkpoint_resume_ack','runtime_install_policy','linux_product_candidate','snapshot_initrd'))):parser.error('--managed-checkpoint requires isolated fresh runtime candidate and snapshot initrd')
    if options.preview_gateway and (not (options.runtime_install_policy and options.linux_product_candidate) or any(value for name,value in vars(options).items() if name not in ('preview_gateway','runtime_install_policy','linux_product_candidate'))):parser.error('--preview-gateway requires isolated fresh runtime mode')
    if options.preview_helper and (not (options.runtime_install_policy and options.linux_product_candidate) or any(value for name,value in vars(options).items() if name not in ('preview_helper','runtime_install_policy','linux_product_candidate'))):parser.error('--preview-helper requires isolated fresh runtime mode')
    if options.file_stream_integrity:
        if options.file_stream or not (options.runtime_install_policy and options.linux_product_candidate) or any(value for name,value in vars(options).items() if name not in ('file_stream_integrity','runtime_install_policy','linux_product_candidate')):parser.error('--file-stream-integrity requires isolated fresh runtime mode')
        options.file_stream=True
    if options.file_stream_replay:
        if options.file_stream or not (options.runtime_install_policy and options.linux_product_candidate) or any(value for name,value in vars(options).items() if name not in ('file_stream_replay','runtime_install_policy','linux_product_candidate')):parser.error('--file-stream-replay requires isolated fresh runtime mode')
        options.file_stream=True
    if options.file_stream_retention:
        if options.file_stream or not (options.runtime_install_policy and options.linux_product_candidate) or any(value for name,value in vars(options).items() if name not in ('file_stream_retention','runtime_install_policy','linux_product_candidate')):parser.error('--file-stream-retention requires isolated fresh runtime mode')
        options.file_stream=True
    if options.file_stream_faults:
        if options.file_stream or not (options.runtime_install_policy and options.linux_product_candidate) or any(value for name,value in vars(options).items() if name not in ('file_stream_faults','runtime_install_policy','linux_product_candidate')):parser.error('--file-stream-faults requires isolated fresh runtime mode')
        options.file_stream=True
    if options.browser_file_stream and (not (options.runtime_install_policy and options.linux_product_candidate) or any(value for name,value in vars(options).items() if name not in ('browser_file_stream','runtime_install_policy','linux_product_candidate'))):parser.error('--browser-file-stream requires isolated fresh runtime-install-policy mode')
    if options.file_stream and not (options.runtime_install_policy and options.linux_product_candidate):parser.error('--file-stream requires fresh runtime-install-policy and linux-product-candidate')
    if options.desktop_candidate and (not options.runtime_install_policy or any(value for name,value in vars(options).items() if name not in ('desktop_candidate','runtime_install_policy'))):parser.error('--desktop-candidate requires isolated fresh runtime-install-policy mode')
    if options.resource_envelope and (not (options.runtime_install_policy and options.linux_product_candidate) or any(value for name,value in vars(options).items() if name not in ('resource_envelope','runtime_install_policy','linux_product_candidate'))):parser.error('--resource-envelope requires isolated fresh runtime-install-policy candidate mode')
    if options.publication_memory_cancel and (not (options.runtime_install_policy and options.snapshot_publication) or any((options.publication_memory_pressure,options.node_memory_pressure,options.publication_cancellation,options.publication_worker_crash,options.publication_managed_restore,options.publication_import_abort))):parser.error('--publication-memory-cancel requires isolated fresh runtime publication mode')
    if options.publication_memory_pressure and not (options.runtime_install_policy and options.snapshot_publication):parser.error("--publication-memory-pressure requires --runtime-install-policy and --snapshot-publication")
    if options.node_memory_policy and any(value for name,value in vars(options).items() if name != "node_memory_policy"):parser.error("--node-memory-policy is an isolated inventory-only mode")
    if options.node_memory_pressure and not options.runtime_install_policy:parser.error('--node-memory-pressure requires --runtime-install-policy')
    if options.runtime_install_policy and options.node_memory_pressure and options.paired_snapshots:parser.error('Node guest-continuity pressure is separate from publication recovery')
    if options.runtime_install_policy and (not (options.linux_product_candidate or options.desktop_candidate) or any(value for name,value in vars(options).items() if name not in ('checkpoint_network','checkpoint_network_config','managed_checkpoint','checkpoint_io_reliability','checkpoint_io_cycles','checkpoint_integrity_recovery','checkpoint_cold_lifecycle','checkpoint_cold_contained_recovery','checkpoint_cold_launch_recovery','checkpoint_cold_disposal','checkpoint_cold_recovery','checkpoint_prelaunch_refusal','checkpoint_dead_resume','checkpoint_file_io','idle_wake','preview_idle','checkpoint_resume_ack','preview_gateway','preview_helper','file_stream_integrity','file_stream_replay','file_stream_retention','file_stream_faults','browser_file_stream','file_stream','desktop_candidate','resource_envelope','publication_memory_cancel','publication_memory_pressure','node_memory_pressure','runtime_install_policy','linux_product_candidate','paired_snapshots','snapshot_initrd','snapshot_publication'))):parser.error('--runtime-install-policy requires only --linux-product-candidate')
    if options.generation_metrics and not options.linux_product_candidate:parser.error('--generation-metrics requires --linux-product-candidate')
    if options.generation_metrics and (options.helper_crash_recovery or options.graceful_shutdown):parser.error('--generation-metrics requires an unchanged helper process')
    if options.linux_product_candidate:
        if any(value for name,value in vars(options).items() if name not in ('checkpoint_network','checkpoint_network_config','managed_checkpoint','checkpoint_io_reliability','checkpoint_io_cycles','checkpoint_integrity_recovery','checkpoint_cold_lifecycle','checkpoint_cold_contained_recovery','checkpoint_cold_launch_recovery','checkpoint_cold_disposal','checkpoint_cold_recovery','checkpoint_prelaunch_refusal','checkpoint_dead_resume','checkpoint_file_io','idle_wake','preview_idle','checkpoint_resume_ack','preview_gateway','preview_helper','file_stream_integrity','file_stream_replay','file_stream_retention','file_stream_faults','browser_file_stream','file_stream','resource_envelope','publication_memory_cancel','publication_memory_pressure','node_memory_pressure','runtime_install_policy','generation_metrics','linux_product_candidate','guest_files_api','guest_pty','terminal_relay','browser_terminal','terminal_gateway_crash','terminal_node_crash','terminal_guest_crash','helper_crash_recovery','graceful_shutdown','paired_snapshots','snapshot_initrd','snapshot_publication','publication_worker_crash','publication_cancellation','publication_managed_restore','publication_import_abort')):parser.error('--linux-product-candidate permits one of --guest-files-api, --guest-pty, --terminal-relay, --browser-terminal, --terminal-gateway-crash or --terminal-node-crash or --terminal-guest-crash or --helper-crash-recovery or --graceful-shutdown')
        options.runtime_smoke=True;options.restricted_network=True
    if options.desktop_candidate:options.runtime_smoke=True;options.restricted_network=True
    if options.guest_pty and not options.linux_product_candidate:parser.error('--guest-pty requires --linux-product-candidate')
    if sum((options.file_stream,options.guest_pty,options.guest_files_api,options.terminal_relay,options.browser_terminal,options.terminal_gateway_crash,options.terminal_node_crash,options.terminal_guest_crash,options.helper_crash_recovery,options.graceful_shutdown,options.paired_snapshots))>1:parser.error('--guest-pty, --guest-files-api, --terminal-relay, --browser-terminal, --terminal-gateway-crash --terminal-node-crash and --terminal-guest-crash and --helper-crash-recovery and --graceful-shutdown are mutually exclusive')
    if (options.terminal_relay or options.browser_terminal or options.terminal_gateway_crash or options.terminal_node_crash or options.terminal_guest_crash) and not options.linux_product_candidate:parser.error('--terminal-relay/--browser-terminal/--terminal-gateway-crash/--terminal-node-crash/--terminal-guest-crash requires --linux-product-candidate')
    if options.helper_crash_recovery and not options.linux_product_candidate:parser.error('--helper-crash-recovery requires --linux-product-candidate')
    if options.paired_snapshots and (not options.linux_product_candidate or not options.snapshot_initrd):parser.error('--paired-snapshots requires candidate and --snapshot-initrd')
    if options.snapshot_publication and not options.paired_snapshots:parser.error('--snapshot-publication requires --paired-snapshots')
    if options.publication_import_abort and not options.publication_managed_restore:parser.error('--publication-import-abort requires --publication-managed-restore')
    if options.publication_managed_restore and (not options.snapshot_publication or not options.paired_snapshots or options.publication_worker_crash or options.publication_cancellation):parser.error('--publication-managed-restore requires paired publication and excludes crash/cancellation')
    if options.publication_cancellation and (not options.snapshot_publication or options.publication_worker_crash):parser.error('--publication-cancellation requires publication and excludes worker crash')
    if options.publication_worker_crash and not options.snapshot_publication:parser.error('--publication-worker-crash requires --snapshot-publication')
    if options.snapshot_initrd and not (options.paired_snapshots or options.managed_checkpoint):parser.error('--snapshot-initrd requires --paired-snapshots')
    if options.graceful_shutdown and not options.linux_product_candidate:parser.error('--graceful-shutdown requires --linux-product-candidate')
    if options.guest_files_api and not options.linux_product_candidate:parser.error('--guest-files-api requires --linux-product-candidate')
    if options.managed_forwarding_reboot=='resume':
        require(options.checkpoint,'Resume requires an owned checkpoint')
        if any(value for name,value in vars(options).items() if name not in ('managed_forwarding_reboot','checkpoint')):parser.error('Reboot resume is a standalone mode')
        from managed_forwarding_reboot import resume
        return resume(options.checkpoint,BIN)
    if options.checkpoint:parser.error('--checkpoint is only for reboot resume')
    if options.managed_forwarding_reboot=='prepare':
        if any(value for name,value in vars(options).items() if name!='managed_forwarding_reboot'):parser.error('Reboot prepare is a standalone mode')
        for flag in ('runtime_smoke','restricted_network','auto_qualification','readiness_policy','machine_admission','command_delivery','persistent_runtime','runtime_reconciliation'):
            setattr(options,flag,True)
    if options.fleet_qualification and (not options.concurrent_runtime or options.browser_machine_ui or options.user_cli):parser.error('--fleet-qualification requires concurrent runtime and excludes UI/CLI fixtures')
    if options.explicit_runtime_profile and not options.concurrent_runtime:parser.error('--explicit-runtime-profile requires concurrent runtime')
    if options.guest_exec_api and not options.concurrent_runtime:parser.error('--guest-exec-api requires concurrent runtime')
    if options.guest_exec and not options.concurrent_runtime:parser.error('--guest-exec requires concurrent runtime')
    if options.guest_files and not options.concurrent_runtime:parser.error('--guest-files requires concurrent runtime')
    if options.browser_machine_ui and not options.concurrent_runtime:parser.error('--browser-machine-ui requires concurrent runtime')
    if options.user_cli and not options.concurrent_runtime:parser.error('--user-cli requires concurrent runtime')
    if options.user_cli and options.browser_machine_ui:parser.error('--user-cli and --browser-machine-ui are mutually exclusive')
    if options.concurrent_runtime and not options.running_delete:parser.error('--concurrent-runtime requires running delete')
    if options.running_delete and not options.cold_restart:parser.error('--running-delete requires cold restart')
    if options.cold_restart and not options.lifecycle_controller:parser.error('--cold-restart requires lifecycle controller')
    if options.lifecycle_controller and not options.machine_deletion:parser.error('--lifecycle-controller requires machine deletion')
    if options.machine_deletion and not options.runtime_reconciliation:parser.error('--machine-deletion requires runtime reconciliation')
    if options.runtime_reconciliation and not options.persistent_runtime:parser.error('--runtime-reconciliation requires persistent runtime')
    if options.persistent_runtime and not options.command_delivery:parser.error('--persistent-runtime requires command delivery')
    if options.command_delivery and not options.machine_admission:parser.error('--command-delivery requires machine admission')
    if options.auto_qualification and not (options.runtime_smoke and options.restricted_network):parser.error('--auto-qualification requires restricted runtime smoke')
    if options.machine_admission and not options.readiness_policy:parser.error('--machine-admission requires readiness policy')
    if options.qualification_fencing and not options.qualification_recovery:parser.error('--qualification-fencing requires qualification recovery')
    if options.qualification_recovery and not options.auto_qualification:parser.error('--qualification-recovery requires automatic qualification')
    if options.journal_inspection and not options.runtime_smoke:parser.error('--journal-inspection requires runtime smoke')
    if options.readiness_policy and not options.auto_qualification:parser.error('--readiness-policy requires automatic qualification')
    if options.auto_qualification and options.qualification:parser.error('Choose automatic or manually driven qualification')
    if options.qualification and not (options.runtime_smoke and options.restricted_network):parser.error('--qualification requires restricted runtime smoke')
    if options.restricted_network and not options.runtime_smoke:parser.error('--restricted-network requires --runtime-smoke')
    runtime_fixture=None
    persistent_cgroup=None
    persistent_runtime_safe=True
    persistent_helper_config=None
    persistent_helper_original=None
    try:
        require_lab()
    except (OSError, RuntimeError) as error:
        raise RuntimeError('Wrong host or user: '+str(error)) from error
    require_lab_storage(Path('/var/lib/agents-cloud'))
    require_lab_storage(REPORTS)
    require_lab_storage(Path('/var/lib/agents-cloud/runs'))
    if android_config and android_config.get('api_only'):
        from android_api_fixture import preflight as android_api_preflight
        android_api_preflight()
    if options.managed_checkpoint:
        if options.idle_wake:
            from idle_wake_fixture import preflight_storage
        else:
            from managed_checkpoint_fixture import preflight_storage
        preflight_storage()
    network_config=None
    if options.checkpoint_network:
        from checkpoint_network_config import load as load_network_config
        network_config=load_network_config(options.checkpoint_network_config,BIN)
        from qualification_provenance_fixture import verify_binary
        verify_binary(network_config,BIN)
    dsn, pg = lab_database_environment()
    owned_paths = [Path('/opt/shapebox-services'), Path('/etc/shapebox-services'),
                   Path('/var/lib/agents-cloud/service-agent'), Path('/var/lib/agents-cloud/service-install'), Path('/var/lib/shapebox-node')]
    unit_path = Path('/etc/systemd/system/shapebox-node.service')
    helper_unit = Path('/etc/systemd/system/shapebox-helper.service')
    require_empty_installation(owned_paths)
    if options.managed_checkpoint or options.preview_gateway or options.preview_helper or options.desktop_candidate or options.file_stream or options.browser_file_stream:
        from desktop_fixture import forwarding_preflight
        forwarding_preflight()
    deferred_cleanup=False
    forwarding_original=None
    applied = False
    account_created = False
    group_created = False
    import grp
    # Reserve a free loopback port; admission fails if another process takes it.
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    origin = ('https://console.control.test:' if preview_mode else 'https://127.0.0.1:') + str(port)
    preview_base_origin=None
    preview_port=None
    if preview_mode:
        with socket.socket() as preview_sock:
            preview_sock.bind(('127.0.0.1',0))
            preview_port=preview_sock.getsockname()[1]
        require(preview_port != port,'Preview listener must use a distinct port')
        preview_base_origin='https://preview.test:'+str(preview_port)
    hosts_guard=None
    ident = 'service-split-' + secrets.token_hex(6)
    work, report = BASE / ident, REPORTS / ident
    work.mkdir(mode=0o700)
    report.mkdir(mode=0o700)
    schema = 'node_smoke_' + secrets.token_hex(6)
    result = {'id': ident, 'passed': False, 'scope': 'isolated VM installed natural idle and maximum-runtime checkpoint acceptance' if options.idle_wake else 'isolated VM installed desktop runtime and browser acceptance' if options.desktop_candidate else 'isolated VM Linux microVM artifact policy readiness' if options.readiness_policy else 'isolated VM unprivileged agent and root helper services; no Ready qualification',
              'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'binary_sha256': {name: hashlib.sha256((BIN / name).read_bytes()).hexdigest()
                                for name in ('control-plane', 'shapebox', 'node-agent')}}
    if network_config is not None:
        from checkpoint_network_config import public_provenance
        result['checkpoint_network_inputs']=public_provenance(network_config)
        result['binary_sha256'].update(network_config['binary_sha256'])
    if options.publication_worker_crash or options.publication_cancellation or options.publication_memory_pressure or options.publication_memory_cancel:
        result['publication_observer_binary_sha256']=hashlib.sha256((BIN/'lab-publication-observe').read_bytes()).hexdigest()
    if options.publication_cancellation or options.publication_memory_cancel:
        result['publication_cancel_cleanup_binary_sha256']=hashlib.sha256((BIN/'lab-publication-cancel-cleanup').read_bytes()).hexdigest()
    process, service_log, created = None, None, False
    started = time.monotonic()

    def command(*args, check=True):
        completed = subprocess.run(args, capture_output=True, timeout=45)
        if check:
            if completed.returncode != 0:
                result.setdefault('command_failures', []).append({'program': Path(args[0]).name, 'exit_code': completed.returncode, 'stderr': completed.stderr.decode(errors='replace')[:2048]})
            require(completed.returncode == 0, 'Scoped command failed: ' + Path(args[0]).name)
        return completed.returncode

    def private(name, data):
        path = work / name
        with open(path, 'xb') as stream:
            os.chmod(path, 0o600)
            stream.write(data if isinstance(data, bytes) else data.encode())
        return path

    def sql(statement):
        proc = subprocess.run(['psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1', '-c', statement], env=pg,
                              capture_output=True, timeout=15)
        require(proc.returncode == 0, 'Owned test schema operation failed')
        require(len(proc.stdout) <= 65536, 'Owned test schema result exceeds bound')
        return proc.stdout.decode('utf-8')

    if options.checkpoint_resume_ack:
        (work/'checkpoint-ack').mkdir(mode=0o700)
        result['checkpoint_ack_lab_server']={'path':str(BIN/'checkpoint-ack-control-plane'),'sha256':hashlib.sha256((BIN/'checkpoint-ack-control-plane').read_bytes()).hexdigest(),'lab_only':True}

    def launch():
        nonlocal process
        process = subprocess.Popen([str(BIN / ('checkpoint-ack-control-plane' if options.checkpoint_resume_ack else 'control-plane')), '--config', str(work / 'server.json')]+(['--checkpoint-ack-directory',str(work/'checkpoint-ack')] if options.checkpoint_resume_ack else [])+(['-terminal-relay'] if options.idle_wake or options.terminal_relay or options.browser_terminal or options.terminal_gateway_crash or options.terminal_node_crash or options.terminal_guest_crash else [])+(['--preview'] if preview_mode else [])+(['--desktop-relay'] if android_config or options.desktop_candidate else [])+file_transfer_control_plane_flags(options, android=android_config is not None),
                                   stdout=service_log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(process.poll() is None, 'Control plane exited during startup')
            try:
                if request('/healthz')[0] == 200:
                    return
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(.1)
        raise RuntimeError('Control plane readiness timeout')

    def restart_gateway():
        # Only this fixture's live Popen child is eligible for the crash. Never
        # locate a target by name, kill a process group, or restart a host unit.
        require(options.terminal_gateway_crash, 'Gateway crash mode is not enabled')
        require('gateway_crash_process' not in result, 'Owned gateway crash already attempted')
        require(process is not None and process.poll() is None, 'Owned gateway is not live')
        before_config=hashlib.sha256((work/'server.json').read_bytes()).digest()
        def owned_pid(unit):
            value=int(subprocess.check_output(['systemctl','show',unit,'--property=MainPID','--value'],text=True,timeout=5))
            require(value>0, 'Owned runtime service is absent')
            return value
        before_node=owned_pid('shapebox-node.service')
        before_helper=owned_pid('shapebox-helper.service')
        old_pid=process.pid
        attempt={'old_pid':old_pid,'stage':'killing_owned_gateway','completed':False}
        result['gateway_crash_process']=attempt
        process.kill()
        old_exit=process.wait(timeout=5)
        attempt.update(old_exit_code=old_exit,stage='starting_replacement')
        require(old_exit==-9, 'Owned gateway did not exit from SIGKILL')
        launch()
        attempt['new_pid']=process.pid
        require(process.pid!=old_pid and process.poll() is None, 'Gateway replacement identity invalid')
        require(hashlib.sha256((work/'server.json').read_bytes()).digest()==before_config, 'Gateway configuration changed')
        require(owned_pid('shapebox-node.service')==before_node and owned_pid('shapebox-helper.service')==before_helper, 'Runtime services restarted during gateway crash')
        attempt.update(completed=True,stage='replacement_ready')
        return dict(old_pid=old_pid,new_pid=process.pid,old_exit_code=old_exit,
                    old_process_killed=True,replacement_ready=True,same_config=True,
                    node_process_preserved=True,helper_process_preserved=True)

    def restart_node(after_exit=None):
        require(options.terminal_node_crash or options.checkpoint_resume_ack, 'Node crash mode is not enabled')
        require('node_crash_process' not in result, 'Owned node crash already attempted')
        require(process is not None and process.poll() is None, 'Owned gateway is not live')
        require(hasattr(os,'pidfd_open') and hasattr(signal,'pidfd_send_signal'), 'Exact process signaling unavailable')
        unit='shapebox-node.service'
        properties=('MainPID','FragmentPath','DropInPaths','ActiveState','SubState','Restart','RestartUSec','NRestarts','ExecMainCode','ExecMainStatus')
        def inspect_node():
            output=subprocess.check_output(['systemctl','show',unit,*['--property='+p for p in properties]],text=True,timeout=5)
            return dict(line.split('=',1) for line in output.splitlines() if '=' in line)
        def verify_owned(state):
            require(state['FragmentPath']=='/etc/systemd/system/'+unit and not state['DropInPaths'], 'Node unit ownership differs')
            require(state['ActiveState']=='active' and state['SubState']=='running', 'Owned node is not running')
            require(state['Restart']=='on-failure' and state['RestartUSec']=='10s', 'Owned restart policy differs')
            pid=int(state['MainPID']); require(pid>0,'Owned node PID absent')
            expected=Path('/opt/shapebox-services/releases')/result['binary_sha256']['node-agent']/'node-agent'
            require(Path('/proc/'+str(pid)+'/exe').resolve()==expected.resolve(), 'Node executable differs from owned release')
            fields=dict(line.split(':',1) for line in Path('/proc/'+str(pid)+'/status').read_text().splitlines() if ':' in line)
            require(set(fields['Uid'].split())=={'61002'} and int(fields['CapEff'].strip(),16)==0,'Node identity or capabilities differ')
            return pid
        before=inspect_node();old_pid=verify_owned(before)
        restarts_before=int(before['NRestarts']);require(restarts_before>=0,'Invalid restart count')
        helper_before=int(subprocess.check_output(['systemctl','show','shapebox-helper.service','--property=MainPID','--value'],text=True,timeout=5))
        require(helper_before>0,'Owned helper absent')
        gateway_before=process.pid
        protected=[work/'server.json',Path('/etc/shapebox-services/node.json'),Path('/etc/systemd/system')/unit]
        hashes=[hashlib.sha256(p.read_bytes()).digest() for p in protected]
        attempt={'old_pid':old_pid,'stage':'killing_owned_node','completed':False,'restarts_before':restarts_before}
        result['node_crash_process']=attempt
        descriptor=os.pidfd_open(old_pid)
        try:
            require(verify_owned(inspect_node())==old_pid,'Owned node changed before signal')
            signal.pidfd_send_signal(descriptor,signal.SIGKILL)
            require(bool(select.select([descriptor],[],[],5)[0]),'Owned node did not exit')
            if after_exit is not None:
                require(options.checkpoint_resume_ack, 'Checkpoint exit callback outside ACK mode')
                after_exit()
        finally:
            os.close(descriptor)
        end=time.monotonic()+5
        while time.monotonic()<end:
            killed=inspect_node()
            if killed['ExecMainCode']=='2' and killed['ExecMainStatus']=='9':break
            time.sleep(.05)
        else:raise RuntimeError('Systemd did not confirm owned SIGKILL')
        attempt.update(stage='awaiting_automatic_restart',old_exec_main_code=2,old_exec_main_status=9)
        end=time.monotonic()+45
        while time.monotonic()<end:
            after=inspect_node()
            if after['ActiveState']=='active' and after['SubState']=='running' and int(after['MainPID']) not in (0,old_pid):
                # Type=simple may publish the child PID before exec/credential
                # setup completes. Readiness still requires every identity guard.
                try:
                    new_pid=verify_owned(after)
                except (RuntimeError,FileNotFoundError,ProcessLookupError):
                    pass
                else:
                    break
            time.sleep(.1)
        else:raise RuntimeError('Owned node did not restart with its verified identity')
        restarts_after=int(after['NRestarts'])
        attempt.update(new_pid=new_pid,restarts_after=restarts_after)
        require(restarts_after==restarts_before+1,'Unexpected automatic restart count')
        require(process.poll() is None and process.pid==gateway_before,'Gateway changed during node crash')
        helper_after=int(subprocess.check_output(['systemctl','show','shapebox-helper.service','--property=MainPID','--value'],text=True,timeout=5))
        require(helper_after==helper_before,'Helper changed during node crash')
        require([hashlib.sha256(p.read_bytes()).digest() for p in protected]==hashes,'Owned configuration changed')
        attempt.update(completed=True,stage='replacement_ready',new_pid=new_pid,restarts_after=restarts_after)
        return dict(old_pid=old_pid,new_pid=new_pid,old_exec_main_code=2,old_exec_main_status=9,
                    restarts_before=restarts_before,restarts_after=restarts_after,
                    old_process_killed=True,replacement_ready=True,automatic_restart=True,same_config=True,
                    gateway_process_preserved=True,helper_process_preserved=True,unprivileged_identity_preserved=True)

    def pressure_node():
        require(options.node_memory_pressure and options.runtime_install_policy,'Memory pressure mode is not enabled')
        require(process is not None and process.poll() is None,'Owned gateway unavailable')
        from node_memory_recovery import recover
        attempt=result.setdefault('node_memory_pressure',{})
        expected=Path('/opt/shapebox-services/releases')/result['binary_sha256']['node-agent']/'node-agent'
        return recover(work=work,expected_node_exe=expected,gateway_pid=process.pid,progress=attempt)

    def recover_helper(proofs,progress,deadline):
        require(options.helper_crash_recovery,'Helper crash mode is not enabled')
        require('helper_crash_process' not in result,'Owned helper crash already attempted')
        require(process is not None and process.poll() is None,'Owned gateway is absent')
        from helper_crash_fixture import recover
        result['helper_crash_process']=progress
        expected=Path('/opt/shapebox-services/releases')/result['binary_sha256']['node-agent']/'node-agent'
        try:
            return recover(workspace=runtime_fixture.profile['workspace'],proofs=proofs,expected_executable=expected,gateway_pid=process.pid,vmctl=BIN/'shapebox',progress=progress,parent_deadline=deadline)
        except BaseException:
            diagnostic=subprocess.run(['journalctl','-u','shapebox-helper.service','-n','60','--no-pager','--output=short-iso'],capture_output=True,timeout=10)
            progress['helper_failure_journal']=diagnostic.stdout[-16384:].decode(errors='replace')
            raise

    def host_process_identity():
        require(process is not None and process.poll() is None,'Owned gateway absent')
        ids=[process.pid]
        for unit in ('shapebox-node.service','shapebox-helper.service'):
            ids.append(int(subprocess.check_output(['systemctl','show',unit,'--property=MainPID','--value'],text=True,timeout=5)))
        require(all(pid>0 for pid in ids),'Owned host process absent')
        return [(pid,Path('/proc/'+str(pid)+'/stat').read_text().rsplit(') ',1)[1].split()[19]) for pid in ids]

    def stop():
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise RuntimeError('Control plane required forced cleanup')

    try:
        if preview_mode:
            from preview_gateway_fixture import HostsGuard
            hosts_guard=HostsGuard(work,ident)
            hosts_guard.install()
        command('groupadd','--system','--gid','61002','shapebox');group_created=True
        command('useradd','--system','--uid','61002','--gid','61002','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin','shapebox');account_created=True
        sql('CREATE SCHEMA ' + schema)
        created = True
        query = urllib.parse.parse_qs(dsn.query)
        query['search_path'] = [schema]
        private('database.url', urllib.parse.urlunsplit(dsn._replace(query=urllib.parse.urlencode(query, doseq=True))))
        command(str(BIN / 'shapebox'), 'node-ca-init', '--directory', str(work / 'issuer'))
        command('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(work / 'tls-key.pem'),
                '-out', str(work / 'tls.pem'), '-days', '1', '-subj', '/CN=isolated-node-lab',
                '-addext', 'subjectAltName=IP:127.0.0.1,DNS:console.control.test,DNS:*.preview.test' if preview_mode else 'subjectAltName=IP:127.0.0.1')
        (work / 'tls-key.pem').chmod(0o600)
        cfg = {'listen': '127.0.0.1:' + str(port), 'external_origin': origin,
               'database_url_file': str(work / 'database.url'), 'tls_cert_file': str(work / 'tls.pem'),
               'tls_key_file': str(work / 'tls-key.pem'), 'node_ca_cert_file': str(work / 'issuer/ca.pem'),
               'node_ca_key_file': str(work / 'issuer/ca-key.pem')}
        if preview_mode:
            cfg['preview']={'listen':'127.0.0.1:'+str(preview_port),'base_origin':preview_base_origin,'tls_cert_file':str(work/'tls.pem'),'tls_key_file':str(work/'tls-key.pem')}
        configure_execution_signer(options,work,cfg,command)
        publication_destination=None
        if options.snapshot_publication:
            # Field order matches publicationconfig.Destination's canonical Go JSON.
            publication_destination={'version':1,'id':'local-lab-'+ident,'scope':'local',
                'endpoint':'http://127.0.0.1:8333','bucket':'ac-snapshot-lab',
                'prefix':'publication-worker/'+ident,'region':'us-east-1',
                'allow_loopback_http':True,'contract':'s3-conditional-sha256-v1'}
            destination_sha=hashlib.sha256(json.dumps(publication_destination,separators=(',',':')).encode()).hexdigest()
            cfg.update(publication_backend_id=publication_destination['id'],publication_backend_sha256=destination_sha,publication_backend_scope='local')
        private('server.json', json.dumps(cfg))
        command(str(BIN / 'shapebox'), 'bootstrap', '--config', str(work / 'server.json'),
                '--token-file', str(work / 'bootstrap.token'))
        context = ssl.create_default_context(cafile=str(work / 'tls.pem'))
        jar = http.cookiejar.CookieJar()
        browser = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar))
        machine = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
        csrf = ''

        def request(path, body=None, admin=False, opener=None, omit_csrf=False):
            headers = {}
            if body is not None:
                headers['Content-Type'] = 'application/json'
                if admin:
                    headers.update(Origin=origin)
                    if csrf and not omit_csrf:
                        headers['X-CSRF-Token'] = csrf
            req = urllib.request.Request(origin + path, data=None if body is None else json.dumps(body).encode(), headers=headers)
            try:
                response = (opener or browser).open(req, timeout=15)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                limit = response_limit(path, body, options.managed_checkpoint)
                data = response.read(limit + 1)
                require(len(data) <= limit, 'Response bound exceeded')
                return response.status, json.loads(data) if data else {}

        service_log = open(report / 'service.log', 'wb')
        launch()
        first_pid = process.pid
        browser_password = secrets.token_urlsafe(24)
        status, session = request('/v1/bootstrap', {'token': (work / 'bootstrap.token').read_text().strip(),
            'email': 'node-lab@example.test', 'password': browser_password, 'project': 'Node lab'}, admin=True)
        require(status == 200, 'Browser bootstrap failed')
        csrf = session['csrf']
        status, ticket = request('/v1/node-enrollments', {'pool': 'lab', 'key': ident, 'ttl_seconds': 600}, admin=True)
        require(status == 200 and ticket['token_available'], 'Ticket issue failed')
        status, replay = request('/v1/node-enrollments', {'pool': 'lab', 'key': ident, 'ttl_seconds': 600}, admin=True)
        require(status == 200 and replay['id'] == ticket['id'] and not replay['token_available'] and not replay['token'], 'Ticket reissue on replay')
        result['ticket_metadata_replay'] = True
        private('ticket', ticket['token'])
        node_cfg = {'server_url': origin, 'server_ca_file': str(work / 'tls.pem'),
                    'node_ca_file': str(work / 'issuer/ca.pem'), 'ticket_file': str(work / 'ticket'),
                    'state_directory': '/var/lib/agents-cloud/service-agent'}
        if options.guest_exec_api:node_cfg['exec_reconciliation']=True
        if options.runtime_reconciliation:node_cfg['runtime_reconciliation']=True
        if options.auto_qualification:node_cfg.update({'auto_qualification':True,'helper_socket':'/run/shapebox-helper/helper.sock'})
        if options.runtime_install_policy:
            reserved=ticket.get('reserved_node_id','')
            require(len(reserved)==32 and all(c in '0123456789abcdef' for c in reserved),'Ticket has no reserved runtime identity')
            require(replay.get('reserved_node_id')==reserved,'Ticket replay changed reserved identity')
            require(request('/v1/nodes')[1].get('nodes')==[],'Ticket reservation created a node')
            node_cfg.update(expected_node_id=reserved,auto_qualification=True,helper_socket='/run/shapebox-helper/helper.sock',lifecycle_reconciliation=True,runtime_reconciliation=True,exec_reconciliation=True)
        if options.idle_wake:node_cfg['terminal_relay']=True
        if preview_mode:node_cfg['preview_relay']=True
        if android_config or options.desktop_candidate:node_cfg['desktop_relay']=True
        node_cfg.update(file_transfer_node_flags(options, android=android_config is not None))
        if options.runtime_install_policy and options.snapshot_publication:
            from linux_product_fixture import prepare_publication_backend
            node_cfg.update(publication_reconciliation=True,publication_backend_file=prepare_publication_backend(publication_destination,None,work))
        private('node.json', json.dumps(node_cfg))
        install_cfg = {'data_dir': '/var/lib/agents-cloud', 'artifacts': [
            {'kind': 'node-agent', 'path': str(BIN / 'node-agent'),
             'sha256': hashlib.sha256((BIN / 'node-agent').read_bytes()).hexdigest()}],
            'node_config_file': str(work / 'node.json'), 'min_memory_bytes': 1024**3,
            'min_disk_bytes': 4 * 1024**3, 'enable_service': options.managed_forwarding_reboot=='prepare'}
        private('preflight.json', json.dumps(install_cfg))
        split_config={'installer':install_cfg,'helper_preflight_file':str(work/'preflight.json')}
        if options.node_memory_policy:split_config['resource_policy']=lab_node_memory_policy()
        if options.runtime_smoke:
            from managed_smoke import ManagedSmoke
            runtime_fixture=ManagedSmoke(ident,BIN/'guest-agent',options.restricted_network)
            split_config['smoke_profile_file']=runtime_fixture.prepare()
            if options.desktop_candidate:
                from desktop_fixture import prepare as prepare_desktop
                candidate_provenance=prepare_desktop(runtime_fixture,options.desktop_candidate)
            if options.linux_product_candidate:
                from linux_product_fixture import prepare as prepare_linux_product
                if android_config is not None:
                    if android_config.get('api_only'):
                        from android_api_fixture import prepare as prepare_android
                    else:
                        from android_managed_fixture import prepare as prepare_android
                    candidate_provenance=prepare_android(runtime_fixture,android_config)
                else:candidate_provenance=prepare_linux_product(runtime_fixture,options.linux_product_candidate)
                if options.checkpoint_network:
                    from checkpoint_network_config import PROFILE
                    require(json.loads((Path(options.linux_product_candidate)/'build-manifest.json').read_text()).get('network_rebind_profile')==PROFILE,'Candidate lacks exact network rebind profile')

                if options.preview_helper or preview_mode:
                    require(json.loads((Path(options.linux_product_candidate)/'build-manifest.json').read_text()).get('preview_ports')==[8080],'Candidate lacks exact preview declaration')
                    runtime_fixture.profile['preview_ports']=[8080]
                    preview_profile=runtime_fixture.root/'profile.json'
                    preview_profile.write_text(json.dumps(runtime_fixture.profile))
                    preview_profile.chmod(0o600)
                if options.paired_snapshots or options.managed_checkpoint:
                    from paired_snapshot_fixture import prepare_initrd
                    candidate_provenance['initrd']=prepare_initrd(
                        runtime_fixture, options.snapshot_initrd,
                        expected_sha256=android_config['initrd_sha256'] if android_config is not None else None)
        if options.runtime_install_policy:
            import base64
            from runtime_install_fixture import runtime_contract
            pub=subprocess.check_output(['openssl','pkey','-in',str(work/'execution-key.pem'),'-pubout','-outform','DER'],timeout=10)
            require(len(pub)==44,'Unexpected execution key')
            public_key=base64.urlsafe_b64encode(pub[-32:]).decode().rstrip('=')
            private('runtime-trust.json',json.dumps({'node_id':reserved,'public_key':public_key}))
            split_config.update(runtime=runtime_contract(str(work/'runtime-trust.json'),options.paired_snapshots,managed_checkpoint=options.managed_checkpoint,idle_wake=options.idle_wake),resource_policy=lab_node_memory_policy())
            if options.desktop_candidate:
                from desktop_fixture import runtime_contract as desktop_runtime_contract
                split_config['runtime']=desktop_runtime_contract(str(work/'runtime-trust.json'))
            split_config['resource_policy']['host']['runtime_budget_bytes']=6<<30
            if android_config is not None:
                if android_config.get('api_only'):
                    from android_api_fixture import runtime_contract as android_contract
                    split_config['runtime']=android_contract(str(work/'runtime-trust.json'))
                    split_config['resource_policy']['host']['runtime_budget_bytes']=12<<30
                    split_config['resource_envelope']=True
                else:
                    from android_managed_fixture import runtime_contract as android_contract
                    split_config['runtime']=android_contract(str(work/'runtime-trust.json'),android_config['cycles'])
                    split_config['resource_policy']['host']['runtime_budget_bytes']=20<<30
            if options.resource_envelope or options.checkpoint_network:
                from resource_envelope_fixture import configure_installer
                configure_installer(split_config)
            if options.snapshot_publication:split_config['publication']={'backend_file':str(work/'publication-backend.json')}
        if options.managed_forwarding_reboot=='prepare':split_config['managed_ipv4_forwarding']=True
        if options.managed_checkpoint or options.preview_gateway or options.preview_helper or options.desktop_candidate or options.file_stream or options.browser_file_stream:
            from desktop_fixture import configure_forwarding
            configure_forwarding(split_config)
        private('installer.json',json.dumps(split_config))
        if options.managed_forwarding_reboot=='prepare':
            from managed_forwarding_reboot import establish_zero
            forwarding_original=establish_zero(dict(globals(),**locals()))
        command(str(BIN / 'shapebox'), 'node', 'service-plan', '--config', str(work / 'installer.json'), '--output', str(work / 'apply-plan.json'))
        plan = json.loads((work / 'apply-plan.json').read_text())
        if options.managed_checkpoint or options.preview_gateway or options.preview_helper or options.desktop_candidate or options.file_stream or options.browser_file_stream:
            from desktop_fixture import record_forwarding
            record_forwarding(plan,work)
        # A foreign fixed root must be rejected before recording or applying changes.
        foreign=Path('/etc/shapebox-services');foreign.mkdir(mode=0o700)
        sentinel=foreign/'foreign';sentinel.write_text('preserve this foreign installation')
        try:
            require(command(str(BIN/'shapebox'),'node','service-apply','--plan',str(work/'apply-plan.json'),check=False)!=0,'Foreign installation adopted')
            require(sentinel.read_text()=='preserve this foreign installation' and not Path('/var/lib/agents-cloud/service-install').exists(),'Foreign refusal mutated state')
            result['foreign_root_preserved_before_apply']=True
        finally:sentinel.unlink();foreign.rmdir()
        command(str(BIN / 'shapebox'), 'node', 'service-apply', '--plan', str(work / 'apply-plan.json'))
        installation_paths = list(owned_paths)
        if options.managed_checkpoint:
            installation_paths.extend([runtime_fixture.root, runtime_fixture.root/'runtime'])
        installation = installed_identity(plan, installation_paths, unit_path, helper_unit)
        applied = True
        if runtime_fixture is not None:
            delegated=runtime_fixture.cgroup_root
            deadline=time.monotonic()+10
            while time.monotonic()<deadline and not (delegated/'persistent').is_dir():time.sleep(.1)
            observed={}
            for name in ('','smoke','persistent'):
                path=delegated/name
                require(path.is_dir(),'Delegated cgroup path missing')
                controllers=set((path/'cgroup.subtree_control').read_text().split())
                require({'cpu','memory','pids'}.issubset(controllers),'Delegated controllers missing')
                observed[name or 'root']=sorted(controllers)
            control_group=subprocess.check_output(['systemctl','show','shapebox-helper.service','--property=ControlGroup','--value'],text=True,timeout=10).strip()
            require(str(delegated)=='/sys/fs/cgroup'+control_group,'Systemd delegated path mismatch')
            require(not (delegated/'cgroup.procs').read_text().strip(),'Delegated root contains processes')
            result['delegated_cgroups']={'root':str(delegated),'controllers':observed,'control_group':control_group,'harness_root_controller_writes':False}
        result['plan_sha256'] = plan['plan_sha256']
        result['unit_sha256'] = hashlib.sha256(unit_path.read_bytes()).hexdigest()
        def unit_pid():
            completed = subprocess.run(['systemctl', 'show', 'shapebox-node.service', '--property=MainPID', '--value'], capture_output=True, timeout=10)
            require(completed.returncode == 0, 'Unit PID inspection failed')
            return int(completed.stdout)
        def wait_inventory(sequence):
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                status, inventory = request('/v1/nodes')
                if status == 200 and len(inventory['nodes']) == 1 and inventory['nodes'][0]['sequence'] >= sequence:
                    return inventory
                time.sleep(.1)
            raise RuntimeError('Managed node did not heartbeat')
        wait_inventory(1)
        first_agent_pid = unit_pid()
        helper_pid=int(subprocess.check_output(['systemctl','show','shapebox-helper.service','--property=MainPID','--value'],text=True))
        require(helper_pid>0,'Helper service absent')
        def proc_fields(pid):
            return dict(line.split(':',1) for line in Path('/proc/'+str(pid)+'/status').read_text().splitlines() if ':' in line)
        fields=proc_fields(first_agent_pid)
        require(set(fields['Uid'].split())=={'61002'} and int(fields['CapEff'].strip(),16)==0,'Agent retained privileges')
        helper_fields=proc_fields(helper_pid)
        require(set(helper_fields['Uid'].split())=={'0'},'Helper not root')
        result['helper_process_context']={'effective_capabilities':helper_fields['CapEff'].strip(),'bounding_capabilities':helper_fields['CapBnd'].strip(),'seccomp':helper_fields.get('Seccomp','').strip(),'mount_namespace':os.readlink('/proc/'+str(helper_pid)+'/ns/mnt'),'kernel':os.uname().release}
        if options.publication_managed_restore:
            require(int(helper_fields['CapEff'].strip(),16)&(1<<2),'Managed restore helper lacks direct unnamed-link capability')
            result['helper_process_context']['cap_dac_read_search']=True

        require(Path('/var/lib/agents-cloud').stat().st_mode&0o777==0o700,'Data root permissions widened')
        result['agent_uid']=61002;result['agent_effective_capabilities']=0;result['helper_uid']=0;result['data_root_mode']='0700'
        def as_agent(*args):
            def demote():os.setgroups([61002]);os.setgid(61002);os.setuid(61002)
            return subprocess.run(args,capture_output=True,timeout=130,preexec_fn=demote,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C"})
        for protected in ['/etc/shapebox-services',str(work/'ticket'),'/var/lib/agents-cloud']:
            require(as_agent('/usr/bin/test','-r',protected).returncode!=0,'Agent can read root-only input')
        result['root_inputs_denied']=True
        installed=Path('/opt/shapebox-services/releases')/result['binary_sha256']['node-agent']/'node-agent'
        doctor=as_agent(str(installed),'doctor','--helper-socket','/run/shapebox-helper/helper.sock')
        require(doctor.returncode==0,'Dedicated agent cannot authenticate helper')
        def other_uid():os.setgroups([61002]);os.setgid(61002);os.setuid(61003)
        denied=subprocess.run([str(installed),'doctor','--helper-socket','/run/shapebox-helper/helper.sock'],capture_output=True,timeout=10,preexec_fn=other_uid,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C"})
        require(denied.returncode!=0,'Other UID with socket group was accepted')
        result['exact_helper_peer_uid_verified']=True

        # Qualification removes its transient interfaces before strict forwarding replay.
        if options.auto_qualification or options.desktop_candidate or options.managed_checkpoint:
            deadline=time.monotonic()+(180 if options.desktop_candidate or options.managed_checkpoint else 40)
            while time.monotonic()<deadline:
                current=json.loads(Path('/var/lib/agents-cloud/service-agent/identity.json').read_text())
                if current.get('qualification',{}).get('accepted'):break
                time.sleep(.1)
            else:raise RuntimeError('Automatic qualification did not complete')
            result['automatic_qualification']=current['qualification']
        require(first_agent_pid > 0, 'No managed agent PID')
        command(str(BIN / 'shapebox'), 'node', 'service-apply', '--plan', str(work / 'apply-plan.json'))
        require(unit_pid() == first_agent_pid, 'Repeated apply restarted healthy node')
        result['repeat_apply_preserved_service_pid'] = first_agent_pid
        if options.node_memory_policy:result['node_memory_policy']=verify_lab_node_memory(command,work/'apply-plan.json',unit_pid)
        enabled = subprocess.run(['systemctl', 'is-enabled', 'shapebox-node.service'], capture_output=True, timeout=10)
        require(enabled.stdout.strip() == (b'enabled' if options.managed_forwarding_reboot=='prepare' else b'disabled'), 'Service enablement differs from plan')
        result['enable_policy_preserved'] = True
        if options.runtime_install_policy:
            from runtime_install_fixture import installed_configuration_hashes
            installed_runtime_hashes=installed_configuration_hashes()
            if options.snapshot_publication:
                from runtime_install_fixture import publication_credential_identity
                installed_credential_identity=publication_credential_identity()
            require(json.loads(Path('/var/lib/agents-cloud/service-agent/identity.json').read_text())['node_id']==reserved,'Enrolled identity differs from reservation')
        if options.linux_product_candidate or options.desktop_candidate:
            if android_config and android_config.get('api_only'):
                from android_api_fixture import run as run_linux_product
            elif options.desktop_candidate:
                from desktop_fixture import run as run_linux_product
            else:
                from linux_product_fixture import run as run_linux_product
            persistent_cgroup=runtime_fixture.cgroup_root/'persistent'
            result['linux_product_candidate']={'completed':False,'stage':'starting','provenance':candidate_provenance}
            generation_capture=None
            if options.generation_metrics:
                result['generation_metrics']={'scope':'installed-helper aggregate deltas after intentional initial helper restart and before qualification through successful linux product completion; logical bytes and wall time, not physical I/O or performance qualification','completed':False}
                generation_capture=GenerationMetricsCapture(result['binary_sha256']['node-agent'],result['generation_metrics'])
            checkpoint_ack_loss=None
            if options.checkpoint_resume_ack:
                from checkpoint_ack_fixture import ResumeAckLoss
                result['checkpoint_resume_ack']={}
                checkpoint_ack_loss=ResumeAckLoss(work/'checkpoint-ack',restart_node,result['checkpoint_resume_ack'])
            run_linux_product(**({'android_api_policy':split_config['resource_policy']} if android_config and android_config.get('api_only') else {}),android_config=android_config,checkpoint_network_config=network_config,checkpoint_io_reliability=options.checkpoint_io_reliability,checkpoint_io_cycles=options.checkpoint_io_cycles,checkpoint_cold_contained_recovery=options.checkpoint_cold_contained_recovery,checkpoint_integrity_recovery=options.checkpoint_integrity_recovery,checkpoint_cold_lifecycle=options.checkpoint_cold_lifecycle,checkpoint_cold_launch_recovery=options.checkpoint_cold_launch_recovery,checkpoint_cold_disposal=options.checkpoint_cold_disposal,checkpoint_cold_recovery=options.checkpoint_cold_recovery,checkpoint_prelaunch_refusal=options.checkpoint_prelaunch_refusal,checkpoint_dead_resume=options.checkpoint_dead_resume,checkpoint_file_io=options.checkpoint_file_io,preview_idle=options.preview_idle,idle_wake=options.idle_wake,checkpoint_ack_loss=checkpoint_ack_loss,managed_checkpoint=options.managed_checkpoint,work=work,fixture=runtime_fixture,provenance=candidate_provenance,request=lambda path,body=None,omit_csrf=False:request(path,body,admin=True,omit_csrf=omit_csrf),command=command,vmctl=BIN/'shapebox',origin=origin,password=browser_password,ca_file=work/'tls.pem',sql=lambda statement:sql('SET search_path TO '+schema+'; '+statement),progress=result['linux_product_candidate'],preview_helper=options.preview_helper,preview_gateway=options.preview_gateway,preview_base_origin=preview_base_origin,file_stream=options.file_stream,file_stream_faults=options.file_stream_faults,file_stream_retention=options.file_stream_retention,file_stream_replay=options.file_stream_replay,file_stream_integrity=options.file_stream_integrity,**({'retention_node_pid':first_agent_pid,'retention_node_sha256':result['binary_sha256']['node-agent']} if options.file_stream_retention else {}),browser_file_stream=options.browser_file_stream,guest_files_api=options.guest_files_api,guest_pty=options.guest_pty,terminal_relay=options.terminal_relay,browser_terminal=options.browser_terminal,terminal_gateway_crash=options.terminal_gateway_crash,restart_gateway=restart_gateway if options.terminal_gateway_crash else None,terminal_node_crash=options.terminal_node_crash,restart_node=restart_node if options.terminal_node_crash else None,terminal_guest_crash=options.terminal_guest_crash,host_process_identity=host_process_identity if options.terminal_guest_crash else None,helper_crash_recovery=options.helper_crash_recovery,recover_helper=recover_helper if options.helper_crash_recovery else None,graceful_shutdown=options.graceful_shutdown,paired_snapshots=options.paired_snapshots,publication_destination=publication_destination,publication_worker_crash=options.publication_worker_crash,publication_gateway_pid=process.pid if options.publication_worker_crash or options.publication_cancellation or options.publication_import_abort or options.publication_memory_pressure or options.publication_memory_cancel else None,publication_cancellation=options.publication_cancellation,publication_managed_restore=options.publication_managed_restore,publication_import_abort=options.publication_import_abort,after_initial_helper_restart=generation_capture.after_helper_restart if generation_capture else None,preinstalled_runtime=options.runtime_install_policy,node_memory_pressure=pressure_node if options.node_memory_pressure else None,publication_memory_pressure=options.publication_memory_pressure,publication_memory_cancel=options.publication_memory_cancel,qualification_provenance_config=split_config if options.checkpoint_network else None,resource_envelope_config=split_config if options.resource_envelope else None,resource_envelope_gateway_pid=process.pid if options.resource_envelope else None)
            if options.runtime_install_policy:
                from runtime_install_fixture import installed_configuration_hashes,verify_final_runtime_replay
                final_expected_pid=verify_final_runtime_replay(unit_pid,lambda:command(str(BIN/'shapebox'),'node','service-apply','--plan',str(work/'apply-plan.json')),first_agent_pid,pressure_pid=result['linux_product_candidate']['prelaunch_refusal']['node_after']['pid'] if options.checkpoint_prelaunch_refusal else result['linux_product_candidate']['dead_resume_recovery']['node_after']['pid'] if options.checkpoint_dead_resume else result['node_crash_process']['new_pid'] if options.checkpoint_resume_ack else result['node_memory_pressure']['new_pid'] if options.node_memory_pressure else None,paired_snapshots=options.paired_snapshots,resource_envelope=options.resource_envelope)
                require(installed_configuration_hashes()==installed_runtime_hashes,'Runtime installation configuration changed')
                if options.snapshot_publication:
                    require(publication_credential_identity()==installed_credential_identity,'Installed publication credential identity changed')
                    result['publication_service_credentials']={'completed':True,'credential_identity':installed_credential_identity,'installed_before_service_start':True,'generated_backend_unchanged':True,'secret_content_immutability_claimed':False}
                result['runtime_install_policy']={'completed':True,'reserved_node_id':reserved,'node_pid':final_expected_pid,'initial_node_pid':first_agent_pid,'node_replacement_expected':options.checkpoint_prelaunch_refusal or options.checkpoint_dead_resume or options.checkpoint_resume_ack or options.node_memory_pressure or options.paired_snapshots or options.resource_envelope,'intentional_resource_envelope_restart':options.resource_envelope,'intentional_admission_pauses':options.paired_snapshots,'configuration_unchanged':True,'final_replay_preserved_node':True,'memory_max_bytes':256<<20,'runtime_capacity_mib':6144 if android_config and android_config.get('api_only') else 12288 if android_config else 2560 if options.desktop_candidate else 3072,'qualification_reserve_mib':6144 if android_config else 2560 if options.desktop_candidate else 1536,'compressed_v2_qualified':False}
            if options.generation_metrics:
                generation_capture.finish()
            result['passed']=True
            return
        identity = json.loads(Path('/var/lib/agents-cloud/service-agent/identity.json').read_text())
        import base64
        status, retried = request('/v1/node-enrollments/redeem', {'token': ticket['token'],
            'csr_pem': base64.b64decode(identity['csr_pem']).decode()}, opener=machine)
        require(status == 200 and retried['node_id'] == identity['node_id'] and
                retried['certificate_pem'].encode() == base64.b64decode(identity['certificate_pem']), 'CSR replay identity mismatch')
        result['same_csr_exact_certificate_replay'] = True
        status, _ = request('/v1/nodes/heartbeat', {'sequence': 1, 'capabilities': {}}, opener=machine)
        require(status == 401, 'Unauthenticated heartbeat accepted')
        result['missing_client_certificate_denied'] = True
        wait_inventory(1)
        status, inventory = request('/v1/nodes')
        require(status == 200 and len(inventory['nodes']) == 1 and inventory['nodes'][0]['sequence'] == 1 and
                inventory['nodes'][0]['state'] == 'Validating', 'First inventory mismatch')
        result['first_heartbeat'] = inventory['nodes'][0]
        observed=inventory['nodes'][0]['capabilities'].get('helper_observation',{})
        require(observed.get('status')=='available' and observed.get('ready') is False and observed.get('reported_only') is True,'Authenticated helper observation missing')
        result['helper_observation']=observed
        stop()
        launch()
        result['server_restart'] = {'old_pid': first_pid, 'new_pid': process.pid}
        command('systemctl', 'restart', 'shapebox-node.service')
        wait_inventory(2)
        result['service_restart'] = {'old_pid': first_agent_pid, 'new_pid': unit_pid()}
        require(unit_pid() != first_agent_pid, 'Service restart did not change PID')
        after = json.loads(Path('/var/lib/agents-cloud/service-agent/identity.json').read_text())
        require(identity['key_pem'] == after['key_pem'] and identity['certificate_pem'] == after['certificate_pem'] and
                after['sequence'] == 2, 'Agent restart changed identity or lost sequence')
        status, inventory = request('/v1/nodes')
        require(status == 200 and inventory['nodes'][0]['sequence'] == 2 and inventory['nodes'][0]['state'] == 'Validating', 'Restart inventory mismatch')
        result['agent_identity_and_sequence_survived_restart'] = True
        if options.auto_qualification:
            require(after.get('qualification')==identity.get('qualification'),'Automatic qualification progress changed after restart')
            require(inventory['nodes'][0]['linux_smoke_current'],'Restart lost current qualification')
            result['automatic_qualification_restart_preserved']=True

        def recover_delegated_qualification(reason):
            # systemd recreates the service cgroup on helper restart. Its inode
            # is generation evidence, so old qualification must never authorize
            # new work in the replacement delegation. Recover only while empty.
            state_path=Path('/var/lib/agents-cloud/service-agent/identity.json')
            prior=json.loads(state_path.read_text()).get('qualification',{})
            original=unit_path.read_text()
            recovery=oneshot_node_unit(original,'qualification-recover')
            require(recovery!=original,'Delegation recovery command replacement failed')
            command('systemctl','stop','shapebox-node.service')
            try:
                unit_path.write_text(recovery);command('systemctl','daemon-reload')
                command('systemctl','reset-failed','shapebox-node.service',check=False)
                command('systemctl','start','shapebox-node.service')
            finally:
                command('systemctl','stop','shapebox-node.service',check=False)
                unit_path.write_text(original);command('systemctl','daemon-reload')
            require(not json.loads(state_path.read_text()).get('qualification'),'Delegation qualification recovery incomplete')
            command('systemctl','start','shapebox-node.service')
            deadline=time.monotonic()+90
            while time.monotonic()<deadline:
                current=json.loads(state_path.read_text())
                qualification=current.get('qualification',{})
                if qualification.get('accepted'):
                    code,nodes=request('/v1/nodes')
                    if code==200 and nodes['nodes'][0]['linux_smoke_current']:break
                time.sleep(.25)
            else:raise RuntimeError('Replacement delegation qualification failed')
            require(qualification['key']!=prior.get('key'),'Replacement delegation reused qualification identity')
            require(qualification['generation']!=prior.get('generation'),'Helper restart did not change delegated generation')
            result.setdefault('delegated_generation_recovery',[]).append({'reason':reason,'prior_generation':prior.get('generation'),'generation':qualification['generation'],'fresh_challenge':True})
            command('systemctl','stop','shapebox-node.service')
            return current

        if options.persistent_runtime:
            # Install trust before admitting immutable start commands. Restarting
            # afterward would correctly invalidate their generation binding.
            pub=subprocess.check_output(['openssl','pkey','-in',str(work/'execution-key.pem'),'-pubout','-outform','DER'])
            require(len(pub)==44,'Unexpected Ed25519 public key encoding')
            private('runtime-trust.json',json.dumps({'node_id':identity['node_id'],'public_key':base64.urlsafe_b64encode(pub[-32:]).decode().rstrip('=')}))
            persistent_helper_config=Path('/etc/shapebox-services/helper.json')
            persistent_helper_original=persistent_helper_config.read_bytes()
            helper_cfg=json.loads(persistent_helper_original);helper_cfg['runtime_trust_file']=str(work/'runtime-trust.json')
            if options.managed_forwarding_reboot=='prepare':
                helper_cfg['runtime_capacity']={'uid_base':200000,'gid_base':200000,'vcpus':2,'memory_mib':1536,'disk_mib':1536}
                helper_cfg['qualification_reserve']={'vcpus':1,'memory_mib':768,'disk_mib':768}
            persistent_helper_config.write_text(json.dumps(helper_cfg));persistent_helper_config.chmod(0o600)
            command('systemctl','stop','shapebox-node.service')
            command('systemctl','restart','shapebox-helper.service')
            identity=recover_delegated_qualification('runtime trust configuration before admission')

        if options.managed_forwarding_reboot=='prepare':
            from managed_forwarding_reboot import prepare_checkpoint
            prepare_checkpoint(dict(globals(),**locals()))
            deferred_cleanup=True
            return

        if options.readiness_policy:
            approval={'pool':inventory['nodes'][0]['pool'],'key':secrets.token_hex(16),
                      'artifacts':identity['qualification']['receipt']['host_generation']['artifacts']}
            endpoint='/v1/node-artifact-policies'
            require(request(endpoint,approval,admin=True,opener=machine)[0]==401,'Machine request approved policy')
            require(request(endpoint,approval,admin=True,omit_csrf=True)[0]==403,'Policy approval bypassed CSRF')
            status,policy=request(endpoint,approval,admin=True)
            require(status==200,'Artifact approval failed')
            require(request(endpoint,approval,admin=True)==(200,policy),'Approval replay changed')
            status,ready=request('/v1/nodes')
            require(status==200 and ready['nodes'][0]['state']=='Ready' and ready['nodes'][0]['readiness_scope']=='linux_microvm','Approved node not Ready')
            command('systemctl','restart','shapebox-node.service')
            wait_inventory(3)
            status,ready=request('/v1/nodes')
            require(status==200 and ready['nodes'][0]['state']=='Ready','Ready heartbeat failed')
            if options.machine_admission:
                status,projects=request('/v1/projects');require(status==200 and len(projects['projects'])==1,'Project discovery failed')
                project=projects['projects'][0]['id'];node_id=ready['nodes'][0]['id']
                capacity={'vcpus':2,'memory_mib':2048,'disk_mib':8192,'maintenance':False}
                quota={'pool':'lab','machines':3,'vcpus':3,'memory_mib':2304,'disk_mib':2304}
                require(request('/v1/node-capacities/'+node_id,capacity,admin=True)[0]==204,'Capacity configuration failed')
                require(request('/v1/project-quotas/'+project,quota,admin=True)[0]==204,'Quota configuration failed')
                spec={'name':'lab-linux','pool':policy['pool'],'artifact_policy_id':policy['id'],'vcpus':1,'memory_mib':256,'overhead_mib':512,'disk_mib':256,'snapshot_mib':512}
                if options.persistent_runtime:spec.update(memory_mib=256,overhead_mib=512)
                status,template=request('/v1/machine-templates',{'key':secrets.token_hex(16),'spec':spec},admin=True)
                require(status==200,'Template registration failed')
                machines_endpoint='/v1/projects/'+project+'/machines'
                create={'key':secrets.token_hex(16),'template_id':template['template']['id']}
                require(request(machines_endpoint,create,admin=True,omit_csrf=True)[0]==403,'Admission bypassed CSRF')
                status,admitted=request(machines_endpoint,create,admin=True)
                require(status==202 and not admitted['replayed'] and admitted['machine']['observed_state']=='pending' and admitted['machine']['desired_state']=='running','Admission overstated runtime')
                status,replayed_machine=request(machines_endpoint,create,admin=True)
                require(status==202 and replayed_machine['replayed'] and replayed_machine['machine']==admitted['machine'],'Admission replay changed')
                status,second=request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']},admin=True)
                require(status==202,'Second capacity admission failed')
                status,denied=request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']},admin=True)
                require(status==409 and denied.get('error')=='no_capacity','CPU capacity overcommitted')
                smaller=dict(capacity);smaller['vcpus']=1
                require(request('/v1/node-capacities/'+node_id,smaller,admin=True)[0]==409,'Budget decreased below reservation')
                status,listed=request(machines_endpoint);require(status==200 and len(listed['machines'])==2,'Machine inventory mismatch')
                capacity.update(vcpus=3,memory_mib=2304,maintenance=True)
                require(request('/v1/node-capacities/'+node_id,capacity,admin=True)[0]==204,'Maintenance configuration failed')
                require(request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']},admin=True)[0]==409,'Maintenance admitted machine')
                capacity['maintenance']=False
                require(request('/v1/node-capacities/'+node_id,capacity,admin=True)[0]==204,'Maintenance clear failed')
                result['machine_admission']={'template':template,'first':admitted,'second':second,'inventory':listed,'capacity_denied':True,'maintenance_denied':True,'budget_lowering_denied':True,'csrf_required':True}
            if options.command_delivery:
                command('systemctl','stop','shapebox-node.service')
                private('delivery-cert.pem',base64.b64decode(identity['certificate_pem']))
                private('delivery-key.pem',base64.b64decode(identity['key_pem']))
                delivery_context=ssl.create_default_context(cafile=str(work/'tls.pem'))
                delivery_context.load_cert_chain(str(work/'delivery-cert.pem'),str(work/'delivery-key.pem'))
                delivery_client=urllib.request.build_opener(urllib.request.HTTPSHandler(context=delivery_context))
                next_path='/v1/nodes/commands/next';ack_path='/v1/nodes/commands/ack'
                require(request(next_path,{},opener=machine)[0]==401,'Anonymous command delivery accepted')
                status,offered=request(next_path,{},opener=delivery_client)
                require(status==200 and offered.get('command'),'No command offered')
                require(request(next_path,{},opener=delivery_client)==(200,offered),'Lost-response poll changed command')
                original_unit=unit_path.read_text()
                receive_unit=oneshot_node_unit(original_unit,'receive-command')
                require(receive_unit!=original_unit,'Delivery command replacement failed')
                inbox=Path('/var/lib/agents-cloud/service-agent/command-inbox')
                def receive_once():
                    try:
                        unit_path.write_text(receive_unit);command('systemctl','daemon-reload')
                        command('systemctl','start','shapebox-node.service')
                    finally:
                        command('systemctl','stop','shapebox-node.service',check=False)
                        unit_path.write_text(original_unit);command('systemctl','daemon-reload')
                receive_once()
                commands=list(inbox.glob('*.command.json'));receipts=list(inbox.glob('*.receipt.json'))
                require(len(commands)==1 and len(receipts)==1,'First command not durably received')
                first_command=json.loads(commands[0].read_text());first_receipt=json.loads(receipts[0].read_text())
                require(first_command==offered['command'] and first_receipt['executed'] is False and first_receipt['scope']=='assignment_received','Receipt overstated execution')
                # Lost ACK response fixture: command stays durable while local receipt is absent.
                receipts[0].unlink()
                stop();launch()
                receive_once()
                require(json.loads(receipts[0].read_text())==first_receipt,'Lost ACK recovery changed receipt')
                receive_once()
                saved={p.name:p.read_bytes() for p in inbox.iterdir()}
                require(len(saved)==4,'Second command not saved after restart')
                receive_once()
                require(saved=={p.name:p.read_bytes() for p in inbox.iterdir()},'Empty poll changed inbox')
                require(request(next_path,{},opener=delivery_client)==(200,{'command':None}),'Acknowledged command redelivered')
                status,pending=request(machines_endpoint)
                require(status==200 and all(m['observed_state']=='pending' for m in pending['machines']),'Delivery marked runtime running')
                result['command_delivery']={'first_command':first_command,'first_receipt':first_receipt,'commands_received':2,'lost_poll_reply_replayed':True,'lost_ack_reply_recovered':True,'server_and_client_restart_preserved':True,'empty_poll_preserved_inbox':True,'observed_pending':True,'executed':False}
            if options.persistent_runtime:
                persistent_cgroup=runtime_fixture.cgroup_root/'persistent'
                require(persistent_cgroup.is_dir(),'Delegated persistent parent missing')
                require(not any(p.is_dir() for p in persistent_cgroup.iterdir()),'Delegated persistent parent occupied')
                def runtime_once(action,operation):
                    run_unit=oneshot_node_unit(original_unit,'runtime-'+action+' --operation '+operation)
                    try:
                        unit_path.write_text(run_unit);command('systemctl','daemon-reload')
                        command('systemctl','reset-failed','shapebox-node.service',check=False)
                        command('systemctl','start','shapebox-node.service')
                    finally:
                        command('systemctl','stop','shapebox-node.service',check=False)
                        unit_path.write_text(original_unit);command('systemctl','daemon-reload')
                operation=first_command['operation_id']
                runtime_once('start',operation)
                status,running_inventory=request(machines_endpoint)
                current=next(m for m in running_inventory['machines'] if m['operation_id']==operation)
                require(status==200 and current['observed_state']=='running' and current['runtime_current'],'Control plane did not reconcile running guest')
                runtime_dir=Path(runtime_fixture.profile['workspace'])/'persistent'
                started_runtime=json.loads((runtime_dir/(operation+'.started.json')).read_text())
                require(started_runtime['state']=='running' and started_runtime['network_mode']=='isolated_no_nic','Persistent start not running')
                cgroup=persistent_cgroup/operation
                pids_before=(cgroup/'cgroup.procs').read_text().split()
                require(len(pids_before)==1,'Unexpected persistent runtime process membership')
                if options.runtime_reconciliation:
                    report_file=Path('/var/lib/agents-cloud/service-agent/runtime-reports')/(operation+'.json')
                    saved_report=json.loads(report_file.read_text());old_receipt=saved_report.pop('receipt')
                    report_file.write_text(json.dumps(saved_report));report_file.chmod(0o600);os.chown(report_file,61002,61002)
                    stop();launch()
                    reconcile_unit=oneshot_node_unit(original_unit,'runtime-reconcile')
                    try:
                        unit_path.write_text(reconcile_unit);command('systemctl','daemon-reload')
                        command('systemctl','start','shapebox-node.service')
                    finally:
                        command('systemctl','stop','shapebox-node.service',check=False)
                        unit_path.write_text(original_unit);command('systemctl','daemon-reload')
                    replay_status,replayed_report=request('/v1/nodes/commands/observe',saved_report['report'],opener=delivery_client)
                    require(replay_status==200 and replayed_report['replayed'] and replayed_report['receipt']==old_receipt,'Lost observation acknowledgement changed after restart')
                    result['runtime_observation_lost_reply']={'exact_receipt_replayed':True,'server_and_client_restart':True,'report_key':old_receipt['report_key']}
                runtime_once('inspect',operation)
                runtime_once('start',operation)
                require((cgroup/'cgroup.procs').read_text().split()==pids_before,'Start replay changed child identity')
                runtime_once('stop',operation)
                stopped_runtime=json.loads((runtime_dir/(operation+'.stopped.json')).read_text())
                require(stopped_runtime['state']=='stopped' and stopped_runtime['evidence']['cleanup_verified'],'Stop did not verify cleanup')
                require(not cgroup.exists() and not Path('/run/netns/ac-persistent-'+operation).exists(),'Stopped runtime resources remain')
                disks=Path(runtime_fixture.profile['workspace'])/'persistent-disks'/operation/'jails/firecracker'/operation/'root'
                require((disks/'root.ext4').is_file() and (disks/'data.ext4').is_file(),'Stopped disks lost')
                probe=subprocess.run(['debugfs','-R','cat /persistent-probe',str(disks/'data.ext4')],capture_output=True,timeout=10)
                require(probe.returncode==0 and probe.stdout.decode().strip()==operation,'Stopped data disk lost synced guest write')
                runtime_once('stop',operation)
                runtime_once('start',operation)
                require(not cgroup.exists() and json.loads((runtime_dir/(operation+'.stopped.json')).read_text())==stopped_runtime,'Terminal start replay relaunched guest')
                # Start another received assignment, then stop the owning helper.
                other=next(json.loads(p.read_text()) for p in inbox.glob('*.command.json') if json.loads(p.read_text())['operation_id']!=operation)
                disconnected_unit=oneshot_node_unit(original_unit,'runtime-start --operation '+other['operation_id'])
                try:
                    unit_path.write_text(disconnected_unit);command('systemctl','daemon-reload')
                    command('systemctl','start','--no-block','shapebox-node.service')
                    deadline=time.monotonic()+20
                    while time.monotonic()<deadline:
                        if (runtime_dir/(other['operation_id']+'.intent.json')).exists():break
                        time.sleep(.005)
                    else:raise RuntimeError('Persistent start intent not observed')
                    disconnected_before_started=not (runtime_dir/(other['operation_id']+'.started.json')).exists()
                    require(disconnected_before_started,'Startup completed before interruption fixture')
                    command('systemctl','stop','shapebox-node.service')
                finally:
                    command('systemctl','stop','shapebox-node.service',check=False)
                    unit_path.write_text(original_unit);command('systemctl','daemon-reload')
                deadline=time.monotonic()+45
                while time.monotonic()<deadline:
                    if (runtime_dir/(other['operation_id']+'.started.json')).exists():break
                    time.sleep(.05)
                else:raise RuntimeError('Client interruption canceled admitted runtime startup')
                if options.runtime_reconciliation:
                    stop();launch()
                    command('systemctl','start','shapebox-node.service')
                    wait_inventory(4)
                    deadline=time.monotonic()+20
                    while time.monotonic()<deadline:
                        status,reconciled=request(machines_endpoint)
                        by_operation={m['operation_id']:m for m in reconciled['machines']}
                        if status==200 and by_operation[other['operation_id']]['observed_state']=='running' and by_operation[other['operation_id']]['runtime_current'] and by_operation[operation]['observed_state']=='stopped':break
                        time.sleep(.05)
                    else:raise RuntimeError('Automatic restart reconciliation did not recover live ownership')
                    command('systemctl','stop','shapebox-node.service')
                    result['runtime_reconciliation']={'automatic_after_server_and_agent_restart':True,'stopped_history_while_other_runtime_active':True,'running_inventory':reconciled}
                else:
                    runtime_once('inspect',other['operation_id'])
                command('systemctl','stop','shapebox-helper.service')
                shutdown_status=json.loads((runtime_dir/(other['operation_id']+'.stopped.json')).read_text())
                require(shutdown_status['state']=='stopped' and shutdown_status['evidence']['cleanup_verified'],'Helper shutdown abandoned child')
                command('systemctl','start','shapebox-helper.service')
                runtime_once('inspect',other['operation_id'])
                runtime_once('start',other['operation_id'])
                require(not (persistent_cgroup/other['operation_id']).exists(),'Restart adopted or relaunched terminal guest')
                result['persistent_runtime']={'started':started_runtime,'stopped':stopped_runtime,'helper_shutdown_stopped':shutdown_status,'client_exit_preserved_running':True,'client_interrupted_after_durable_intent':disconnected_before_started,'same_child_start_replay':True,'stopped_disks_retained':True,'synced_guest_write_retained':True,'terminal_replay_no_relaunch':True,'helper_restart_historical_inspection':True,'control_plane_observed_state':'stopped','network_mode':'isolated_no_nic'}
                status,stopped_inventory=request(machines_endpoint)
                require(status==200 and all(m['observed_state']=='stopped' and m['runtime_current'] for m in stopped_inventory['machines']),'Terminal observations not reconciled')
                if options.runtime_reconciliation:
                    result['runtime_reconciliation']['stopped_inventory']=stopped_inventory
                    result['runtime_reconciliation']['durable_report_files']={p.name:json.loads(p.read_text()) for p in Path('/var/lib/agents-cloud/service-agent/runtime-reports').glob('*.json')}
                recover_delegated_qualification('helper shutdown after historical runtime replay')
                if options.machine_deletion:
                    deleted=[]
                    for item in stopped_inventory['machines']:
                        delete_path=machines_endpoint+'/'+item['id']+'/delete'
                        delete_input={'key':secrets.token_hex(16)}
                        require(request(delete_path,delete_input,admin=True,omit_csrf=True)[0]==403,'Delete bypassed CSRF')
                        code,requested=request(delete_path,delete_input,admin=True)
                        require(code==202 and not requested['replayed'],'Delete request failed')
                        code,replay=request(delete_path,delete_input,admin=True)
                        require(code==202 and replay['replayed'] and replay['deletion']==requested['deletion'],'Delete request replay changed')
                        op=item['operation_id']
                        retained=Path(runtime_fixture.profile['workspace'])/'persistent-disks'/op
                        result.setdefault('deletion_retained_layout',{})[op]=sorted(str(p.relative_to(retained)) for p in retained.rglob('*'))
                        runtime_once('delete',op)
                        require(not retained.exists(),'Deleted disks remain')
                        tombstone=Path(runtime_fixture.profile['workspace'])/'persistent-deletions'/(op+'.receipt.json')
                        receipt=json.loads(tombstone.read_text())
                        require(receipt['runtime_stopped'] and receipt['disks_removed'],'Invalid deletion proof')
                        code,completion=request('/v1/nodes/commands/deleted',{'receipt':receipt},opener=delivery_client)
                        require(code==200 and completion['replayed'] and completion['receipt']['resources_released'],'Completion replay did not confirm release')
                        deletion_file=Path('/var/lib/agents-cloud/service-agent/runtime-deletions')/(op+'.json')
                        deletion_state=json.loads(deletion_file.read_text());saved_completion=deletion_state.pop('completion')
                        deletion_file.write_text(json.dumps(deletion_state));deletion_file.chmod(0o600);os.chown(deletion_file,61002,61002)
                        stop();launch()
                        runtime_once('delete',op)
                        require(json.loads(deletion_file.read_text())['completion']==saved_completion,'Lost deletion ACK changed completion')
                        runtime_once('start',op)
                        require(not retained.exists() and not (persistent_cgroup/op).exists(),'Deleted runtime relaunched')
                        deleted.append({'request':requested,'receipt':receipt,'completion':completion})
                    code,deleted_inventory=request(machines_endpoint)
                    require(code==200 and all(m['observed_state']=='deleted' for m in deleted_inventory['machines']),'Deleted state not reconciled')
                    reduced=dict(capacity);reduced.update(vcpus=1,memory_mib=768,disk_mib=768)
                    require(request('/v1/node-capacities/'+node_id,reduced,admin=True)[0]==204,'Deleted reservations still consume capacity')
                    code,replacement=request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']},admin=True)
                    require(code==202,'Released capacity cannot be reused')
                    result['machine_deletion']={'deleted':deleted,'inventory':deleted_inventory,'capacity_reused':True,'replacement':replacement,'terminal_start_replay_no_relaunch':True,'lost_completion_ack_recovered':True}
                    if options.lifecycle_controller:
                        cfg_path=Path('/etc/shapebox-services/node.json');original_cfg=cfg_path.read_bytes()
                        cfg=json.loads(original_cfg);cfg['lifecycle_reconciliation']=True
                        cfg_path.write_text(json.dumps(cfg));cfg_path.chmod(0o600)
                        target=replacement['machine'];target_op=target['operation_id']
                        def await_machine(wanted,machine_id=None):
                            deadline=time.monotonic()+75
                            while time.monotonic()<deadline:
                                code,listing=request(machines_endpoint)
                                match=next(m for m in listing['machines'] if m['id']==(machine_id or target['id']))
                                if code==200 and match['observed_state']==wanted:return match
                                time.sleep(.2)
                            raise RuntimeError('Automatic lifecycle did not reach '+wanted)
                        try:
                            command('systemctl','start','shapebox-node.service')
                            automatically_running=await_machine('running')
                            target_cgroup=persistent_cgroup/target_op
                            original_pids=(target_cgroup/'cgroup.procs').read_text().split()
                            if options.cold_restart:
                                from boot_smoke import guest_request
                                marker=secrets.token_hex(16)
                                def guest_exec(op,argv):
                                    pids=(persistent_cgroup/op/'cgroup.procs').read_text().split();require(len(pids)==1,'Guest PID ownership ambiguous')
                                    response=guest_request('/proc/'+pids[0]+'/root/vsock.sock',{'version':1,'id':secrets.token_hex(8),'op':'exec','exec':{'argv':argv,'uid':0,'gid':0,'env':[],'cwd':'/','timeout_ms':5000,'max_output_bytes':4096}})
                                    require(not response.get('error') and response['exec']['exit_code']==0 and not response['exec']['timed_out'],'Guest persistence command failed')
                                    return base64.b64decode(response['exec'].get('stdout','')).decode()
                                guest_exec(target_op,['/bin/sh','-c','printf "root:%s\n" "$1" > /cold-root-marker; printf "data:%s\n" "$1" > /data/cold-data-marker; /bin/busybox sync','sh',marker])
                                original_boot=json.loads((runtime_dir/(target_op+'.started.json')).read_text())['guest_boot_id']

                            code,before_restart=request('/v1/nodes');require(code==200,'Restart baseline unavailable')
                            command('systemctl','restart','shapebox-node.service')
                            wait_inventory(before_restart['nodes'][0]['sequence']+1)
                            await_machine('running')
                            require((target_cgroup/'cgroup.procs').read_text().split()==original_pids,'Controller restart duplicated runtime')
                            stop_path=machines_endpoint+'/'+target['id']+'/stop';stop_input={'key':secrets.token_hex(16)}
                            require(request(stop_path,stop_input,admin=True,omit_csrf=True)[0]==403,'Stop bypassed CSRF')
                            code,stop_request=request(stop_path,stop_input,admin=True);require(code==202,'Stop request failed')
                            automatically_stopped=await_machine('stopped')
                            require(not target_cgroup.exists(),'Stopped controller child remains')
                            retained=Path(runtime_fixture.profile['workspace'])/'persistent-disks'/target_op
                            require(retained.exists(),'Automatic stop deleted retained disks')
                            stop_file=Path('/var/lib/agents-cloud/service-agent/runtime-stops')/(target_op+'.json')
                            deadline=time.monotonic()+15
                            while time.monotonic()<deadline:
                                if stop_file.exists() and json.loads(stop_file.read_text()).get('completion'):break
                                time.sleep(.1)
                            else:raise RuntimeError('Automatic stop completion missing')
                            command('systemctl','stop','shapebox-node.service')
                            stop_state=json.loads(stop_file.read_text());original_completion=stop_state.pop('completion')
                            stop_file.write_text(json.dumps(stop_state));stop_file.chmod(0o600);os.chown(stop_file,61002,61002)
                            stop();launch()
                            command('systemctl','start','shapebox-node.service')
                            deadline=time.monotonic()+15
                            while time.monotonic()<deadline:
                                if json.loads(stop_file.read_text()).get('completion')==original_completion:break
                                time.sleep(.1)
                            else:raise RuntimeError('Automatic lost stop ACK recovery failed')
                            await_machine('stopped')
                            if options.cold_restart:
                                require(original_completion.get('compute_released') is True,'Stop did not release compute')
                                expanded=dict(reduced);expanded['disk_mib']=1536
                                require(request('/v1/node-capacities/'+node_id,expanded,admin=True)[0]==204,'Retained disk capacity expansion failed')
                                code,competitor=request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']},admin=True)
                                require(code==202,'Released compute could not admit competitor')
                                competing=competitor['machine'];competing_op=competing['current_operation_id']
                                await_machine('running',competing['id'])
                                start_path=machines_endpoint+'/'+target['id']+'/start';start_input={'key':secrets.token_hex(16)}
                                require(request(start_path,start_input,admin=True,omit_csrf=True)[0]==403,'Restart bypassed CSRF')
                                code,denied_restart=request(start_path,start_input,admin=True)
                                require(code==409,'Restart overcommitted occupied compute')
                                still_stopped=await_machine('stopped');require(still_stopped['generation']==1 and retained.exists(),'Rejected restart changed disk owner')
                                require(request(machines_endpoint+'/'+competing['id']+'/stop',{'key':secrets.token_hex(16)},admin=True)[0]==202,'Competitor stop request failed')
                                await_machine('stopped',competing['id'])
                                competing_stop=Path('/var/lib/agents-cloud/service-agent/runtime-stops')/(competing_op+'.json')
                                deadline=time.monotonic()+15
                                while time.monotonic()<deadline:
                                    if competing_stop.exists() and json.loads(competing_stop.read_text()).get('completion'):break
                                    time.sleep(.1)
                                else:raise RuntimeError('Competitor stop completion missing')
                                require(request(machines_endpoint+'/'+competing['id']+'/delete',{'key':secrets.token_hex(16)},admin=True)[0]==202,'Competitor delete request failed')
                                await_machine('deleted',competing['id'])
                                code,restarted=request(start_path,start_input,admin=True);require(code==202,'Cold restart admission failed')
                                next_machine=restarted['machine'];next_op=next_machine['current_operation_id']
                                require(next_machine['id']==target['id'] and next_machine['operation_id']==target['operation_id'] and next_op!=target_op and next_machine['generation']==2,'Restart identity did not advance')
                                code,replayed_start=request(start_path,start_input,admin=True);require(code==202 and replayed_start['replayed'] and replayed_start['machine']==next_machine,'Restart admission replay changed')
                                after_restart=await_machine('running')
                                restarted_status=json.loads((runtime_dir/(next_op+'.started.json')).read_text())
                                require(restarted_status['guest_boot_id']!=original_boot,'Cold restart retained old process identity')
                                actual=guest_exec(next_op,['/bin/busybox','cat','/cold-root-marker','/data/cold-data-marker'])
                                require(actual=='root:'+marker+'\ndata:'+marker+'\n','Cold restart lost root or data marker')
                                require(not retained.exists(),'Predecessor retained workspace not retired')
                                # Old launch authority is historical and cannot start a second child.
                                old_command=json.loads((inbox/(target_op+'.command.json')).read_text())
                                require(request('/v1/nodes/commands/authorize-start',{'operation_id':target_op,'command_sha256':old_command and json.loads((inbox/(target_op+'.receipt.json')).read_text())['command_sha256']},opener=delivery_client)[0]==409,'Superseded start received fresh authority')
                                require(request(machines_endpoint+'/'+target['id']+'/stop',{'key':secrets.token_hex(16)},admin=True)[0]==202,'Restarted stop request failed')
                                await_machine('stopped')
                                next_stop=Path('/var/lib/agents-cloud/service-agent/runtime-stops')/(next_op+'.json')
                                deadline=time.monotonic()+15
                                while time.monotonic()<deadline:
                                    if next_stop.exists() and json.loads(next_stop.read_text()).get('completion'):break
                                    time.sleep(.1)
                                else:raise RuntimeError('Restarted stop completion missing')
                                result['cold_restart']={'initial_operation_id':target_op,'restart':restarted,'running':after_restart,'old_boot_id':original_boot,'new_boot_id':restarted_status['guest_boot_id'],'root_and_data_markers_retained':True,'compute_released_and_reused':True,'capacity_conflict_preserved_stopped_disks':True,'predecessor_workspace_retired':True,'stale_start_authority_denied':True}
                                # Exercise another real generation and historical acknowledgements.
                                code,third=request(start_path,{'key':secrets.token_hex(16)},admin=True);require(code==202 and third['machine']['generation']==3,'Third generation admission failed')
                                third_op=third['machine']['current_operation_id'];await_machine('running')
                                third_status=json.loads((runtime_dir/(third_op+'.started.json')).read_text())
                                require({p.name for p in (Path(runtime_fixture.profile['workspace'])/'persistent-disks').iterdir()}=={third_op},'Historical generations accumulated retained workspaces')
                                require(third_status['guest_boot_id']!=restarted_status['guest_boot_id'],'Third generation reused guest boot')
                                require(guest_exec(third_op,['/bin/busybox','cat','/cold-root-marker','/data/cold-data-marker'])=='root:'+marker+'\ndata:'+marker+'\n','Third generation lost retained markers')
                                code,old_admission=request(start_path,start_input,admin=True)
                                require(code==202 and old_admission['replayed'] and old_admission['machine']==next_machine,'Old restart key changed after later generation')
                                historical_stop=json.loads(next_stop.read_text())
                                code,old_stop_ack=request('/v1/nodes/commands/stopped',{'stop_operation_id':historical_stop['stop_operation_id'],'command_sha256':historical_stop['command_sha256'],'status':historical_stop['status']},opener=delivery_client)
                                require(code==200 and old_stop_ack['replayed'],'Historical stop acknowledgement did not replay')
                                require(request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']},admin=True)[0]==409,'Old stop acknowledgement released new compute')
                                late=json.loads((Path('/var/lib/agents-cloud/service-agent/runtime-reports')/(target_op+'.json')).read_text())['report'];late['report_key']=secrets.token_hex(16)
                                code,late_ack=request('/v1/nodes/commands/observe',late,opener=delivery_client)
                                require(code==200 and not late_ack['receipt']['applied'] and late_ack['receipt']['observed_state']=='running','Old observation changed current runtime')
                                if not options.running_delete:
                                    require(request(machines_endpoint+'/'+target['id']+'/stop',{'key':secrets.token_hex(16)},admin=True)[0]==202,'Third generation stop request failed')
                                    await_machine('stopped')
                                    third_stop=Path('/var/lib/agents-cloud/service-agent/runtime-stops')/(third_op+'.json')
                                    deadline=time.monotonic()+15
                                    while time.monotonic()<deadline:
                                        if third_stop.exists() and json.loads(third_stop.read_text()).get('completion'):break
                                        time.sleep(.1)
                                    else:raise RuntimeError('Third generation stop completion missing')
                                result['cold_restart'].update(third_generation=third,third_boot_id=third_status['guest_boot_id'],third_generation_markers_retained=True,historical_start_key_stable=True,historical_stop_did_not_release_current_compute=True,late_observation_did_not_change_current_runtime=True)
                                next_op=third_op
                                target_op=next_op;target_cgroup=persistent_cgroup/target_op
                                retained=Path(runtime_fixture.profile['workspace'])/'persistent-disks'/target_op
                            delete_path=machines_endpoint+'/'+target['id']+'/delete';delete_input={'key':secrets.token_hex(16)}
                            if options.running_delete:
                                # Persist desired deletion while the actual child is still running.
                                command('systemctl','stop','shapebox-node.service')
                                require(target_cgroup.exists() and retained.exists(),'Running deletion fixture not alive')
                                require(request(delete_path,delete_input,admin=True,omit_csrf=True)[0]==403,'Running delete bypassed CSRF')
                            code,delete_request=request(delete_path,delete_input,admin=True)
                            require(code==202,'Automatic deletion request failed')
                            if options.running_delete:
                                code,replay_delete=request(delete_path,delete_input,admin=True)
                                require(code==202 and replay_delete['replayed'] and replay_delete['deletion']==delete_request['deletion'],'Running delete replay changed identity')
                                current_hash=json.loads((inbox/(target_op+'.receipt.json')).read_text())['command_sha256']
                                require(request('/v1/nodes/commands/authorize-delete',{'operation_id':target_op,'command_sha256':current_hash},opener=delivery_client)[0]==409,'Delete authorized before stop proof')
                                require(request(machines_endpoint+'/'+target['id']+'/start',{'key':secrets.token_hex(16)},admin=True)[0]==409,'Restart overtook pending deletion')
                                stop();launch()
                                command('systemctl','start','shapebox-node.service')
                            automatically_deleted=await_machine('deleted')
                            if options.running_delete:
                                terminal_stop=json.loads((Path('/var/lib/agents-cloud/service-agent/runtime-stops')/(target_op+'.json')).read_text())
                                require(terminal_stop.get('completion',{}).get('compute_released') is True,'Running deletion lacks completed compute-release proof')
                                require(not target_cgroup.exists(),'Running deletion left live resources')
                                code,terminal_replay=request(delete_path,delete_input,admin=True)
                                require(code==202 and terminal_replay['replayed'] and terminal_replay['deletion']==delete_request['deletion'],'Completed running delete replay changed')
                                result['running_delete']={'generation':automatically_deleted['generation'],'stop_completion':terminal_stop['completion'],'deletion':delete_request['deletion'],'replay_stable':True,'delete_authority_blocked_before_stop':True,'restart_blocked_during_delete':True,'controller_restart_recovered':True,'runtime_and_disks_removed':True}
                            command('systemctl','stop','shapebox-node.service')
                            require(not retained.exists(),'Automatic deletion retained disks')
                            code,before_restart=request('/v1/nodes');require(code==200,'Deletion restart baseline unavailable')
                            stop();launch()
                            command('systemctl','start','shapebox-node.service')
                            wait_inventory(before_restart['nodes'][0]['sequence']+1)
                            await_machine('deleted')
                            command('systemctl','stop','shapebox-node.service')
                            require(not retained.exists() and not target_cgroup.exists(),'Restart recreated deleted runtime')
                            code,current_nodes=request('/v1/nodes');require(code==200,'Final controller inventory failed')
                            result['lifecycle_controller']={'automatic_running':automatically_running,'automatic_stopped':automatically_stopped,'automatic_deleted':automatically_deleted,'stop_request':stop_request,'delete_request':delete_request,'same_child_after_agent_restart':True,'stopped_disks_retained':True,'deleted_restart_no_relaunch':True,'lost_stop_ack_recovered':True,'final_sequence':current_nodes['nodes'][0]['sequence']}
                            if options.concurrent_runtime:
                                helper_cfg['runtime_capacity']={'uid_base':200000,'gid_base':200000,'vcpus':2,'memory_mib':1536,'disk_mib':3072}
                                persistent_helper_config.write_text(json.dumps(helper_cfg));persistent_helper_config.chmod(0o600)
                                command('systemctl','restart','shapebox-helper.service')
                                recover_delegated_qualification('fleet capacity configuration while empty')
                                require(request('/v1/node-capacities/'+node_id,{'vcpus':2,'memory_mib':1536,'disk_mib':3072,'maintenance':False},admin=True)[0]==204,'Concurrent capacity failed')
                                network_spec=dict(spec);network_spec.update(name='lab-networked-linux',network_mode='restricted_ipv4_egress')
                                if options.explicit_runtime_profile:
                                    shape={'version':1,'vcpus':1,'memory_mib':256,'overhead_mib':512,'disk_mib':256,'snapshot_mib':512,'pids_max':64}
                                    shape_hash=hashlib.sha256(json.dumps(shape,separators=(',',':')).encode()).hexdigest()
                                    network_spec.update(runtime_profile=shape,runtime_profile_sha256=shape_hash)
                                code,network_template=request('/v1/machine-templates',{'key':secrets.token_hex(16),'spec':network_spec},admin=True)
                                require(code==200,'Networked template rejected')
                                pair=[]
                                for _ in range(2):
                                    code,item=request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':network_template['template']['id']},admin=True)
                                    require(code==202,'Concurrent network admission failed');pair.append(item['machine'])
                                require(request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':network_template['template']['id']},admin=True)[0]==409,'Concurrent compute overcommitted')
                                command('systemctl','start','shapebox-node.service')
                                for vm in pair:await_machine('running',vm['id'])
                                roots=Path(runtime_fixture.profile['workspace'])/'fleet'
                                def fleet_status(vm):return json.loads((roots/vm['operation_id']/'persistent'/(vm['current_operation_id']+'.started.json')).read_text())
                                statuses=[fleet_status(vm) for vm in pair]
                                if options.explicit_runtime_profile:
                                    require(all(item.get('runtime_profile')==shape and item.get('runtime_profile_sha256')==shape_hash for item in statuses),'Explicit runtime profile not retained in started receipts')
                                    result['explicit_runtime_profile']={'shape':shape,'sha256':shape_hash,'two_started_receipts_bound':True,'legacy_initial_lifecycle_also_tested':True}

                                if options.guest_exec_api:
                                    from guest_exec_api_fixture import run as run_guest_exec_api
                                    viewer_exec_id,outsider_exec_id,outsider_exec_project=secrets.token_hex(16),secrets.token_hex(16),secrets.token_hex(16)
                                    sql("INSERT INTO "+schema+".auth_users(id,email,password_hash) SELECT '"+viewer_exec_id+"','exec-viewer@example.test',password_hash FROM "+schema+".auth_users WHERE email='node-lab@example.test'; INSERT INTO "+schema+".auth_users(id,email,password_hash) SELECT '"+outsider_exec_id+"','exec-outsider@example.test',password_hash FROM "+schema+".auth_users WHERE email='node-lab@example.test'; INSERT INTO "+schema+".project_memberships(project_id,user_id,role) VALUES('"+project+"','"+viewer_exec_id+"','viewer')")
                                    sql("INSERT INTO "+schema+".projects(id,name) VALUES('"+outsider_exec_project+"','Exec outsider project'); INSERT INTO "+schema+".project_memberships(project_id,user_id,role) VALUES('"+outsider_exec_project+"','"+outsider_exec_id+"','owner')")
                                    def exec_identity(email):
                                        identity_jar=http.cookiejar.CookieJar()
                                        identity_opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),urllib.request.HTTPCookieProcessor(identity_jar))
                                        status,identity_session=request('/v1/login',{'email':email,'password':browser_password},admin=True,opener=identity_opener)
                                        require(status==200,'Exec fixture identity login failed')
                                        identity_csrf=identity_session['csrf']
                                        def identity_request(path,body=None,omit_csrf=False):
                                            headers={}
                                            if body is not None:
                                                headers={'Content-Type':'application/json','Origin':origin}
                                                if not omit_csrf:headers['X-CSRF-Token']=identity_csrf
                                            req=urllib.request.Request(origin+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
                                            try:response=identity_opener.open(req,timeout=15)
                                            except urllib.error.HTTPError as error:response=error
                                            with response:
                                                raw=response.read(65537);require(len(raw)<=65536,'Exec identity response exceeds bound')
                                                return response.status,json.loads(raw) if raw else {}
                                        return identity_request
                                    viewer_exec=exec_identity('exec-viewer@example.test')
                                    outsider_exec=exec_identity('exec-outsider@example.test')
                                    exec_user_state=work/'exec-user-state'
                                    login=subprocess.run([str(BIN/'shapebox'),'user','login','--origin',origin,'--ca-file',str(work/'tls.pem'),'--state-dir',str(exec_user_state),'--email','node-lab@example.test','--password-stdin','--timeout','30s'],input=(browser_password+'\n').encode(),capture_output=True,timeout=35)
                                    require(login.returncode==0,'Exec CLI fixture login failed')
                                    result['guest_exec_api']=run_guest_exec_api(work=work,vmctl=BIN/'shapebox',origin=origin,ca_file=work/'tls.pem',admin_state_dir=exec_user_state,project_id=project,machines=pair,request=lambda path,body=None,omit_csrf=False:request(path,body,admin=True,omit_csrf=omit_csrf),viewer_request=viewer_exec,outsider_request=outsider_exec)
                                if options.guest_exec or options.guest_files:
                                    from guest_exec_fixture import run as run_guest_exec
                                    def agent_exec_request(socket, path, body, timeout):
                                        require(socket == '/run/shapebox-helper/helper.sock' and path in ('/v1/linux-runtime/exec','/v1/linux-runtime/file') and len(body) <= 65536, 'Invalid private exec fixture transport')
                                        def demote_exec():
                                            os.setgroups([61002]);os.setgid(61002);os.setuid(61002)
                                        response=subprocess.run(['/usr/bin/curl','--silent','--show-error','--max-time',str(timeout),'--unix-socket',socket,'-H','Content-Type: application/json','--data-binary','@-','--write-out','\n%{http_code}','http://localhost'+path],input=body,capture_output=True,timeout=timeout+2,preexec_fn=demote_exec,env={'PATH':'/usr/bin:/bin','LANG':'C'})
                                        require(response.returncode == 0, 'Private exec helper transport failed')
                                        payload,code=response.stdout.rsplit(b'\n',1)
                                        return int(code),payload
                                    commands=[json.loads((Path('/var/lib/agents-cloud/service-agent/command-inbox')/(vm['current_operation_id']+'.command.json')).read_text()) for vm in pair]
                                    if options.guest_exec:
                                        result['guest_exec']=run_guest_exec(work=work,agent_request=agent_exec_request,project_id=project,start_commands=commands)
                                    if options.guest_files:
                                        from guest_file_fixture import run as run_guest_files
                                        result['guest_files'],guest_file_restart=run_guest_files(work=work,agent_request=agent_exec_request,project_id=project,start_commands=commands,setup_exec=guest_exec)
                                require(len({st['evidence']['runtime_uid'] for st in statuses})==2,'Concurrent guests share jailer UID')
                                for st in statuses:
                                    require(st['network_mode']=='restricted_ipv4_egress' and st['evidence']['network']['dns'] and st['evidence']['network']['tcp_443'] and st['evidence']['network']['counters'].get('inter_vm_drops',0)>0,'Persistent network proof incomplete')
                                peer=pair[1];peer_op=peer['current_operation_id'];peer_pids=(persistent_cgroup/peer_op/'cgroup.procs').read_text()
                                peer_marker=secrets.token_hex(16)
                                guest_exec(peer_op,['/bin/sh','-c','printf "%s" "$1" > /data/peer-marker; sync','sh',peer_marker])
                                addresses=[guest_exec(vm['current_operation_id'],['/bin/busybox','ip','-4','-o','addr','show','eth0']).split('inet ')[1].split('/')[0] for vm in pair]
                                require(addresses[0]!=addresses[1],'Concurrent guests share address')
                                for vm,other in zip(pair,reversed(addresses)):
                                    guest_exec(vm['current_operation_id'],['/bin/sh','-c','if /bin/busybox timeout 3 /bin/busybox wget -q -O /dev/null "http://$1"; then exit 1; fi','sh',other])
                                first_vm=pair[0];first_op=first_vm['current_operation_id']
                                guest_exec(first_op,['/bin/sh','-c','printf "%s" "$1" > /data/fleet-marker; sync','sh',peer_marker])
                                require(request(machines_endpoint+'/'+first_vm['id']+'/stop',{'key':secrets.token_hex(16)},admin=True)[0]==202,'Concurrent stop failed')
                                await_machine('stopped',first_vm['id'])
                                fleet_stop=Path('/var/lib/agents-cloud/service-agent/runtime-stops')/(first_op+'.json')
                                deadline=time.monotonic()+15
                                while time.monotonic()<deadline:
                                    if fleet_stop.exists() and json.loads(fleet_stop.read_text()).get('completion'):break
                                    time.sleep(.1)
                                else:raise RuntimeError('Concurrent stop completion missing')
                                require((persistent_cgroup/peer_op/'cgroup.procs').read_text()==peer_pids,'Stopping peer changed surviving PID')
                                code,new_first=request(machines_endpoint+'/'+first_vm['id']+'/start',{'key':secrets.token_hex(16)},admin=True)
                                require(code==202,'Concurrent cold restart failed');first_vm=new_first['machine'];pair[0]=first_vm
                                await_machine('running',first_vm['id'])
                                require(guest_exec(first_vm['current_operation_id'],['/bin/busybox','cat','/data/fleet-marker'])==peer_marker,'Concurrent restart lost data')
                                if options.guest_files:
                                    restarted_command=json.loads((Path('/var/lib/agents-cloud/service-agent/command-inbox')/(first_vm['current_operation_id']+'.command.json')).read_text())
                                    guest_file_restart(restarted_command)
                                def verify_peer():
                                    require((persistent_cgroup/peer_op/'cgroup.procs').read_text()==peer_pids,'Peer runtime changed')
                                    require(guest_exec(peer_op,['/bin/busybox','cat','/data/peer-marker'])==peer_marker,'Peer data changed')
                                    guest_exec(peer_op,['/bin/busybox','wget','-T','5','-q','-O','/dev/null','http://example.com'])
                                verify_peer()
                                require(request(machines_endpoint+'/'+first_vm['id']+'/delete',{'key':secrets.token_hex(16)},admin=True)[0]==202,'Concurrent running delete failed')
                                await_machine('deleted',first_vm['id']);verify_peer()
                                code,peer_before=request('/v1/nodes');command('systemctl','restart','shapebox-node.service');wait_inventory(peer_before['nodes'][0]['sequence']+1);verify_peer()
                                require(request(machines_endpoint+'/'+peer['id']+'/delete',{'key':secrets.token_hex(16)},admin=True)[0]==202,'Surviving guest delete failed')
                                await_machine('deleted',peer['id']);command('systemctl','stop','shapebox-node.service')
                                for vm in pair:require(not (persistent_cgroup/vm['current_operation_id']).exists(),'Concurrent runtime residue')
                                code,final_nodes=request('/v1/nodes');result['lifecycle_controller']['final_sequence']=final_nodes['nodes'][0]['sequence']
                                result['concurrent_runtime']={'initial_statuses':statuses,'guest_addresses':addresses,'two_running':True,'third_admission_denied':True,'inter_vm_access_denied':True,'cold_restart_preserved_data':True,'peer_pid_network_data_preserved':True,'agent_restart_preserved_peer':True,'both_deleted':True}
                                shutdown_pair=[]
                                for _ in range(2):
                                    code,item=request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':network_template['template']['id']},admin=True)
                                    require(code==202,'Shutdown pair admission failed');shutdown_pair.append(item['machine'])
                                command('systemctl','start','shapebox-node.service')
                                for vm in shutdown_pair:await_machine('running',vm['id'])
                                command('systemctl','stop','shapebox-node.service')
                                command('systemctl','stop','shapebox-helper.service')
                                for vm in shutdown_pair:
                                    require(not (persistent_cgroup/vm['current_operation_id']).exists(),'Helper shutdown left concurrent child')
                                    require((roots/vm['operation_id']/'persistent-disks'/vm['current_operation_id']).exists(),'Helper shutdown removed retained disks')
                                command('systemctl','start','shapebox-helper.service')
                                command('systemctl','start','shapebox-node.service')
                                for vm in shutdown_pair:await_machine('stopped',vm['id'])
                                for vm in shutdown_pair:
                                    require(not (persistent_cgroup/vm['current_operation_id']).exists(),'Helper restart resurrected stopped child')
                                    require(request(machines_endpoint+'/'+vm['id']+'/delete',{'key':secrets.token_hex(16)},admin=True)[0]==202,'Shutdown pair deletion request failed')
                                for vm in shutdown_pair:await_machine('deleted',vm['id'])
                                command('systemctl','stop','shapebox-node.service')
                                code,final_nodes=request('/v1/nodes');result['lifecycle_controller']['final_sequence']=final_nodes['nodes'][0]['sequence']
                                result['concurrent_runtime']['helper_shutdown_two_children_cleaned']=True
                                result['concurrent_runtime']['helper_restart_no_resurrection']=True
                                if options.browser_machine_ui or options.user_cli:
                                    viewer_id,other_project=secrets.token_hex(16),secrets.token_hex(16)
                                    sql("INSERT INTO "+schema+".auth_users(id,email,password_hash) SELECT '"+viewer_id+"','viewer-lab@example.test',password_hash FROM "+schema+".auth_users WHERE email='node-lab@example.test'; INSERT INTO "+schema+".project_memberships(project_id,user_id,role) VALUES('"+project+"','"+viewer_id+"','viewer'); INSERT INTO "+schema+".projects(id,name) VALUES('"+other_project+"','Empty browser project'); INSERT INTO "+schema+".project_memberships(project_id,user_id,role) SELECT '"+other_project+"',id,'owner' FROM "+schema+".auth_users WHERE email='node-lab@example.test'")
                                    private('browser-identities.json',json.dumps({'viewer_email':'viewer-lab@example.test','other_project_id':other_project}))
                                    # Renew through the existing recovery protocol while the fleet is empty.
                                    # The earlier lifecycle matrix consumes much of the 15-minute lease.
                                    original_browser_unit=unit_path.read_text()
                                    browser_recovery_unit=oneshot_node_unit(original_browser_unit,'qualification-recover')
                                    require(browser_recovery_unit!=original_browser_unit,'Browser recovery command replacement failed')
                                    try:
                                        unit_path.write_text(browser_recovery_unit);command('systemctl','daemon-reload')
                                        command('systemctl','start','shapebox-node.service')
                                    finally:
                                        command('systemctl','stop','shapebox-node.service',check=False)
                                        unit_path.write_text(original_browser_unit);command('systemctl','daemon-reload')
                                    browser_state=Path('/var/lib/agents-cloud/service-agent/identity.json')
                                    require(not json.loads(browser_state.read_text()).get('qualification'),'Browser qualification recovery incomplete')
                                    command('systemctl','start','shapebox-node.service')
                                    browser_qualification_deadline=time.monotonic()+60
                                    while time.monotonic()<browser_qualification_deadline:
                                        if json.loads(browser_state.read_text()).get('qualification',{}).get('accepted'):break
                                        time.sleep(.25)
                                    else:raise RuntimeError('Fresh browser qualification failed')
                                    if options.browser_machine_ui:
                                        from browser_machine_fixture import hold_browser_session
                                        result['browser_fresh_qualification']=True
                                        result['browser_runtime']=hold_browser_session(work,report,origin,browser_password,project,network_template['template']['id'],request,guest_exec,lambda statement: sql('SET search_path TO '+schema+'; '+statement))
                                    else:
                                        from user_cli_fixture import run_user_cli
                                        result['user_cli_fresh_qualification']=True
                                        result['user_cli']=run_user_cli(work,report,origin,browser_password,project,network_template['template']['id'],other_project,BIN/'shapebox',guest_exec,lambda statement: sql('SET search_path TO '+schema+'; '+statement))
                                    command('systemctl','stop','shapebox-node.service')
                                    code,final_nodes=request('/v1/nodes');result['lifecycle_controller']['final_sequence']=final_nodes['nodes'][0]['sequence']
                                if options.fleet_qualification:
                                    # Retire old-profile pending work before changing the trusted
                                    # qualification workspace. No tenant remains at this boundary.
                                    original_lane_unit=unit_path.read_text()
                                    recovery_lane_unit=oneshot_node_unit(original_lane_unit,'qualification-recover')
                                    require(recovery_lane_unit!=original_lane_unit,'Lane recovery unit replacement failed')
                                    try:
                                        unit_path.write_text(recovery_lane_unit);command('systemctl','daemon-reload')
                                        command('systemctl','start','shapebox-node.service')
                                    finally:
                                        command('systemctl','stop','shapebox-node.service',check=False)
                                        unit_path.write_text(original_lane_unit);command('systemctl','daemon-reload')
                                    lane_state=Path('/var/lib/agents-cloud/service-agent/identity.json')
                                    require(not json.loads(lane_state.read_text()).get('qualification'),'Old-profile recovery incomplete')
                                    helper_cfg['qualification_reserve']={'vcpus':1,'memory_mib':768,'disk_mib':768}
                                    persistent_helper_config.write_text(json.dumps(helper_cfg));persistent_helper_config.chmod(0o600)
                                    command('systemctl','restart','shapebox-helper.service')
                                    command('systemctl','start','shapebox-node.service')
                                    from fleet_qualification_fixture import run_fleet_qualification
                                    result['fleet_qualification']=run_fleet_qualification(report,lane_state,machines_endpoint,network_template['template']['id'],persistent_cgroup,request,guest_exec,await_machine)
                                    command('systemctl','stop','shapebox-node.service')
                                    shutil.copytree(Path(runtime_fixture.profile['workspace'])/'qualification'/'operations',report/'fleet-qualification-journal')
                                    code,final_nodes=request('/v1/nodes');result['lifecycle_controller']['final_sequence']=final_nodes['nodes'][0]['sequence']
                                shutil.copytree(roots,report/'fleet-journal')
                        finally:
                            command('systemctl','stop','shapebox-node.service',check=False)
                            cfg_path.write_bytes(original_cfg)
                    shutil.copytree(Path(runtime_fixture.profile['workspace'])/'persistent-deletions',report/'persistent-deletion-journal')
                shutil.copytree(runtime_dir,report/'persistent-runtime-journal')
                persistent_helper_config.write_bytes(persistent_helper_original)
                command('systemctl','restart','shapebox-helper.service')
                recover_delegated_qualification('restore inventory helper before policy revocation')
            require(request(endpoint+'/'+policy['id']+'/revoke',{},admin=True)[0]==204,'Policy revoke failed')
            status,demoted=request('/v1/nodes')
            require(status==200 and demoted['nodes'][0]['state']=='Validating' and demoted['nodes'][0]['linux_smoke_current'],'Policy revoke did not immediately demote')
            status,replayed=request(endpoint,approval,admin=True)
            require(status==200 and replayed.get('revoked_at'),'Replay reactivated policy')
            if options.machine_admission:
                require(request(machines_endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']},admin=True)[0]==409,'Revoked policy admitted machine')
                result['machine_admission']['revoked_policy_denied']=True
            if options.command_delivery:
                ack={'operation_id':first_receipt['operation_id'],'command_sha256':first_receipt['command_sha256']}
                require(request(ack_path,ack,opener=delivery_client)==(200,first_receipt),'Policy revoke changed historical ACK')
                result['command_delivery']['historical_ack_after_policy_revoke']=True
            result['artifact_policy']={'approval':policy,'ready':ready['nodes'][0],'demoted':demoted['nodes'][0],
                                      'csrf_required':True,'machine_approval_denied':True,'replay_did_not_reactivate':True}

        node_id = identity['node_id']
        command('systemctl', 'stop', 'shapebox-node.service')
        result['service_stopped_before_revocation_probe']=True
        # Verify exact HTTP denial using the revoked certificate, not merely CLI failure.
        private('node-cert.pem', base64.b64decode(identity['certificate_pem']))
        private('node-key.pem', base64.b64decode(identity['key_pem']))
        node_context = ssl.create_default_context(cafile=str(work / 'tls.pem'))
        node_context.load_cert_chain(str(work / 'node-cert.pem'), str(work / 'node-key.pem'))
        revoked = urllib.request.build_opener(urllib.request.HTTPSHandler(context=node_context))
        expected_sequence=4 if options.runtime_reconciliation else (3 if options.readiness_policy else 2)
        if options.lifecycle_controller:expected_sequence=result['lifecycle_controller']['final_sequence']
        if options.qualification_recovery:
            state_path=Path('/var/lib/agents-cloud/service-agent/identity.json')
            progress=json.loads(state_path.read_text())
            old=progress['qualification']
            old_receipt=old['receipt'];old_accepted=old['accepted']
            status,remote=request('/v1/nodes/qualification/status',{'key':old['key']},opener=revoked)
            require(status==200 and remote['found'] and remote['accepted']==old_accepted,'Initial qualification status mismatch')
            # Owned stopped-agent fixture simulates lost helper and acceptance replies.
            del old['receipt'];del old['accepted']
            state_path.write_text(json.dumps(progress));state_path.chmod(0o600);os.chown(state_path,61002,61002)
            original_unit=unit_path.read_text()
            recovery_unit=oneshot_node_unit(original_unit,'qualification-recover')
            require(recovery_unit!=original_unit,'Recovery command replacement failed')
            try:
                unit_path.write_text(recovery_unit)
                command('systemctl','daemon-reload')
                command('systemctl','start','shapebox-node.service')
            finally:
                command('systemctl','stop','shapebox-node.service',check=False)
                unit_path.write_text(original_unit);command('systemctl','daemon-reload')
            recovered=json.loads(state_path.read_text())
            require(not recovered.get('qualification'),'Recovered progress not cleared')
            archive_path=state_path.parent/'qualification-history'/(old['key']+'.json')
            archive=json.loads(archive_path.read_text())
            require(archive['progress']['receipt']==old_receipt and archive['progress']['accepted']==old_accepted,'Recovery archive changed historical evidence')
            status,retired=request('/v1/nodes/qualification/status',{'key':old['key']},opener=revoked)
            require(status==200 and retired.get('retired_at') and retired['accepted']==old_accepted,'Retirement lost accepted history')
            require(request('/v1/nodes/qualification/result',old_receipt,opener=revoked)[0]==409,'Late retired acceptance revived')
            command('systemctl','start','shapebox-node.service')
            expected_sequence+=1
            wait_inventory(expected_sequence)
            deadline=time.monotonic()+40
            while time.monotonic()<deadline:
                fresh=json.loads(state_path.read_text()).get('qualification',{})
                if fresh.get('accepted'):break
                time.sleep(.1)
            else:raise RuntimeError('Fresh qualification after recovery failed')
            command('systemctl','stop','shapebox-node.service')
            require(fresh['key']!=old['key'] and fresh['challenge']['id']!=old['challenge']['id'],'Recovery reused operation identity')
            require(json.loads(archive_path.read_text())==archive,'Fresh qualification altered archive')
            result['qualification_recovery']={'archive':archive,'retired':retired,'fresh':fresh,'late_acceptance_denied':True,'fresh_identity_verified':True}
            if options.qualification_fencing:
                key=secrets.token_hex(16)
                generation=fresh['generation']
                status,challenge=request('/v1/nodes/qualification/challenge',{'key':key,'generation_sha256':generation},opener=revoked)
                require(status==200,'Absent-operation challenge failed')
                pending=json.loads(state_path.read_text())
                pending['qualification']={'key':key,'generation':generation,'challenge':challenge,'started':True}
                state_path.write_text(json.dumps(pending));state_path.chmod(0o600);os.chown(state_path,61002,61002)
                try:
                    unit_path.write_text(recovery_unit);command('systemctl','daemon-reload')
                    command('systemctl','reset-failed','shapebox-node.service',check=False)
                    command('systemctl','start','shapebox-node.service')
                finally:
                    command('systemctl','stop','shapebox-node.service',check=False)
                    unit_path.write_text(original_unit);command('systemctl','daemon-reload')
                require(not json.loads(state_path.read_text()).get('qualification'),'Fenced progress remained active')
                fenced_archive=json.loads((state_path.parent/'qualification-history'/(key+'.json')).read_text())
                fence=fenced_archive['progress']['fence']
                require(fence['operation_id']==challenge['id'] and not fence['ready'],'Fence archive identity mismatch')
                command('systemctl','restart','shapebox-helper.service')
                delayed=as_agent(str(installed),'smoke','--helper-socket','/run/shapebox-helper/helper.sock','--operation-id',challenge['id'])
                require(delayed.returncode!=0,'Delayed fenced operation launched')
                inspected=as_agent(str(installed),'smoke-inspect','--helper-socket','/run/shapebox-helper/helper.sock','--operation-id',challenge['id'])
                require(inspected.returncode==0 and json.loads(inspected.stdout)['fenced'],'Fence not retained after restart')
                replayed=as_agent(str(installed),'smoke-fence','--helper-socket','/run/shapebox-helper/helper.sock','--operation-id',challenge['id'])
                result['qualification_fencing_attempt']={'archive':fenced_archive,'replay_exit':replayed.returncode,'replay_stdout':replayed.stdout.decode(errors='replace')[:4096],'replay_stderr':replayed.stderr.decode(errors='replace')[:2048]}
                require(replayed.returncode==0 and json.loads(replayed.stdout)==fence,'Fence replay changed')
                command('systemctl','reset-failed','shapebox-node.service',check=False)
                command('systemctl','start','shapebox-node.service');expected_sequence+=1;wait_inventory(expected_sequence)
                deadline=time.monotonic()+40
                while time.monotonic()<deadline:
                    next_progress=json.loads(state_path.read_text()).get('qualification',{})
                    if next_progress.get('accepted'):break
                    time.sleep(.1)
                else:raise RuntimeError('Fresh qualification after fence failed')
                command('systemctl','stop','shapebox-node.service')
                require(next_progress['challenge']['id']!=challenge['id'],'Fenced identity reused')
                result['qualification_fencing']={'archive':fenced_archive,'delayed_launch_denied_after_restart':True,'fence_replay_exact':True,'fresh':next_progress}


        if runtime_fixture is not None:
            result['managed_runtime']=runtime_fixture.verify(installed,as_agent,command,inspect=options.journal_inspection)
        if options.qualification:
            generation=result['managed_runtime']['success']['receipt']['generation_sha256']
            require(request('/v1/nodes/heartbeat',{'sequence':3,'capabilities':{'host_generation_sha256':generation}},opener=revoked)[0]==200,'Generation heartbeat failed')
            challenge_input={'key':secrets.token_hex(16),'generation_sha256':generation}
            require(request('/v1/nodes/qualification/challenge',challenge_input,opener=machine)[0]==401,'Missing certificate got challenge')
            status,challenge=request('/v1/nodes/qualification/challenge',challenge_input,opener=revoked)
            require(status==200,'Qualification challenge failed')
            require(request('/v1/nodes/qualification/challenge',challenge_input,opener=revoked)==(200,challenge),'Challenge replay differs')
            launched=as_agent(str(installed),'smoke','--helper-socket','/run/shapebox-helper/helper.sock','--operation-id',challenge['id'])
            require(launched.returncode==0,'Challenged helper smoke failed')
            qualified_receipt=json.loads(launched.stdout)['receipt']
            status,accepted=request('/v1/nodes/qualification/result',qualified_receipt,opener=revoked)
            require(status==200 and accepted['ready'] is False,'Qualification result failed or granted Ready')
            stop();launch()
            require(request('/v1/nodes/qualification/result',qualified_receipt,opener=revoked)==(200,accepted),'Result replay after server restart differs')
            status,inventory=request('/v1/nodes')
            require(status==200 and inventory['nodes'][0]['linux_smoke_current'] and inventory['nodes'][0]['state']=='Validating','Qualification inventory mismatch')
            require(request('/v1/nodes/heartbeat',{'sequence':4,'capabilities':{'host_generation_sha256':'e'*64}},opener=revoked)[0]==200,'Changed generation heartbeat failed')
            require(request('/v1/nodes/heartbeat',{'sequence':5,'capabilities':{'host_generation_sha256':generation}},opener=revoked)[0]==200,'Restored generation heartbeat failed')
            require(request('/v1/nodes/qualification/result',qualified_receipt,opener=revoked)[0]==409,'Old epoch result revived')
            status,inventory=request('/v1/nodes')
            require(status==200 and not inventory['nodes'][0]['linux_smoke_current'],'Old qualification remained current')
            expected_sequence=5
            result['qualification']={'challenge':challenge,'receipt':qualified_receipt,'accepted':accepted,'restart_replay_verified':True,'generation_reversion_invalidated':True}
        # Requalification can legitimately advance inventory after the earlier
        # lifecycle checkpoint. The agent is stopped; bind the denial probe to
        # its current server-side sequence, then require no subsequent change.
        status, before_revoke = request('/v1/nodes')
        require(status == 200 and len(before_revoke.get('nodes', [])) == 1 and before_revoke['nodes'][0]['id'] == node_id and before_revoke['nodes'][0]['state'] != 'Revoked', 'Pre-revocation inventory unavailable')
        expected_sequence = before_revoke['nodes'][0]['sequence']
        result['pre_revocation_sequence'] = expected_sequence
        require(request('/v1/nodes/' + node_id + '/revoke', {}, admin=True)[0] == 204, 'Node revoke failed')
        status, _ = request('/v1/nodes/heartbeat', {'sequence': expected_sequence+1, 'capabilities': {}}, opener=revoked)
        require(status == 403, 'Revoked certificate was not denied by database policy')
        status, inventory = request('/v1/nodes')
        require(status == 200 and inventory['nodes'][0]['state'] == 'Revoked' and inventory['nodes'][0]['sequence'] == expected_sequence, 'Revoked inventory changed')
        result['revoked_heartbeat_http_status'] = 403
        result['revoked_inventory'] = inventory['nodes'][0]
        result['passed'] = True
    except BaseException as error:
        result['error'] = str(error)
        raise
    finally:
        from failure_cp_summary import capture_failure
        capture_failure(result, sql, schema, created)
        terminal_cleanup_failures = []
        # A refused apply, incomplete journal or replacement never grants cleanup.
        try:
            if account_created:
                from managed_forwarding_reboot import require_account
                require_account()
            elif group_created:
                group = grp.getgrnam('shapebox')
                require(group.gr_gid == 61002 and not group.gr_mem, 'Service group changed')
            if applied:
                require(installed_identity(plan, installation_paths, unit_path, helper_unit) == installation,
                        'Installed roots changed during fixture')
            else:
                require_empty_installation(owned_paths, check_accounts=False)
        except BaseException as error:
            deferred_cleanup=True
            cleanup_preview_after_forwarding_failure(stop,service_log,hosts_guard,result)
            result.update(passed=False,cleanup_verified=False,retained_for_recovery=True,retained_work=str(work),retained_schema=schema,cleanup_error=str(error))
            (report/'result.json').write_text(json.dumps(result,indent=2)+'\n')
            raise
        if network_config is not None and network_config.get('closed_gate') is not None:
            try:
                from checkpoint_network_gate_artifacts import archive_gate_outcome
                gate_progress=(result.get('linux_product_candidate') or {}).get('checkpoint_closed_gate') or {}
                result['checkpoint_gate_released_artifact']=archive_gate_outcome(work,report,
                    gate_attempted=gate_progress.get('attempted',False),passed=result.get('passed') is True)
            except BaseException:
                terminal_cleanup_failures.append('released gate marker archive failed')

        if runtime_fixture is not None and hasattr(runtime_fixture,'terminal_relay_cleanup'):
            try:
                runtime_fixture.terminal_relay_cleanup()
            except BaseException:
                terminal_cleanup_failures.append('terminal relay client cleanup failed')
        failed_checkpoint = applied and options.managed_checkpoint and not result.get('passed')
        if failed_checkpoint or (options.helper_crash_recovery and 'helper_crash_process' in result and not result.get('passed')):
            # An interrupted checkpoint or partial recovery must retain the operator socket,
            # trusted profile, owned disks, node identity and private CP schema.
            # Automatic cleanup must not erase the context needed to finish it.
            deferred_cleanup=True
            retention_errors=[]
            try:command('systemctl','stop','shapebox-node.service')
            except BaseException as error:retention_errors.append('node stop: '+str(error))
            try:stop()
            except BaseException as error:retention_errors.append('gateway stop: '+str(error))
            try:
                if runtime_fixture is not None and hasattr(runtime_fixture,'profile'):
                    archive_runtime_diagnostics(runtime_fixture, report)
                for unit in ('shapebox-node.service','shapebox-helper.service'):
                    logs=subprocess.run(['journalctl','-u',unit,'-n','80','--no-pager','-o','cat'],capture_output=True,timeout=10)
                    (report/(unit+'.log')).write_bytes(logs.stdout)
            except BaseException as error:retention_errors.append('diagnostics: '+str(error))
            result.update(passed=False,cleanup_verified=False,retained_for_recovery=True,retained_work=str(work),retained_schema=schema,total_seconds=round(time.monotonic()-started,6))
            if retention_errors:result['retention_errors']=retention_errors
            (report/'result.json').write_text(json.dumps(result,indent=2)+'\n')
            print(json.dumps({'id':ident,'passed':False,'cleanup_verified':False,'retained_for_recovery':True}),flush=True)
        runtime_children_verified_before_forwarding=False
        if (options.managed_forwarding_reboot=='prepare' or options.managed_checkpoint or options.preview_gateway or options.preview_helper or options.desktop_candidate or options.file_stream or options.browser_file_stream) and not deferred_cleanup:
            from managed_forwarding_reboot import before_cleanup
            if options.managed_checkpoint or options.preview_gateway or options.preview_helper or options.desktop_candidate or options.file_stream or options.browser_file_stream:
                from desktop_fixture import cleanup_forwarding as before_cleanup
            try:
                runtime_children_verified_before_forwarding=forwarding_cleanup_with_runtime_proof(
                    result,runtime_fixture,command,before_cleanup,dict(globals(),**locals()))
                if applied and options.managed_checkpoint:
                    # Forwarding is restored. Check the original network baseline and
                    # archive runtime records before removing services or the schema.
                    archive_runtime_diagnostics(runtime_fixture, report)
                    result['managed_runtime_attempt']=runtime_fixture.evidence
                    result['runtime_cleanup']=runtime_fixture.cleanup(report)
            except BaseException as cleanup_error:
                cleanup_preview_after_forwarding_failure(stop,service_log,hosts_guard,result)
                result.update(passed=False,cleanup_verified=False,retained_for_recovery=True,retained_work=str(work),retained_schema=schema,cleanup_error=str(cleanup_error))
                (report/'result.json').write_text(json.dumps(result,indent=2)+'\n')
                raise
        if deferred_cleanup:
            if service_log:service_log.close()
        else:
            failures = list(terminal_cleanup_failures)
            if applied:
                for unit in ['shapebox-node.service','shapebox-helper.service']:
                    logs=subprocess.run(['journalctl','-u',unit,'-n','80','--no-pager','-o','cat'],capture_output=True,timeout=10)
                    (report/(unit+'.log')).write_bytes(logs.stdout)
                journal=Path('/var/lib/agents-cloud/service-install')
                if journal.exists():shutil.copytree(journal,report/'install-journal')
                try:
                    command('systemctl','stop','shapebox-node.service',check=False)
                    if result.get('passed') and runtime_fixture is not None and not runtime_children_verified_before_forwarding:
                        verify_runtime_children_before_stop(runtime_fixture,result)
                    command('systemctl','stop','shapebox-helper.service',check=False)
                    if persistent_helper_config is not None and persistent_helper_original is not None:persistent_helper_config.write_bytes(persistent_helper_original)
                    for unit in [unit_path,helper_unit]:
                        if unit.exists():
                            require(unit.is_file() and not unit.is_symlink(),'Unexpected unit during cleanup')
                            expected=plan['node_unit'] if unit==unit_path else plan['helper_unit']
                            require(unit.read_text()==expected,'Managed unit changed before cleanup')
                            unit.unlink()
                    for path in owned_paths:
                        if path.exists():
                            require(path.is_dir() and not path.is_symlink(),'Unexpected managed path during cleanup')
                            shutil.rmtree(path)
                    command('systemctl','daemon-reload')
                    command('systemctl','reset-failed','shapebox-node.service','shapebox-helper.service',check=False)
                except BaseException as error:failures.append(str(error))
            if runtime_fixture is not None and hasattr(runtime_fixture,'profile') and 'runtime_cleanup' not in result:
                try:
                    archive_runtime_diagnostics(runtime_fixture, report)
                except BaseException as error:failures.append(str(error))
            if persistent_cgroup is not None:
                try:
                    require(not persistent_cgroup.exists() or not any(p.is_dir() for p in persistent_cgroup.iterdir()),'Persistent cgroup child remains; retain fixture')
                    require_no_persistent_namespaces()
                    # The delegated unit subtree is owned and removed by systemd, never this fixture.
                except BaseException as error:
                    persistent_runtime_safe=False;failures.append(str(error))
            if runtime_fixture is not None and 'runtime_cleanup' not in result:
                if 'managed_runtime' not in result:result['managed_runtime_attempt']=runtime_fixture.evidence
                try:
                    require(persistent_runtime_safe,'Persistent ownership unresolved; retaining fixture')
                    result['runtime_cleanup']=runtime_fixture.cleanup(report)
                except BaseException as error:failures.append(str(error))
            if account_created:
                try:command('userdel','shapebox')
                except BaseException as error:failures.append(str(error))
            if group_created:
                try:
                    try:grp.getgrnam('shapebox')
                    except KeyError:pass
                    else:command('groupdel','shapebox')
                except BaseException as error:failures.append(str(error))
            try:
                stop()
            except BaseException as error:
                failures.append(str(error))
            if service_log:
                service_log.close()
            if created:
                try:
                    sql('DROP SCHEMA ' + schema + ' CASCADE')
                except BaseException as error:
                    failures.append(str(error))
            try:
                if hosts_guard is not None:
                    hosts_guard.close()
                    result['preview_hosts']=hosts_guard.evidence
                    require(hosts_guard.restored,'Preview host mappings not restored; retaining work')
                shutil.rmtree(work)
            except BaseException as error:
                failures.append(str(error))
            result['cleanup_verified'] = not failures and not work.exists() and not any(p.exists() or p.is_symlink() for p in [unit_path,helper_unit,*owned_paths])
            if failures:
                result.update(passed=False, cleanup_errors=failures)
            result['total_seconds'] = round(time.monotonic() - started, 6)
            (report / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps({'id': ident, 'passed': result['passed'], 'cleanup_verified': result['cleanup_verified']}), flush=True)
            require(not failures, 'Lab cleanup incomplete')


def archive_runtime_diagnostics(fixture, report):
    root = Path(fixture.profile['workspace'])
    for pattern in ('fleet/*/persistent/*.json', 'fleet/*/persistent-ownership/*.json',
                    'fleet/*/persistent-recovery/*.json', 'fleet/*/persistent-shutdown/*.json',
                    'persistent-network/*.json', 'fleet/*/persistent-network-released/*.json',
                    'fleet/*.json', 'qualification/operations/*.json'):
        for source in root.glob(pattern):
            require(source.resolve(strict=True) == source and source.is_file(), 'Unsafe diagnostic path')
            destination = report/'runtime-diagnostics'/source.relative_to(root)
            destination.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(source,destination)


def lab_database_environment():
    """Pass only the fixture's loopback connection parameters to PostgreSQL."""
    dsn = urllib.parse.urlsplit(os.environ.pop(TEST_DATABASE_ENV))
    require(dsn.scheme in ('postgres', 'postgresql') and dsn.hostname in ('127.0.0.1', 'localhost') and
            dsn.port in (None, 5432) and dsn.path == TEST_DATABASE_PATH and
            dsn.query in ('', 'sslmode=disable') and not dsn.fragment,
            'Only isolated disposable database is allowed')
    # Both libpq and the control plane can inherit hostaddr/service overrides.
    for name in list(os.environ):
        if name.startswith('PG'):
            del os.environ[name]
    pg = dict(os.environ, PGHOST=dsn.hostname, PGPORT='5432', PGDATABASE=TEST_DATABASE_PATH[1:],
              PGUSER=urllib.parse.unquote(dsn.username or ''), PGPASSWORD=urllib.parse.unquote(dsn.password or ''),
              PGCONNECT_TIMEOUT='5')
    if dsn.query:
        pg['PGSSLMODE'] = 'disable'
    return dsn, pg


def verify_checkpoint_cleanup(result, fixture, context):
    """Check durable releases and host state before clearing forwarding journals."""
    candidate = result['linux_product_candidate']
    require(all(candidate.get(key) is True for key in ('completed','deleted','reservations_released')),
            'Checkpoint cleanup incomplete')
    options = context['options']
    if options.checkpoint_network:
        # Keep the fixture for typed recovery if the witnessed disk workload
        # is incomplete. Launcher validation would be too late for cleanup.
        from checkpoint_network_cycle_count import validate_cycle_count
        cycles = 100 if options.checkpoint_io_cycles is None else options.checkpoint_io_cycles
        validate_cycle_count(result, cycles)
    elif options.checkpoint_io_reliability and not context['android_config']:
        from checkpoint_disk_progress import summarize
        evidence = summarize(candidate, candidate['checkpoint_io_reliability'], True)
        # Archived v1 reports remain readable, but cannot authorize fresh cleanup.
        require(evidence.get('budget_version') == 2, 'Receipt-aware disk evidence required before cleanup')
        require(evidence['verified_cycles'] == (options.checkpoint_io_cycles or 100), 'Incomplete checkpoint cycles')
    remaining = context['sql']('SET search_path TO '+context['schema']+""";
        SELECT EXISTS(SELECT 1 FROM machines WHERE observed_state <> 'deleted')
        OR EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL)
        OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE released_at IS NULL);""")
    require(remaining.strip() == 'f', 'Machine or checkpoint ownership unresolved')
    require_no_persistent_namespaces()
    for runs in (fixture.root/'runtime/runs', fixture.root/'runtime/qualification/runs'):
        require(not runs.is_symlink() and (not runs.exists() or not any(runs.iterdir())),
                'Runtime ownership unresolved; retain fixture')
    from managed_smoke import network_state
    observed = network_state()
    require(fixture.network_before is not None and observed == dict(fixture.network_before, forwarding='1'),
            'Unexpected network ownership before forwarding cleanup')


def require_empty_installation(owned_paths, *, check_accounts=True):
    """Refuse both layouts. The legacy name is the unchanged lab DATA basename.

    The legacy paths below are read-only probes and never enter owned_paths.
    """
    import grp, pwd
    probes = [*owned_paths, DATA/'node-agent', DATA/'install-journal', DATA/'service-network']
    units = []
    for product in ('shapebox', DATA.name):
        probes.extend([Path('/opt')/(product+'-services'), Path('/etc')/(product+'-services'),
                       Path('/opt')/(product+'-node'), Path('/etc')/(product+'-node'),
                       Path('/var/lib')/(product+'-node'), Path('/run')/(product+'-helper')])
        for role in ('node', 'helper', 'network'):
            name = product+'-'+role+'.service'
            units.append(name)
            probes.extend([Path('/etc/systemd/system')/name, Path('/etc/systemd/system')/(name+'.d'),
                           Path('/etc/systemd/system/multi-user.target.wants')/name,
                           Path('/sys/fs/cgroup/system.slice')/name])
    for path in dict.fromkeys(probes):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise RuntimeError('Installation path already exists: '+str(path))
    for unit in units:
        state = subprocess.run(['systemctl', 'show', unit, '--property=LoadState', '--value'],
                               capture_output=True, timeout=10)
        require(state.returncode in (0, 4) and state.stdout.strip() == b'not-found', 'Existing service must not be adopted: '+unit)
    if check_accounts:
        for lookup, value in [(pwd.getpwuid,61002), (grp.getgrgid,61002),
                              (pwd.getpwnam,'shapebox'), (grp.getgrnam,'shapebox'),
                              (pwd.getpwnam,DATA.name), (grp.getgrnam,DATA.name)]:
            try:
                lookup(value)
            except KeyError:
                continue
            raise RuntimeError('Dedicated lab account identity already exists')


def installed_identity(plan, owned_paths, unit_path, helper_unit):
    """Bind teardown to this successful apply, including its protected intent."""
    identities = []
    paths = list(owned_paths)
    if plan.get('forwarding'):
        paths.append(DATA/'service-network')
        network_unit = unit_path.parent/'shapebox-network.service'
        info = network_unit.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
                network_unit.read_text() == plan['forwarding']['unit'], 'Forwarding unit changed')
    for path in paths:
        info = path.lstat()
        owner = 61002 if path == DATA/'service-agent' else 0
        mode = 0o755 if path == Path('/opt/shapebox-services') else 0o700
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == owner and
                stat.S_IMODE(info.st_mode) == mode, 'Unexpected managed root')
        identities.append((info.st_dev, info.st_ino))
    for unit, key in ((unit_path,'node_unit'),(helper_unit,'helper_unit')):
        info = unit.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and unit.read_text() == plan[key],
                'Managed unit changed before cleanup')
    intent = DATA/'service-install'/'intent.json'
    info = intent.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600 and
            json.loads(intent.read_text()) == dict(version=1,plan_sha256=plan['plan_sha256'],uid=61002,gid=61002),
            'Installer intent differs from the fixture plan')
    return identities


if __name__ == '__main__':
    main()

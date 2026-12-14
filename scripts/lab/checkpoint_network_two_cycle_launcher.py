"""Explicit two-cycle QGA launcher. Never retries an uncertain guest launch."""
from checkpoint_network_cycle_count import run_budgets
from lab_identity import LABS, validate_identity
import argparse
import base64
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import stat
import time

from checkpoint_network_qga_reader import QGALabReader
from checkpoint_network_witness_controller import SSHReader, document, final_summary, require, unique, write_json

PARENT = r'''
import base64,json,subprocess,sys
vm,uuid,payload=sys.argv[1:]
p=subprocess.run(['virsh','domuuid',vm],capture_output=True,timeout=10)
assert p.returncode==0 and p.stdout.decode().strip()==uuid
q=json.loads(base64.b64decode(payload,validate=True))
p=subprocess.run(['virsh','qemu-agent-command',uuid,json.dumps(q)],capture_output=True,timeout=20)
assert p.returncode==0 and len(p.stdout)<=262144
r=json.loads(p.stdout);assert 'return' in r and 'error' not in r
print(json.dumps(r['return']))
'''

# Include these functions in the controller-supplied guest code. Never
# import a verifier or obtain a manifest pin from the delivered bundle.
def parents(path):
    for directory in Path(path).parents:
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Unsafe directory')


def digest(path, bound=128 << 20, allow_empty=False, capture=None):
    parents(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and not info.st_mode & 0o022 and (0 if allow_empty else 1) <= info.st_size <= bound,
                'Unsafe input')
        total = 0
        h = hashlib.sha256()
        while True:
            block = f.read(1 << 20)
            if not block:
                break
            total += len(block)
            require(total <= bound, 'Input grew')
            h.update(block)
            if capture is not None:
                capture.extend(block)
        current = os.fstat(fd)
        require(total == info.st_size == current.st_size and info.st_ctime_ns == current.st_ctime_ns
                and os.path.samestat(info, Path(path).lstat()), 'Changed input')
        return h.hexdigest()


def network_inputs():
    modules = """
        service_split_smoke lab_identity qualification_provenance_fixture
        checkpoint_network_config checkpoint_network_cycle_count checkpoint_network_fixture checkpoint_joint_capacity
        checkpoint_network_peer checkpoint_network_gate_artifacts checkpoint_gate_observer
        checkpoint_ack_fixture checkpoint_disk_progress checkpoint_exec_capacity
        checkpoint_io_reliability_fixture checkpoint_exec_budget checkpoint_exec_retirement_budget
        checkpoint_retirement_admission managed_checkpoint_fixture managed_forwarding_reboot
        managed_smoke linux_product_fixture runtime_install_fixture runtime_ownership_fixture
        desktop_fixture browser_machine_fixture file_stream_browser_fixture persistent_user_workflow
        resource_envelope_fixture paired_snapshot_fixture boot_smoke local_helper_smoke
        network cli_failure_evidence failure_cp_summary
    """.split()
    required = {'scripts/lab/' + name + '.py' for name in modules}
    required.update({'scripts/lab/labidentity/identity.go', 'scripts/lab/qualification-provenance-observer/main.go'})
    required.update('bin/' + name for name in ('control-plane', 'shapebox', 'node-agent', 'guest-agent',
                                                'lab-network-io', 'qualification-provenance-observer'))
    return required


def inventory_files(raw):
    # The outer pin always authenticates the original JSON bytes, regardless
    # of the representation chosen by the trusted renderer.
    files = document(raw, 1 << 20)
    if set(files) == {'sha256_base64'}:
        files = files['sha256_base64']
        require(type(files) is dict and len(files) <= 10000, 'Invalid Base64 inventory')
        for name, pin in files.items():
            require(isinstance(pin, str) and len(pin) == 44, 'Invalid Base64 digest')
            decoded = base64.b64decode(pin, validate=True)
            require(len(decoded) == 32 and base64.b64encode(decoded).decode('ascii') == pin,
                    'Noncanonical Base64 digest')
            files[name] = decoded.hex()
    return files


def verify_inventory(root, manifest_sha):
    # Parse the same bytes whose digest was approved. Include all files in
    # the comparison, especially unlisted import candidates and bytecode.
    raw = bytearray()
    require(digest(root / 'source-sha256.json', 1 << 20, capture=raw) == manifest_sha,
            'Wrong source manifest')
    files = inventory_files(bytes(raw))
    required = network_inputs()
    require(required <= files.keys() and len(files) <= 10000 and 'source-sha256.json' not in files,
            'Incomplete source inventory')
    directories = set()
    for name, pin in files.items():
        path = Path(name)
        require(path.parts and len(path.parts) <= 64 and not path.is_absolute() and '..' not in path.parts and str(path) == name
                and '__pycache__' not in path.parts and path.suffix not in ('.pyc', '.pyo')
                and isinstance(pin, str) and re.fullmatch('[0-9a-f]{64}', pin), 'Invalid inventory entry')
        directories.update(path.parents)

    # Do not let an unexpected directory consume unlimited memory or
    # silently suppress an unreadable child. Traverse only declared paths.
    pending = [root]
    seen = set()
    manifest_seen = False
    remaining = 512 << 20
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                path = Path(entry.path)
                relative = path.relative_to(root)
                name = str(relative)
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    require(relative in directories, 'Unexpected source directory')
                    pending.append(path)
                    continue
                if name == 'source-sha256.json':
                    require(stat.S_ISREG(info.st_mode), 'Unexpected source manifest')
                    manifest_seen = True
                    continue
                require(name in files and stat.S_ISREG(info.st_mode), 'Unexpected source input')
                require(digest(path, min(128 << 20, remaining), allow_empty=name not in required) == files[name],
                        'Source digest differs')
                remaining -= info.st_size
                seen.add(name)
    require(manifest_seen and seen == files.keys(), 'Missing source input')


GUEST = '''import base64,contextlib,hashlib,importlib.util,json,os,pathlib,re,stat,sys,tempfile
from pathlib import Path
if not __debug__: raise RuntimeError("Optimized guest refused")
''' + '\n'.join(inspect.getsource(fn) for fn in (
    require, unique, document, parents, digest, network_inputs, inventory_files, verify_inventory)) + r'''
bundle,candidate,config,initrd,manifest_sha,source_commit,cycles=sys.argv[1:]
cycles=int(cycles);assert cycles in (2,100)
root=pathlib.Path(bundle)
for value in (candidate+'/manifest.json',config,initrd):parents(value)
verify_inventory(root,manifest_sha)
sys.path.insert(0,str(root/'scripts/lab'))
for name in network_inputs():
 if name.endswith('.py'):
  spec=importlib.util.find_spec(Path(name).stem)
  require(spec and spec.origin==str(root/name),'Unexpected harness module')
from checkpoint_network_config import load as load_network_config
from qualification_provenance_fixture import verify_binary
initial_config=load_network_config(config,root/'bin')
config_sha=digest(config,16384)
assert initial_config.get('closed_gate') and initial_config['source_commit']==source_commit
# Use the same observer pin check as service-split before importing it.
verify_binary(initial_config,root/'bin')
import service_split_smoke as lab
lab.BIN=root/'bin'
sys.argv=['service_split_smoke.py','--runtime-install-policy','--linux-product-candidate',candidate,'--managed-checkpoint','--checkpoint-io-reliability','--checkpoint-io-cycles',str(cycles),'--checkpoint-network','--checkpoint-network-config',config,'--snapshot-initrd',initrd]
# Do not relay arbitrary fixture/exception output through QGA: only its terminal
# summary is published after verification. Detailed owned lab reports remain.
with tempfile.TemporaryFile(mode='w+',encoding='utf-8') as capture:
 with contextlib.redirect_stdout(capture),contextlib.redirect_stderr(capture):lab.main()
 capture.seek(0,2);assert capture.tell()<=32*1024*1024
 capture.seek(0);lines=[line for line in capture if line.strip()]
 summary=json.loads(lines[-1]);assert summary['passed'] and summary['cleanup_verified']
verify_inventory(root,manifest_sha)
assert digest(config,16384)==config_sha
assert load_network_config(config,root/'bin')==initial_config
for name,sha in initial_config['binary_sha256'].items():assert digest(root/'bin'/name)==sha
from checkpoint_network_cycle_count import validate_cycle_count,run_budgets
import re
assert re.fullmatch('service-split-[0-9a-f]{12}',summary['id'])
report=pathlib.Path('/var/lib/agents-cloud/reports')/summary['id']/'result.json'
parents(report)
fd=os.open(report,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as stream:
 metadata=os.fstat(stream.fileno());assert stat.S_ISREG(metadata.st_mode) and metadata.st_uid==0 and not metadata.st_mode&0o022 and metadata.st_size<=32*1024*1024
 raw=stream.read(32*1024*1024+1);assert len(raw)==metadata.st_size
result=json.loads(raw);assert result['id']==summary['id'] and result['passed'] and result['cleanup_verified']
summary['checkpoint_network_cycles']=validate_cycle_count(result,cycles)
print(json.dumps(summary,separators=(',',':')))
'''

GUEST = 'try:\n' + '\n'.join(' '+line for line in GUEST.splitlines()) + "\nexcept BaseException as error:\n import json,sys\n print(json.dumps({'guest_error_type':type(error).__name__}),file=sys.stderr)\n sys.exit(1)\n"


def guest_command(bundle, candidate, config, initrd, manifest_sha, source_commit, cycles=2, lab_vm="agents-cloud-m0-01", lab_uuid=LABS["agents-cloud-m0-01"]):
    for value in (bundle,candidate,config,initrd):
        if not re.fullmatch(r'/[A-Za-z0-9_./-]+',value) or '..' in Path(value).parts or str(Path(value))!=value:
            raise ValueError('Explicit canonical lab paths required')
    if not re.fullmatch('[0-9a-f]{64}',manifest_sha):raise ValueError('Pinned source manifest digest required')
    if not re.fullmatch('[0-9a-f]{40}',source_commit):raise ValueError('Expected source commit required')
    if type(cycles) is not int or cycles not in (2,100):raise ValueError('Cycles must be 2 or 100')
    validate_identity(lab_vm,lab_uuid,0)
    script='set -euo pipefail\ntest "$(id -u)" = 0\ntest "$(hostname)" = '+shlex.quote(lab_vm)+'\ntest "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid)" = '+shlex.quote(lab_uuid.lower())+'\nset -a\n. /opt/agents-cloud-lab/secrets/postgres-test.env\nset +a\n'
    script+='exec /usr/bin/python3 -I -B -c '+shlex.quote(GUEST)+' '+ ' '.join(shlex.quote(v) for v in (bundle,candidate,config,initrd,manifest_sha,source_commit,str(cycles)))
    return {'execute':'guest-exec','arguments':{'path':'/bin/bash','arg':['-lc',script],'capture-output':True}}


def observe(call, handle, directory, timeout, sleep=time.sleep, monotonic=time.monotonic, expected_cycles=2):
    end=monotonic()+timeout
    while monotonic()<end:
        result=call({'execute':'guest-exec-status','arguments':{'pid':handle['pid']}})
        if result.get('exited'):
            # Never print captured stderr: exception text may contain configuration.
            diagnostic={}
            try:
                raw=base64.b64decode(result.get('err-data',''),validate=True)
                if len(raw)<=256:
                    value=json.loads(raw)
                    if set(value)=={'guest_error_type'} and re.fullmatch('[A-Za-z]{1,64}',value['guest_error_type']):diagnostic=value
            except (ValueError,TypeError):pass
            write_json(directory/'terminal.json',dict(diagnostic,exited=True,exitcode=result.get('exitcode'),signal=result.get('signal'),out_truncated=bool(result.get('out-truncated')),err_truncated=bool(result.get('err-truncated'))))
            if result.get('exitcode')!=0 or result.get('out-truncated') or result.get('err-truncated'):
                raise ValueError('Guest launcher failed; inspect owned lab reports')
            raw=base64.b64decode(result.get('out-data',''),validate=True)
            summary=final_summary(raw)
            if summary.get('checkpoint_network_cycles')!=expected_cycles:raise ValueError('Observed cycle count differs')
            return summary
        sleep(2)
    raise TimeoutError('Guest launch observation timed out; retain handle and do not restart')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ('parent-ssh-target','lab-vm','lab-vm-uuid','bundle','candidate','network-config','snapshot-initrd','source-manifest-sha256','source-commit','state-directory'):p.add_argument('--'+flag,required=True)
    p.add_argument('--timeout',type=int,help='Observation budget; defaults depend on cycles')
    p.add_argument('--cycles',type=int,choices=(2,100),default=2)
    a=p.parse_args()
    if a.timeout is None:a.timeout=run_budgets(a.cycles)['launcher']
    if not 30<=a.timeout<=run_budgets(100)['launcher'] or not Path(a.state_directory).is_absolute():p.error('Bounded timeout and new absolute state directory required')
    payload=guest_command(a.bundle,a.candidate,a.network_config,a.snapshot_initrd,a.source_manifest_sha256,a.source_commit,a.cycles,a.lab_vm,a.lab_vm_uuid)
    directory=Path(a.state_directory);directory.mkdir(mode=0o700)
    parent=SSHReader(a.parent_ssh_target);QGALabReader(parent,a.lab_vm,a.lab_vm_uuid)
    write_json(directory/'launch-intent.json',dict(vm=a.lab_vm,uuid=a.lab_vm_uuid,bundle=a.bundle,candidate=a.candidate,source_manifest_sha256=a.source_manifest_sha256,source_commit=a.source_commit,requested_cycles=a.cycles,launch_may_be_live=True))
    try:
        with parent.warm():
            def call(value):
                encoded=base64.b64encode(json.dumps(value).encode()).decode()
                raw=subprocess.check_output(parent.command(PARENT,(a.lab_vm,a.lab_vm_uuid,encoded)),timeout=35,stderr=subprocess.DEVNULL)
                return document(raw,262144)
            result=call(payload)  # Exactly once, even if the acknowledgement is lost.
            if type(result.get('pid')) is not int or result['pid']<=0:raise ValueError('Missing guest process handle')
            handle=dict(pid=result['pid'],vm=a.lab_vm,uuid=a.lab_vm_uuid,launch_time=time.time())
            write_json(directory/'live-handle.json',handle)
            summary=observe(call,handle,directory,a.timeout,expected_cycles=a.cycles)
        print(json.dumps(summary))
    except BaseException as error:
        write_json(directory/'observation-failure.json',dict(completed=False,error_type=type(error).__name__,automatic_restart=False,may_be_live=not (directory/'terminal.json').exists()))
        raise SystemExit('Launcher did not establish successful completion; retain state directory and reconcile exact VM/process')

if __name__=='__main__':main()

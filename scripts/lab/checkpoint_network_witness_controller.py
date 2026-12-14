#!/usr/bin/env python3
"""Controller orchestration; only SSH aliases stay here, never witness keys in lab.

Run an explicit operator command after the read-only witness sampler is ready.
A timed-out command is retained for operator recovery, never silently killed.
"""
from checkpoint_network_cycle_count import validate_cycle_count,run_budgets,MAX_WITNESS_SAMPLE_BYTES,MAX_WITNESS_SAMPLE_ROWS,MAX_NETWORK_REQUESTS
import argparse
import contextlib
import tempfile
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

from checkpoint_network_cycle_evidence import check_cycles
from checkpoint_network_witness_observer import REMOTE, measure_clock, stable_clock_bounds, validate_gate
from checkpoint_network_clock_window import capture_clock_window, bounds_near_gate, MAX_WINDOWS

MAX_SAMPLES = MAX_WITNESS_SAMPLE_BYTES
MAX_REPORT = 32 << 20


def require(ok, message):
    if not ok: raise ValueError(message)


def write_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, separators=(',', ':')); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'Duplicate evidence field')
        out[key] = value
    return out


def document(raw, limit):
    require(isinstance(raw, bytes) and 0 < len(raw) <= limit, 'Evidence document missing or oversized')
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict, 'Evidence object required')
    return value


def final_summary(raw):
    require(0 < len(raw) <= MAX_REPORT, 'Run output missing or oversized')
    lines = [line for line in raw.splitlines() if line.strip()]
    summary = document(lines[-1], 4096)
    require(re.fullmatch(r'service-split-[0-9a-f]{12}', summary.get('id', '')) and
            summary.get('passed') is True and summary.get('cleanup_verified') is True, 'Run or cleanup did not pass')
    return summary


def bind_operation(report, gate, *, run_id, report_id, expected_cycles=2):
    require(report.get('id') == report_id and report.get('passed') is True and report.get('cleanup_verified') is True,
            'Foreign or unsuccessful lab report')
    product = report.get('linux_product_candidate') or {}
    managed, network = product.get('managed_checkpoint') or {}, product.get('checkpoint_network') or {}
    require(managed.get('completed') is True and network.get('completed') is True and network.get('run_id') == run_id,
            'Managed network acceptance incomplete')
    validate_cycle_count(report,expected_cycles)
    runtime = managed['cycles'][0].get('resume_runtime') or {}
    request = (network['cycles'][0].get('network_restore') or {}).get('request') or {}
    operation = runtime.get('operation_id')
    require(isinstance(operation, str) and re.fullmatch('[0-9a-f]{32}', operation) and
            request.get('resume_operation_id') == operation == gate.get('operation_id') and
            request.get('resume_command_sha256') == runtime.get('command_sha256') == gate.get('command_sha256') and
            re.fullmatch('[0-9a-f]{64}', gate.get('command_sha256', '')) and gate.get('run_id') == run_id,
            'Released gate does not match CP accepted resume identity')
    return operation


def validate_acceptance(*, report_raw, gate_raw, samples_raw, summary, run_id, clocks, expected_cycles=2):
    report, gate = document(report_raw, MAX_REPORT), document(gate_raw, 1 << 20)
    archived = report.get('checkpoint_gate_released_artifact') or {}
    require(archived.get('file') == 'checkpoint-gate-released.json' and archived.get('bytes') == len(gate_raw) and
            archived.get('sha256') == hashlib.sha256(gate_raw).hexdigest(), 'Released marker archive binding differs')
    operation = bind_operation(report, gate, run_id=run_id, report_id=summary['id'],expected_cycles=expected_cycles)
    require(type(summary.get('checkpoint_network_cycles')) is int
            and summary['checkpoint_network_cycles'] == expected_cycles, 'Launcher cycle count differs')
    require(0 < len(samples_raw) <= MAX_SAMPLES and samples_raw.endswith(b'\n'), 'Witness samples missing, oversized or partial')
    rows = [document(line, 4096) for line in samples_raw.splitlines()]
    require(len(rows) <= MAX_WITNESS_SAMPLE_ROWS, 'Witness sample count exceeds bound')
    selected = None
    if 'windows' in clocks:
        selected = bounds_near_gate(clocks['windows'], gate)
        witness, lab = selected['witness'], selected['lab']
        left, right = (clocks['windows'][selected[k]] for k in ('before_index', 'after_index'))
        retained_clocks = {name: {key: row[key] for key in ('witness', 'lab')}
                           for name, row in (('before', left), ('after', right))}
        retained_clocks['gate_window'] = dict(before=left, after=right)
    else:
        witness = stable_clock_bounds(clocks['before']['witness'], clocks['after']['witness'])
        lab = stable_clock_bounds(clocks['before']['lab'], clocks['after']['lab'])
        retained_clocks = clocks
    proof = validate_gate(rows, gate, run_id=run_id, operation_id=operation, witness_offset=witness, lab_offset=lab)
    require(rows[0]['sequence'] == 0, 'Nonempty initial witness')
    try:
        final = check_cycles(report['linux_product_candidate'], dict(requested_cycles=expected_cycles, **proof))
    except (KeyError, TypeError, IndexError, AttributeError) as err:
        raise ValueError('Incomplete cycle evidence') from err
    require(rows[-1]['sequence'] >= final, 'Final receipt beyond samples')
    return dict(version=1, completed=True, requested_cycles=expected_cycles, observed_cycles=expected_cycles, report_id=summary['id'], operation_id=operation,
                command_sha256=gate['command_sha256'], **proof,
                report_sha256=hashlib.sha256(report_raw).hexdigest(), released_marker_sha256=hashlib.sha256(gate_raw).hexdigest(),
                samples_sha256=hashlib.sha256(samples_raw).hexdigest(), clock_bounds=retained_clocks)


class SSHReader:
    def __init__(self, alias):
        require(re.fullmatch(r'(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', alias), 'Invalid SSH target')
        self.prefix = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=10', alias]

    @contextlib.contextmanager
    def warm(self):
        # A fresh short private socket avoids both PATH limits and adopting an
        # unrelated multiplex master. The controller owns its complete lifetime.
        original = self.prefix[:]
        with tempfile.TemporaryDirectory(prefix='ac-clock-', dir='/tmp') as directory:
            os.chmod(directory, 0o700)
            socket = str(Path(directory)/'socket')
            base, target = original[:-1], original[-1]
            started = False
            try:
                subprocess.run(base+['-S',socket,'-M','-N','-f','-o','ControlMaster=yes','-o','ControlPersist=no',target], check=True, timeout=20)
                started = True
                self.prefix=base+['-S',socket,'-o','ControlMaster=no',target]
                subprocess.run(base+['-S',socket,'-O','check',target],check=True,timeout=10,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                yield self
            finally:
                self.prefix=original
                subprocess.run(base+['-S',socket,'-O','exit',target],check=started,timeout=10,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def command(self, script, args=()):
        encoded = base64.b64encode(script.encode()).decode()
        # Arguments are bounded identifiers/decimal values or base64, never shell syntax.
        require(all(re.fullmatch('[A-Za-z0-9+/=_.-]+', str(arg)) for arg in args), 'Invalid read-only remote argument')
        return self.prefix + ["python3 -u -c \"import base64;exec(base64.b64decode('" + encoded + "'))\" " + ' '.join(map(str, args))]

    def clock(self):
        raw = subprocess.check_output(self.command('import time;print(time.time())'), timeout=15)
        require(len(raw) < 64, 'Clock response oversized')
        return float(raw)

    def report_file(self, report_id, name, bound):
        require(re.fullmatch(r'service-split-[0-9a-f]{12}', report_id) and name in ('result.json', 'checkpoint-gate-released.json'), 'Invalid exact report selection')
        script = """import os,stat,sys
for prefix in ('/var','/var/lib','/var/lib/agents-cloud','/var/lib/agents-cloud/reports'):
 s=os.lstat(prefix);assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022
directory='/var/lib/agents-cloud/reports/'+sys.argv[1]
d=os.lstat(directory);assert stat.S_ISDIR(d.st_mode) and d.st_uid==0 and stat.S_IMODE(d.st_mode)==0o700
path=directory+'/'+sys.argv[2]
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
s=os.fstat(fd); bound=int(sys.argv[3])
assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and s.st_nlink==1 and 0<s.st_size<=bound
raw=os.read(fd,bound+1);os.close(fd);assert len(raw)==s.st_size
sys.stdout.buffer.write(raw)
"""
        return subprocess.check_output(self.command(script, (report_id, name, bound)), timeout=20)


def first_sample(path, sampler, run_id, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        require(sampler.poll() is None, 'Witness sampler failed before run')
        with open(path, 'rb') as stream: raw = stream.read(4097)
        if b'\n' in raw:
            item = document(raw.split(b'\n', 1)[0], 4096)
            require(item.get('version') == 1 and item.get('run_id') == run_id and type(item.get('max_sequence')) is int and item['max_sequence']==MAX_NETWORK_REQUESTS, 'Foreign first witness sample or endpoint sequence cap')
            require(type(item.get('sequence')) is int and item['sequence'] == 0, 'Nonempty initial witness')
            return
        time.sleep(.1)
    raise ValueError('Witness sampler readiness timed out')


def orchestrate(*, witness, lab, run_id, directory, command, timeout, process_factory=subprocess.Popen, directory_precreated=False, expected_cycles=2):
    directory = Path(directory)
    if directory_precreated:
        metadata=directory.lstat()
        require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid==os.geteuid() and stat.S_IMODE(metadata.st_mode)==0o700 and not any(directory.iterdir()), 'Controller output directory is not newly owned')
    else:directory.mkdir(mode=0o700)
    sampler = runner = None
    handles = []
    def cleanup(require_live=False):
        nonlocal sampler
        errors=[]
        if sampler is not None:
            if require_live and sampler.poll() is not None:
                errors.append(ValueError('Witness sampler failed before final cleanup'))
            try:
                if sampler.poll() is None:
                    os.killpg(sampler.pid,signal.SIGTERM)
                    try:sampler.wait(timeout=5)
                    except subprocess.TimeoutExpired:os.killpg(sampler.pid,signal.SIGKILL);sampler.wait(timeout=5)
                sampler=None
            except BaseException as error:errors.append(error)
        for stream in handles:
            if not stream.closed:
                try:stream.flush();os.fsync(stream.fileno())
                except BaseException as error:errors.append(error)
                finally:stream.close()
        if errors:raise errors[0]
    try:
        initial = capture_clock_window(witness, lab, measure_clock)
        clocks = {'before': {key: initial[key] for key in ('witness', 'lab')}, 'windows': [initial]}
        write_json(directory/'clocks-before.json', clocks['before'])
        def output(name):
            fd=os.open(directory/name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
            handle=os.fdopen(fd,'wb');handles.append(handle);return handle
        sample_path=directory/'witness-samples.jsonl'
        clock_stream=output('clock-windows.jsonl')
        clock_digest=hashlib.sha256()
        def retain_clock(row):
            raw=json.dumps(row,separators=(',',':')).encode()+b'\n'
            require(len(raw)<=1024 and len(clocks['windows'])<=MAX_WINDOWS,'Clock evidence budget exceeded')
            clock_stream.write(raw);clock_stream.flush();os.fsync(clock_stream.fileno());clock_digest.update(raw)
        retain_clock(initial)
        sampler=process_factory(witness.command(REMOTE,(run_id,timeout+120)), stdout=output(sample_path.name), stderr=output('witness-stderr.log'), stdin=subprocess.DEVNULL,start_new_session=True)
        first_sample(sample_path,sampler,run_id)
        runner=process_factory(command,stdout=output('run-stdout.log'),stderr=output('run-stderr.log'),stdin=subprocess.DEVNULL,start_new_session=True)
        write_json(directory/'run-process.json',dict(pid=runner.pid,completed=False))
        clock_error = None
        deadline = time.monotonic()+timeout
        try:
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0:raise subprocess.TimeoutExpired(command,timeout)
                try:
                    code=runner.wait(timeout=min(10,remaining))
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic()>=deadline:raise
                    if clock_error is None:
                        try:
                            row=capture_clock_window(witness,lab,measure_clock)
                            clocks['windows'].append(row);retain_clock(row)
                        except Exception as error:
                            # A failed observer invalidates acceptance, but must
                            # not interrupt the owned workload or its cleanup.
                            clock_error=type(error).__name__
                            write_json(directory/'clock-error.json',dict(error_type=clock_error))
        except subprocess.TimeoutExpired:
            # Killing an SSH wrapper could bypass the lab's owned cleanup. Keep
            # its PID and logs, fail acceptance, and require operator recovery.
            raise ValueError('Run timed out; command retained for operator recovery')
        require(code==0, 'Run command failed')
        require(sampler.poll() is None, 'Witness sampler exited before run completion')
        try:
            final = capture_clock_window(witness,lab,measure_clock)
            clocks['windows'].append(final);retain_clock(final)
            clocks['after']={key:final[key] for key in ('witness','lab')}
            write_json(directory/'clocks-after.json',clocks['after'])
        except Exception as error:
            clock_error=type(error).__name__
            write_json(directory/'clock-final-error.json',dict(error_type=clock_error))
        with open(directory/'run-stdout.log','rb') as stream: run_output=stream.read(MAX_REPORT+1)
        summary=final_summary(run_output)
        report_raw=lab.report_file(summary['id'],'result.json',MAX_REPORT)
        gate_raw=lab.report_file(summary['id'],'checkpoint-gate-released.json',1<<20)
        # Check complete records while sampler is still live; partial final writes
        # are excluded, and the exact validated prefix is retained independently.
        with open(sample_path,'rb') as stream: raw=stream.read(MAX_SAMPLES+1)
        require(len(raw)<=MAX_SAMPLES,'Witness sample budget exceeded')
        end=raw.rfind(b'\n'); samples_raw=raw[:end+1]
        require(sampler.poll() is None, 'Witness sampler failed during evidence collection')
        # Preserve exact fetched artifacts even if independent validation fails.
        for name,data in (('lab-result.json',report_raw),('gate-released.json',gate_raw),('collected-witness-samples.jsonl',samples_raw)):
            with output(name) as stream: stream.write(data);stream.flush();os.fsync(stream.fileno())
        require(clock_error is None,'Periodic clock observation failed')
        proof=validate_acceptance(report_raw=report_raw,gate_raw=gate_raw,samples_raw=samples_raw,summary=summary,run_id=run_id,clocks=clocks,expected_cycles=expected_cycles)
        proof['clock_windows_sha256']=clock_digest.hexdigest()
        with output('validated-witness-samples.jsonl') as stream:stream.write(samples_raw);stream.flush();os.fsync(stream.fileno())
        from checkpoint_network_terminal import terminal_client
        terminal = terminal_client(report_raw, proof)
        cleanup(require_live=True)
        write_json(directory/'terminal-client.json', terminal)
        proof['terminal_client_sha256'] = hashlib.sha256((directory/'terminal-client.json').read_bytes()).hexdigest()
        write_json(directory/'acceptance.json',proof)
        return proof
    except BaseException as error:
        if (directory/'acceptance.json').exists(): (directory/'acceptance.json').unlink()
        write_json(directory/'failure.json',dict(completed=False,error_type=type(error).__name__,command_pid=runner.pid if runner else None,
                                               command_running=runner is not None and runner.poll() is None))
        raise
    finally:
        cleanup()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--witness-ssh-alias',default='agents-cloud-network-test')
    location=p.add_mutually_exclusive_group(required=True)
    location.add_argument('--lab-ssh-alias')
    location.add_argument('--parent-ssh-target',help='Parent SSH target hosting the exact libvirt lab VM')
    p.add_argument('--lab-vm',help='Exact existing libvirt VM for QGA reads')
    p.add_argument('--lab-vm-uuid',help='Pinned UUID of that same existing lab VM')
    p.add_argument('--run-id',required=True)
    p.add_argument('--cycles',type=int,choices=(2,100),default=2)
    p.add_argument('--output-directory',required=True)
    p.add_argument('--timeout',type=int,help='Observation budget; defaults depend on cycles')
    p.add_argument('command',nargs=argparse.REMAINDER)
    a=p.parse_args()
    if a.timeout is None:a.timeout=run_budgets(a.cycles)['controller']
    command=a.command[1:] if a.command[:1]==['--'] else a.command
    if not re.fullmatch('[0-9a-f]{32}',a.run_id) or not 30<=a.timeout<=run_budgets(100)['controller'] or not Path(a.output_directory).is_absolute() or not command:p.error('Explicit bounded run command, identity and new absolute output directory required')
    if bool(a.parent_ssh_target) != bool(a.lab_vm) or bool(a.parent_ssh_target) != bool(a.lab_vm_uuid): p.error('--parent-ssh-target requires --lab-vm and --lab-vm-uuid; direct lab SSH excludes them')
    def terminated(signum, frame): raise RuntimeError('Controller terminated; run retained for recovery')
    directory=Path(a.output_directory)
    directory.mkdir(mode=0o700)  # Refuse pre-existing user artifacts before any SSH action.
    previous=signal.signal(signal.SIGTERM,terminated)
    try:
        with contextlib.ExitStack() as stack:
            witness=stack.enter_context(SSHReader(a.witness_ssh_alias).warm())
            transport=stack.enter_context(SSHReader(a.parent_ssh_target or a.lab_ssh_alias).warm())
            if a.parent_ssh_target:
                from checkpoint_network_qga_reader import QGALabReader
                lab=QGALabReader(transport,a.lab_vm,a.lab_vm_uuid)
            else:lab=transport
            proof=orchestrate(witness=witness,lab=lab,run_id=a.run_id,directory=a.output_directory,command=command,timeout=a.timeout,directory_precreated=True,expected_cycles=a.cycles)
        print(json.dumps(proof))
    except BaseException:
        if (directory/'acceptance.json').exists():(directory/'acceptance.json').unlink()
        if not (directory/'failure.json').exists():write_json(directory/'failure.json',dict(completed=False,error_type='controller_transport_or_setup'))
        raise
    finally:signal.signal(signal.SIGTERM,previous)


if __name__=='__main__':main()

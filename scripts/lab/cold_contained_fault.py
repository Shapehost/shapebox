"""Lab debugger fault after exec, before the durable PID journal."""
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import time
from checkpoint_ack_fixture import read_private
from cold_disposal_fault import claim_command_digest, file_pin
from cold_launch_fault import LaunchedOwnerFault, process_pair, wait_pidfd
from managed_checkpoint_fixture import check
from prelaunch_refusal_fixture import call


class ContainedOwnerFault(LaunchedOwnerFault):
    def __init__(self, work, progress):
        super().__init__(work, progress)
        self.debugger = self.debug_log = self.dropin_pin = self.directory_pin = None
        self.directory = Path('/etc/systemd/system/agents-cloud-helper.service.d')
        self.dropin = self.directory / '91-owned-contained-fault.conf'
        self.ready = self.work / 'contained-debugger-ready'
        self.hit = self.work / 'contained-debugger-hit'
        self.original_subgroup = call('systemctl', 'show', 'agents-cloud-helper.service', '--property=DelegateSubgroup', '--value').strip()
        check(self.original_subgroup == '', 'Unexpected original helper subgroup override')

    def pin_directory(self):
        st = self.directory.lstat()
        check(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022, 'Unprotected fault override directory')
        return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))

    def arm(self):
        self.helper.verify()
        self.directory.mkdir(mode=0o755)
        self.directory_pin = self.pin_directory()
        with self.dropin.open('x') as stream:
            stream.write('[Service]\nKillMode=process\nDelegateSubgroup=supervisor\n')
            stream.flush()
            os.fsync(stream.fileno())
        self.dropin.chmod(0o644)
        self.dropin_pin = file_pin(self.dropin)
        call('systemctl', 'daemon-reload')
        check(call('systemctl', 'show', 'agents-cloud-helper.service', '--property=KillMode', '--value').strip() == 'process', 'Fault KillMode did not apply')
        check(call('systemctl', 'show', 'agents-cloud-helper.service', '--property=DelegateSubgroup', '--value').strip() == 'supervisor', 'Fault requires supported supervisor subgroup placement')
        script = self.work / 'contained-debugger.gdb'
        script.write_text(f'''set pagination off
set confirm off
set debuginfod enabled off
set auto-load off
attach {self.helper.pid}
break 'github.com/shapehost/shapebox/internal/hostruntime.(*persistentSession).recordLaunchedOwnership'
commands
silent
python open({str(self.hit)!r}, 'x').write('hit')
python __import__('os').kill({self.helper.pid}, 19)
detach
quit
end
python open({str(self.ready)!r}, 'x').write('ready')
continue
''')
        script.chmod(0o600)
        self.debug_log = (self.work / 'contained-debugger.log').open('x')
        self.debugger = subprocess.Popen(['gdb', '--nx', '--batch', '-x', str(script)], stdout=self.debug_log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.ready.exists():
                self.helper.verify()
                self.progress.update(debugger_armed=True, fault_kill_mode='process')
                return
            check(self.debugger.poll() is None, 'Debugger failed before readiness')
            time.sleep(.02)
        raise RuntimeError('Debugger readiness timeout')

    def freeze_launched(self, target, command, claim):
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if self.hit.exists():
                break
            check(self.debugger.poll() is None, 'Debugger exited without boundary')
            time.sleep(.01)
        else:
            raise RuntimeError('Exec-before-journal breakpoint did not arrive')
        check(self.debugger.wait(timeout=10) == 0, 'Debugger failed at boundary')
        self.helper.verify()
        check(Path('/proc', str(self.helper.pid), 'stat').read_text().rsplit(')', 1)[1].split()[0] == 'T', 'Detached helper is not stopped')
        self.helper.stopped = True
        self.node.pause()
        self.frozen_at = time.monotonic()
        operation = command['identity']['operation_id']
        target = Path(target)
        for path in (target / 'checkpoint-cold-recovery/completed.json', target / 'persistent' / (operation + '.started.json'), target / 'persistent-ownership' / (operation + '.launched.json')):
            check(not path.exists() and not path.is_symlink(), 'Fault missed exec-before-journal boundary')
        digest = claim_command_digest(read_private(claim, raw_bytes=True), command)
        prepared_raw = read_private(target / 'persistent-ownership' / (operation + '.prepared.json'), raw_bytes=True)
        containment_raw = read_private(target / 'persistent-ownership' / (operation + '.containment.json'), raw_bytes=True)
        prepared, containment = json.loads(prepared_raw), json.loads(containment_raw)
        self.prepared_sha256 = hashlib.sha256(prepared_raw).hexdigest()
        self.containment_sha256 = hashlib.sha256(containment_raw).hexdigest()
        check(prepared['operation_id'] == operation and prepared['command_sha256'] == digest and prepared['helper'] == {k:self.helper.identity[k] for k in ('pid','start_ticks')}, 'Prepared ownership differs')
        check(prepared['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'Wrong host boot')
        check(containment['version'] == 1 and containment['operation_id'] == operation and containment['command_sha256'] == digest and containment['host_boot_id'] == prepared['boot_id'], 'Containment command or boot differs')
        check(containment['prepared_sha256'] == self.prepared_sha256 and containment['policy'] == 'atomic-cgroupfd-v1' and containment['cgroup'] == prepared['cgroup'] and containment['helper'] == prepared['helper'], 'Containment attestation differs')
        # PID is test observation only, never supplied as recovery authority.
        matches = []
        for proc in Path('/proc').iterdir():
            if not proc.name.isdigit():
                continue
            try:
                for row in (proc / 'cgroup').read_text().splitlines():
                    if not row.startswith('0::/'):
                        continue
                    cg = Path('/sys/fs/cgroup') / row[3:].lstrip('/')
                    st = cg.stat()
                    if {'device':st.st_dev, 'inode':st.st_ino} == prepared['cgroup']:
                        matches.append((int(proc.name), cg))
            except (FileNotFoundError, ProcessLookupError):
                continue
        check(len(matches) == 1, 'Attested cgroup lacks one live test process')
        pid, self.cgroup = matches[0]
        self.runtime_fd = os.pidfd_open(pid)
        runtime = process_pair(pid)
        check(not wait_pidfd(self.runtime_fd, 0), 'Unjournaled runtime already exited')
        check(Path('/proc', str(pid), 'exe').resolve().name == 'firecracker', 'Observed process is not Firecracker')
        with Path('/proc', str(pid), 'exe').open('rb') as executable:
            binary_sha = hashlib.file_digest(executable, 'sha256').hexdigest()
        check(binary_sha == command['abort']['command']['resume']['manifest']['source']['firecracker_sha256'], 'Observed Firecracker differs from immutable source pin')
        check(process_pair(pid) == runtime and not wait_pidfd(self.runtime_fd, 0), 'Observed runtime changed during executable verification')
        check(self.cgroup.joinpath('cgroup.procs').read_text().split() == [str(pid)], 'Unexpected cgroup members')
        self.prepared, self.launched = prepared, {'process':runtime}
        self.progress.update(stage='frozen_contained_owner', prepared=prepared, containment=containment, prepared_sha256=self.prepared_sha256, containment_sha256=self.containment_sha256, observed_runtime=runtime, helper_identity=self.helper.identity, node_identity=self.node.identity, no_launched_started_or_completed=True, unjournaled_process_observed_live=True, exact_cgroup_verified=True)

    def kill_exact_helper(self):
        self.helper.verify()
        check(file_pin(self.dropin) == self.dropin_pin, 'Fault override changed')
        check(not wait_pidfd(self.runtime_fd, 0), 'Runtime exited before helper loss')
        signal.pidfd_send_signal(self.helper.fd, signal.SIGKILL)
        self.killed = True
        self.helper.stopped = False
        check(wait_pidfd(self.helper.fd, 5), 'Exact helper did not exit')
        check(not wait_pidfd(self.runtime_fd, 0), 'Contained runtime exited with helper')
        st = self.cgroup.stat()
        check({'device':st.st_dev,'inode':st.st_ino} == self.prepared['cgroup'], 'Contained cgroup replaced')
        self.progress.update(stage='helper_dead_runtime_live', helper_exit_verified=True, runtime_survived_helper=True)

    def verify_replacement_before_worker(self, pid):
        check(wait_pidfd(self.helper.fd, 0), 'Original helper remains live')
        check(Path('/proc', str(pid), 'cgroup').read_text().strip() == '0::/system.slice/agents-cloud-helper.service/supervisor', 'Replacement helper is outside supervisor')
        st = self.cgroup.stat()
        check({'device':st.st_dev, 'inode':st.st_ino} == self.prepared['cgroup'], 'Original leaf changed before worker resume')
        check(not wait_pidfd(self.runtime_fd, 0) and process_pair(self.launched['process']['pid']) == self.launched['process'], 'Original contained runtime lost before typed recovery')
        self.progress.update(replacement_supervisor_verified=True, original_live_leaf_preserved_before_worker=True)

    def verify_restart(self):
        super().verify_restart()
        check(wait_pidfd(self.runtime_fd, 5), 'Explicit recovery did not terminate runtime')
        self.progress.update(typed_termination_runtime_exit_verified=True)

    def close(self):
        if self.debugger is not None and self.debugger.poll() is None:
            self.debugger.terminate()
            try:
                self.debugger.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.debugger.kill()
                self.debugger.wait(timeout=5)
        if self.debug_log is not None:
            self.debug_log.close()
        if not wait_pidfd(self.helper.fd, 0):
            self.helper.verify()
            state = Path('/proc', str(self.helper.pid), 'stat').read_text().rsplit(')', 1)[1].split()[0]
            check(state != 't', 'Original helper remains traced; retain fault for recovery')
            self.helper.stopped = state == 'T'
        else:
            self.helper.stopped = False
        super().close()
        if self.dropin_pin is not None:
            check(file_pin(self.dropin) == self.dropin_pin, 'Fault override changed before restore')
            check(self.pin_directory() == self.directory_pin, 'Fault override directory changed before restore')
            check(list(self.directory.iterdir()) == [self.dropin], 'Unexpected files in fault override directory')
            self.dropin.unlink()
            self.directory.rmdir()
            call('systemctl', 'daemon-reload')
            check(call('systemctl', 'show', 'agents-cloud-helper.service', '--property=KillMode', '--value').strip() == 'control-group', 'Helper KillMode not restored')
            check(call('systemctl', 'show', 'agents-cloud-helper.service', '--property=DelegateSubgroup', '--value').strip() == self.original_subgroup, 'Helper subgroup property not restored')
            self.progress.update(fault_override_removed=True, original_subgroup_restored=True)

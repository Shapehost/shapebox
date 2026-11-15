"""Exact owned helper loss after durable launch, before cold completion."""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import time

from checkpoint_ack_fixture import read_private, process_identity
from cold_disposal_fault import PinnedProcess, claim_command_digest, file_pin
from managed_checkpoint_fixture import check
from prelaunch_refusal_fixture import call


def process_pair(pid):
    raw = Path('/proc', str(pid), 'stat').read_text()
    fields = raw.rsplit(') ', 1)[1].split()
    return {'pid': int(raw.split(' ', 1)[0]), 'start_ticks': int(fields[19])}


def wait_pidfd(fd, seconds):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return bool(poll.poll(int(seconds * 1000)))


def worker_pid(deadline):
    remaining = deadline - time.monotonic()
    check(remaining > 0, 'Worker observation deadline expired')
    result = subprocess.run(['systemctl', 'show', 'agents-cloud-node.service', '--property=MainPID', '--value'], capture_output=True, text=True, timeout=remaining, check=True)
    check(len(result.stdout) <= 128, 'Worker PID response exceeds bound')
    return int(result.stdout.strip())


class LaunchedOwnerFault:
    def __init__(self, work, progress):
        self.work, self.progress = Path(work), progress
        plan = read_private(self.work / 'apply-plan.json')
        self.unit_pins = {}
        for unit, key in [('agents-cloud-helper.service', 'helper_unit'), ('agents-cloud-node.service', 'node_unit')]:
            path = Path('/etc/systemd/system') / unit
            check(path.read_text() == plan[key], 'Fault service differs from exact installed plan')
            self.unit_pins[path] = file_pin(path)
        override = Path('/etc/systemd/system/agents-cloud-helper.service.d')
        check(not override.exists() and not override.is_symlink(), 'Unexpected helper override')
        self.helper_restarts = int(call('systemctl', 'show', 'agents-cloud-helper.service', '--property=NRestarts', '--value').strip())
        self.helper = PinnedProcess('agents-cloud-helper.service')
        self.node = PinnedProcess('agents-cloud-node.service')
        self.runtime_fd = None
        self.killed = False

    def freeze_launched(self, target, command, claim):
        operation = command['identity']['operation_id']
        target = Path(target)
        launched_path = target / 'persistent-ownership' / (operation + '.launched.json')
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                read_private(launched_path)
                break
            except (FileNotFoundError, json.JSONDecodeError):
                time.sleep(.002)
        else:
            raise RuntimeError('Owned cold launch provenance did not arrive')
        self.helper.pause()
        self.node.pause()
        self.frozen_at = time.monotonic()
        for path in (target / 'checkpoint-cold-recovery/completed.json', target / 'persistent' / (operation + '.started.json')):
            check(not path.exists() and not path.is_symlink(), 'Fault missed incomplete cold launch boundary')
        claim_raw = read_private(claim, raw_bytes=True)
        digest = claim_command_digest(claim_raw, command)
        prepared_path = target / 'persistent-ownership' / (operation + '.prepared.json')
        prepared_raw = read_private(prepared_path, raw_bytes=True)
        launched_raw = read_private(launched_path, raw_bytes=True)
        prepared, launched = json.loads(prepared_raw), json.loads(launched_raw)
        check(prepared['operation_id'] == operation and prepared['command_sha256'] == digest and prepared['helper'] == {k:self.helper.identity[k] for k in ('pid','start_ticks')}, 'Launch ownership does not name the exact cold attempt/helper')
        check(prepared['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'Cold launch belongs to another host boot')
        check(launched['operation_id'] == operation and launched['prepared_sha256'] == hashlib.sha256(prepared_raw).hexdigest(), 'Launched ownership does not bind prepared bytes')
        runtime = launched['process']
        self.runtime_fd = os.pidfd_open(runtime['pid'])
        check(process_pair(runtime['pid']) == runtime and not wait_pidfd(self.runtime_fd, 0), 'Owned launched microVM is not live')
        cgroup_rows = Path('/proc', str(runtime['pid']), 'cgroup').read_text().splitlines()
        paths = [line[3:] for line in cgroup_rows if line.startswith('0::')]
        check(len(paths) == 1 and paths[0].startswith('/'), 'Owned microVM lacks unique cgroup v2 path')
        self.cgroup = Path('/sys/fs/cgroup') / paths[0].lstrip('/')
        cg = self.cgroup.stat()
        check({'device':cg.st_dev,'inode':cg.st_ino} == prepared['cgroup'], 'Launched process cgroup differs from ownership')
        members = self.cgroup.joinpath('cgroup.procs').read_text().split()
        check(members == [str(runtime['pid'])], 'Recorded cold cgroup has a missing or additional process')
        self.prepared, self.launched = prepared, launched
        self.prepared_sha256 = hashlib.sha256(prepared_raw).hexdigest()
        self.launched_sha256 = hashlib.sha256(launched_raw).hexdigest()
        self.progress.update(stage='frozen_launched_owner', prepared=prepared, launched=launched, prepared_sha256=self.prepared_sha256, launched_sha256=self.launched_sha256, helper_identity=self.helper.identity, node_identity=self.node.identity, no_started_or_completed=True, launched_process_observed_live=True, exact_cgroup_verified=True)

    def expire_original_grant(self):
        # All cold launch grants live 30s. Observed launch is after issuance.
        remaining = 35 - (time.monotonic() - self.frozen_at)
        if remaining > 0:
            time.sleep(remaining)
        self.helper.verify()
        self.node.verify()
        check(process_pair(self.launched['process']['pid']) == self.launched['process'] and not wait_pidfd(self.runtime_fd, 0), 'Runtime changed while original authority expired')
        check(self.cgroup.joinpath('cgroup.procs').read_text().split() == [str(self.launched['process']['pid'])], 'Cold cgroup changed while authority expired')
        self.progress.update(original_grant_expired_by_elapsed_bound=True, frozen_seconds=time.monotonic()-self.frozen_at)

    def kill_exact_helper(self):
        self.helper.verify()
        check(process_pair(self.launched['process']['pid']) == self.launched['process'], 'Runtime changed before helper loss')
        signal.pidfd_send_signal(self.helper.fd, signal.SIGKILL)
        self.killed = True
        self.helper.stopped = False
        check(wait_pidfd(self.helper.fd, 5), 'Exact helper did not exit')
        check(wait_pidfd(self.runtime_fd, 15), 'Exact microVM did not exit after helper loss')
        # A dead pidfd proves the original incarnation, not absence by PID name.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if not self.cgroup.exists():
                break
            metadata = self.cgroup.stat()
            check({'device':metadata.st_dev,'inode':metadata.st_ino} == self.prepared['cgroup'], 'Owned cgroup was replaced')
            if not self.cgroup.joinpath('cgroup.procs').read_text().strip():
                break
            time.sleep(.05)
        else:
            raise RuntimeError('Owned cold cgroup remains populated')
        self.progress.update(stage='exact_owner_dead', helper_exit_verified=True, microvm_exit_verified=True, cgroup_empty=True)

    def resume_worker(self):
        # Requires/After may stop the node with the helper. A dead pidfd names
        # only the old incarnation; it never authorizes signaling a reused PID.
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            pid = int(call('systemctl', 'show', 'agents-cloud-helper.service', '--property=MainPID', '--value').strip())
            if pid > 1 and pid != self.helper.pid:
                break
            time.sleep(.1)
        else:
            raise RuntimeError('Owned replacement helper did not appear')
        check(all(file_pin(p)==pin for p,pin in self.unit_pins.items()), 'Service changed during helper restart')
        verify = getattr(self, 'verify_replacement_before_worker', None)
        if verify is not None:
            verify(pid)
        if wait_pidfd(self.node.fd, 0):
            self.node.stopped = False
        else:
            try:
                self.node.resume()
            except ProcessLookupError:
                check(wait_pidfd(self.node.fd, 1), 'Node signal failed without exit proof')
                self.node.stopped = False
        call('systemctl', 'start', 'agents-cloud-node.service')
        self.wait_worker()

    def wait_worker(self, seconds=45):
        deadline = time.monotonic() + seconds
        observations = []
        self.progress['node_restart_observations'] = observations
        attempts = 0
        while time.monotonic() < deadline:
            attempts += 1
            self.progress['node_restart_observation_count'] = attempts
            check(all(file_pin(p)==pin for p,pin in self.unit_pins.items()), 'Service changed while waiting for worker')
            observed = {'attempt': attempts, 'matched': False}
            try:
                pid = worker_pid(deadline)
                observed['pid'] = pid
                if pid > 1:
                    current = process_identity(pid)
                    fields = dict(line.split(':',1) for line in Path('/proc',str(pid),'status').read_text().splitlines() if ':' in line)
                    executable_matches = all(current[k] == self.node.identity[k] for k in ('executable','executable_device','executable_inode'))
                    uid_matches = fields.get('Uid', '').split() == ['61002'] * 4
                    # Re-read both incarnation and service ownership after UID inspection.
                    stable = process_identity(pid) == current and worker_pid(deadline) == pid
                    observed.update(start_ticks=current['start_ticks'], executable_matches=executable_matches, uid_matches=uid_matches, incarnation_stable=stable)
                    observed['within_deadline'] = time.monotonic() < deadline
                    observed['matched'] = executable_matches and uid_matches and stable and observed['within_deadline']
                    if observed['matched']:
                        observations.append(observed)
                        del observations[:-16]
                        self.progress.update(node_after=current, node_replaced=current!=self.node.identity)
                        return
            except (FileNotFoundError, ProcessLookupError):
                observed['process_disappeared'] = True
            observations.append(observed)
            del observations[:-16]
            time.sleep(.1)
        raise RuntimeError('Replacement worker did not reach exact executable, UID and stable service incarnation within bound')

    def verify_restart(self):
        pid = int(call('systemctl', 'show', 'agents-cloud-helper.service', '--property=MainPID', '--value').strip())
        check(pid > 1 and pid != self.helper.pid, 'Replacement helper is not running')
        replacement = process_identity(pid)
        check(all(replacement[k] == self.helper.identity[k] for k in ('executable','executable_device','executable_inode')), 'Replacement helper executable changed')
        count = int(call('systemctl', 'show', 'agents-cloud-helper.service', '--property=NRestarts', '--value').strip())
        check(count == self.helper_restarts + 1, 'Unexpected helper restart count')
        self.progress.update(replacement_helper=replacement, automatic_restart_count=1)

    def close(self):
        try:
            if wait_pidfd(self.node.fd, 0):
                self.node.stopped = False
            self.node.close()
        finally:
            self.helper.close()
            if self.runtime_fd is not None:
                os.close(self.runtime_fd)
        check(all(file_pin(p)==pin for p,pin in self.unit_pins.items()), 'Fault changed installed service units')

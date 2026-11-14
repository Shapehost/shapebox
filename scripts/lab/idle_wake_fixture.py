"""Natural-clock idle policy acceptance layered on managed checkpoint proofs.

Only public mutations are used. SQL reads identify the asynchronously created
checkpoint; they never alter clocks, activity, reservations, or policy state.
"""
import concurrent.futures
import datetime
import secrets
import json
import subprocess
import shutil
import time

from managed_checkpoint_fixture import check, owned_id



# Two retained CP checkpoint reservations plus both guest disk+snapshot holds.
TENANT_DISK_MIB = 2 * (3 * (1024 + 3072 + 64)) + 2 * (3072 + 3072)
# The helper checks free bytes against reservations even after owned files have
# consumed space. Cover both peak owned allocation and the remaining floor.
MIN_FREE_BYTES = (2 * TENANT_DISK_MIB + 6144 + 768) << 20

def preflight_storage(path='/var/lib/agents-cloud'):
    check(shutil.disk_usage(path).free >= MIN_FREE_BYTES,
          'Sequential idle fixture requires 81408 MiB free before installation')


def timestamp(value):
    return datetime.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


class IdleCycles:
    cycles = 2

    def __init__(self, *, request, wait, state, sql, endpoint, machine,
                 template_id, progress, terminal_wake, terminal_proof=None, activity_proof=None):
        self.request, self.wait, self.state, self.sql = request, wait, state, sql
        self.endpoint, self.machine = endpoint, owned_id(machine)
        self.base = endpoint + '/' + self.machine
        self.template_id, self.progress = template_id, progress
        # Must exercise the authenticated terminal product path, not synthesize
        # a cause argument on the generic wake endpoint.
        self.terminal_wake = terminal_wake
        self.terminal_proof = terminal_proof
        self.activity_proof = activity_proof
        self.progress.update(completed=False, natural_clock=True)

    def policy(self, idle=0, maximum=0):
        code, row = self.request(self.base + '/idle-policy', {
            'version': 1, 'idle_seconds': idle, 'max_runtime_seconds': maximum})
        check(code == 200, 'Idle policy rejected')
        return row

    def status(self):
        code, row = self.request(self.base + '/idle-policy')
        check(code == 200, 'Idle status failed')
        return row

    def lease(self, ttl):
        code, lease = self.request(self.base + '/keepalive-leases', {
            'key': secrets.token_hex(16), 'ttl_seconds': ttl})
        check(code == 200, 'Keepalive lease rejected')
        return lease

    def checkpoint(self):
        raw = self.sql("SELECT id FROM machine_checkpoints WHERE machine_id='" +
                       self.machine + "' AND state='suspended' ORDER BY created_at DESC LIMIT 1;")
        cid = owned_id(raw.strip())
        code, row = self.request(self.endpoint.rsplit('/machines', 1)[0] + '/checkpoints/' + cid)
        check(code == 200 and row['state'] == 'suspended', 'Automatic checkpoint unavailable')
        return row

    def suspend(self, cycle, cli, current):
        if cycle == 1:
            self.policy()
            key = secrets.token_hex(16)
            row = cli('suspend', key)['checkpoint']
            check(cli('suspend', key)['checkpoint']['id'] == row['id'], 'User suspend replay differs')
            return row
        if cycle == 0:
            self.policy()
            check(callable(self.activity_proof), 'Application activity proof missing')
            self.progress['application_activity'] = self.activity_proof(False)
        # Acquire before enabling policy, since the current running interval may
        # already exceed 60 seconds after prior acceptance work.
        lease = self.lease(120 if cycle == 0 else 300)
        policy = self.policy(idle=60 if cycle == 0 else 0, maximum=60 if cycle == 2 else 0)
        if cycle == 0:
            deadline = timestamp(policy['idle_deadline'])
            lease_end = timestamp(lease['expires_at'])
            check(lease_end > deadline + 5, 'Lease does not cross natural idle deadline')
            self.wait(lambda: time.time() >= deadline + 3,
                      'Natural idle deadline not reached', seconds=130)
            check(self.state('running') is not None, 'Keepalive failed to retain running machine')
            observed = self.status()
            check(any(v['id'] == lease['id'] for v in observed['leases']), 'Keepalive not active beyond idle deadline')
            self.progress['keepalive_crossed_idle_deadline'] = True
        self.wait(lambda: self.state('suspended'), 'Natural policy suspension did not finish', seconds=360)
        self.progress.setdefault('natural_deadlines',[]).append(dict(cycle=cycle+1,idle_deadline=policy.get('idle_deadline'),max_runtime_deadline=policy.get('max_runtime_deadline'),lease_expires_at=lease['expires_at'],suspended_observed_at=datetime.datetime.now(datetime.timezone.utc).isoformat()))
        reason = self.status()['suspension_reason']
        check(reason == ('idle' if cycle == 0 else 'max_runtime'), 'Incorrect automatic suspension reason')
        if cycle == 2:
            check(time.time() < timestamp(lease['expires_at']), 'Max-runtime proof outlived keepalive')
            self.progress['max_runtime_overrode_active_keepalive'] = True
        return self.checkpoint()

    def resume(self, cycle, cli, suspended):
        if cycle != 0:
            check(self.status()['suspension_reason'] == ('user' if cycle == 1 else 'max_runtime'), 'Explicit-only reason differs')
            code, row = self.terminal_wake()
            check(code == 409 and row.get('status', row.get('error')) == 'resume_required',
                  'Terminal implicitly resumed explicit-only suspension')
            self.progress['user_explicit_only' if cycle == 1 else 'max_runtime_explicit_only'] = True
            self.policy()
            key = secrets.token_hex(16)
            row = cli('resume', key)['checkpoint']
            check(cli('resume', key)['checkpoint']['resume_command'] == row['resume_command'], 'Explicit resume replay differs')
            return row
        code, third = self.request(self.endpoint, {'key': secrets.token_hex(16), 'template_id': self.template_id})
        check(code == 202, 'Capacity occupant admission failed')
        third_id = owned_id(third['machine']['id'])
        self.progress['capacity_machine_id'] = third_id
        self.wait(lambda: self.state('running', third_id), 'Capacity occupant did not run', seconds=180)
        code, denied = self.terminal_wake()
        check(code == 409 and denied.get('status', denied.get('error')) == 'capacity_unavailable', 'Full node did not deny wake normally')
        check(self.checkpoint()['id'] == suspended['id'], 'Capacity refusal consumed checkpoint')
        check(self.request(self.endpoint + '/' + third_id + '/stop', {'key': secrets.token_hex(16)})[0] == 202, 'Occupant stop rejected')
        self.wait(lambda: self.state('stopped', third_id), 'Occupant did not stop', seconds=180)
        check(self.request(self.endpoint + '/' + third_id + '/delete', {'key': secrets.token_hex(16)})[0] == 202, 'Occupant delete rejected')
        self.wait(lambda: self.state('deleted', third_id), 'Occupant did not delete', seconds=180)
        # Concurrent real terminal admission invokes the shared wake transaction.
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.terminal_wake(), range(8)))
        check(all(code in (200, 202) for code, _ in results), 'Concurrent terminal wake failed')
        ids = {row['checkpoint']['resume_command']['operation_id'] for _, row in results if row.get('checkpoint')}
        code,row=self.request(self.endpoint.rsplit('/machines',1)[0]+'/checkpoints/'+owned_id(suspended['id']))
        check(code==200 and row.get('resume_command'), 'Wake did not retain exact resume command')
        operation=row['resume_command']['operation_id']
        check(not ids or ids=={operation}, 'Concurrent wake did not coalesce')
        self.sql("DO $$ BEGIN IF (SELECT count(*) FROM machine_checkpoints WHERE machine_id='"+self.machine+"' AND state IN ('resuming','running'))<>1 THEN RAISE EXCEPTION 'duplicate wake'; END IF; END $$")
        self.progress.update(capacity_refused_without_consuming=True, concurrent_wake_operation_id=operation)
        check(row['id'] == suspended['id'], 'Wake changed checkpoint identity')
        return row

    def after_resume(self, cycle, current):
        self.policy()
        if cycle == 0:
            check(self.activity_proof(True) is True, 'Old generation activity accepted')
            self.progress['stale_application_activity_refused'] = True
            check(callable(self.terminal_proof), 'Actual terminal proof callback missing')
            self.progress['terminal'] = self.terminal_proof(current)
        if cycle == 2:
            self.progress['policy_cycles_completed'] = True


def prove_terminal(*, binary, origin, ca_file, password, project, machine):
    """Private stdin only; the client emits fixed nonsecret assertion metadata."""
    completed = subprocess.run([str(binary)],
        input=json.dumps(dict(Origin=origin, CA=str(ca_file), Password=password,
            Project=project, Machine=machine['id'], Generation=machine['generation'])).encode()+b'\n',
        capture_output=True, timeout=70)
    check(len(completed.stdout)<=4096 and len(completed.stderr)<=4096, 'Terminal proof output bound exceeded')
    check(completed.returncode==0, 'Actual terminal proof failed')
    row=json.loads(completed.stdout)
    check(row.get('completed') is True and row.get('fresh_generation')==machine['generation']
          and all(row.get(k) is True for k in ('input_output','activity_advanced_once','replay_and_poll_passive','closed')),
          'Actual terminal proof incomplete')
    return row


class MaxRuntimeCycle(IdleCycles):
    """Fresh pair after the idle/user pair has released all storage holds."""
    cycles = 1

    def suspend(self, cycle, cli, current):
        return super().suspend(2, cli, current)

    def resume(self, cycle, cli, suspended):
        return super().resume(2, cli, suspended)

    def after_resume(self, cycle, current):
        return super().after_resume(2, current)


def prove_application_activity(*, stale, execute, request, vmctl, common, project, machine):
    base='/v1/projects/'+project+'/machines/'+machine['id']+'/idle-policy'
    args=[str(vmctl),'user','activity',*common,'--project',project,'--machine',machine['id'],
          '--reporter','lab-marker-writer','--generation',str(machine['generation']),
          '--sequence','1','--timeout','15s']
    def send():
        value=subprocess.run(args,capture_output=True,timeout=20)
        check(len(value.stdout)<=4096 and len(value.stderr)<=4096,'Application activity output bound')
        return value
    if stale:
        check(send().returncode!=0,'Old generation application report accepted')
        return True
    # Report actual completed work once; do not use this endpoint as a heartbeat.
    execute(['/bin/sh','-c','printf app-work-completed > /data/idle-application-proof; sync'])
    before=request(base)[1].get('last_activity_at')
    first=send()
    check(first.returncode==0 and json.loads(first.stdout).get('accepted') is True,'Application work report failed')
    after=request(base)[1].get('last_activity_at')
    check(after is not None and after!=before,'Application work did not record activity')
    check(send().returncode==0 and request(base)[1].get('last_activity_at')==after,'Application exact replay extended activity')
    return dict(actual_work_reported=True,exact_sequence_replay_passive=True)

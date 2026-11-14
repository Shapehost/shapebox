"""Opt-in resource-envelope lab assertions; caller owns isolated runtime actions.

Pure assertion functions accept callbacks. LabRuntime supplies fixed-host adapters
for allowed-UID observations, an owned unit restart and a reversible node-leaf
limit change. No production fixture endpoint or unrelated cgroup is modified.
"""
import copy
import hashlib
import json
import re


def check(value, message):
    if not value:
        raise RuntimeError(message)


def configure_installer(config):
    check(config.get('resource_policy') and config.get('runtime'), 'Resource envelope requires explicit policy and runtime')
    config['resource_envelope'] = True


def policy_digest(policy):
    # Go resourcepolicy field order is canonical; never rely on arbitrary dict order.
    p = {'version': policy['version'],
         'node': {k: policy['node'][k] for k in ('memory_max_bytes', 'swap_max_bytes', 'transfer_slots')},
         'host': {k: policy['host'][k] for k in ('system_reserve_bytes', 'helper_reserve_bytes', 'node_reserve_bytes', 'runtime_budget_bytes')}}
    return hashlib.sha256(json.dumps(p, separators=(',', ':')).encode()).hexdigest()


def verify_observation(observation, config, executable_sha256):
    check(observation.get('scope') == 'generation_observation' and observation.get('ready') is False,
          'Resource observation scope differs')
    generation = observation.get('generation', {})
    envelope = generation.get('resource_envelope', {})
    check(envelope.get('version') == 1 and envelope.get('policy') == config['resource_policy']
          and envelope.get('fleet') == config['runtime']['capacity']
          and envelope.get('qualification_reserve') == config['runtime']['qualification_reserve']
          and envelope.get('node_executable_sha256') == executable_sha256,
          'Resource envelope differs from installed inputs')
    check(re.fullmatch('[0-9a-f]{64}', observation.get('sha256', '')),
          'Resource observation digest missing')
    check(not any(k in envelope for k in ('pid', 'start_ticks', 'cgroup_inode', 'cgroup_device')),
          'Transient process identity entered envelope')
    return envelope


def verify_capacity_and_restart(*, config, node_id, executable_sha256, qualification,
                                observe, restart, request, assert_capacity, progress):
    """Run after accepted qualification; assert_capacity reads own CP schema.

    restart returns a completed exact-owned-process replacement receipt. observe
    returns the actual helper generation response, not the cached node identity.
    """
    check(config.get('resource_envelope') is True, 'Resource envelope not explicitly enabled')
    check(re.fullmatch('[0-9a-f]{32}', node_id), 'Invalid node identity')
    progress.update(completed=False, stage='capacity')
    before = observe()
    envelope = verify_observation(before, config, executable_sha256)
    check(qualification['receipt']['host_generation'] == before['generation']
          and qualification['generation'] == before['sha256'], 'Accepted qualification differs from fresh helper')
    ceiling = {k: envelope['fleet'][k] for k in ('vcpus', 'memory_mib', 'disk_mib')}
    pin = policy_digest(envelope['policy'])
    path = '/v1/node-capacities/' + node_id
    body = dict(ceiling, maintenance=False, resource_policy_sha256=pin)
    check(request(path, body)[0] == 204, 'Pinned capacity rejected')
    assert_capacity(ceiling, pin)
    for key in ceiling:
        excessive = dict(body)
        excessive[key] += 1
        check(request(path, excessive)[0] == 409, 'Excess helper capacity accepted: ' + key)
        assert_capacity(ceiling, pin)
    for explicit_null in (False, True):
        preserve = dict(ceiling, maintenance=False)
        if explicit_null:
            preserve['resource_policy_sha256'] = None
        check(request(path, preserve)[0] == 204, 'Omitted/null pin replay failed')
        assert_capacity(ceiling, pin)
    progress.update(stage='ordinary_restart', policy_sha256=pin, ceiling=ceiling,
                    capacity_dimensions_rejected=list(ceiling), pin_preserved=True)
    receipt = restart()
    check(receipt.get('completed') is True and receipt.get('old_pid') != receipt.get('new_pid')
          and receipt.get('identity_preserved') is True and receipt.get('configuration_unchanged') is True,
          'Owned restart evidence incomplete')
    after = observe()
    verify_observation(after, config, executable_sha256)
    check(after['sha256'] == before['sha256'] and after['generation'] == before['generation'],
          'Ordinary node restart changed generation')
    progress.update(completed=True, stage='restart_verified', generation_sha256=before['sha256'],
                    restart=copy.deepcopy(receipt), root_attestation=False, compressed_v2_qualified=False)
    return before


def verify_drift_cleanup(*, baseline, scoped_drift, observe_denied,
                         historical_cleanup, observe, progress):
    """Run with a stopped retained owned guest; never infer immediate CP expiry.

    scoped_drift is an owned-leaf context manager, restoring its exact original
    value even if checks fail. Denial callbacks must return explicit observed
    booleans, and cleanup must check actual terminal release, not HTTP acceptance.
    """
    progress.update(completed=False, stage='effective_limit_drift')
    with scoped_drift():
        check(observe_denied() is True, 'Drifted helper generation unexpectedly accepted')
        cleanup = historical_cleanup()
        check(cleanup.get('completed') is True and cleanup.get('reservations_released') is True,
              'Historical cleanup did not release owned reservations')
    restored = observe()
    check(restored['sha256'] == baseline['sha256'] and restored['generation'] == baseline['generation'],
          'Restored enforcement did not restore generation')
    progress.update(completed=True, stage='restored', fresh_generation_denied=True,
                    runtime_grant_live_probe=False, historical_cleanup=cleanup,
                    enforcement_restored=True, immediate_cp_invalidation_claimed=False)


class LabRuntime:
    """Actual fixed-lab adapters; only the owned node leaf may be changed."""
    def __init__(self, work, expected_node_exe, gateway_pid):
        from pathlib import Path
        from publication_crash_fixture import Runtime
        self.work = Path(work)
        self.runtime = Runtime(work, work, expected_node_exe, gateway_pid, '/bin/false')

    def _observe(self):
        import subprocess
        import sys
        script = '''import socket,http.client,json
class UnixHTTP(http.client.HTTPConnection):
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(35);self.sock.connect('/run/agents-cloud-helper/helper.sock')
c=UnixHTTP('localhost',timeout=35);c.request('GET','/v1/linux-smoke/generation');r=c.getresponse();b=r.read(65537)
if len(b)>65536: raise RuntimeError('oversize')
print(json.dumps({'status':r.status,'body':b.decode()}))
'''
        completed = subprocess.run([sys.executable, '-c', script], user=61002, group=61002,
                                   extra_groups=[], cwd='/', capture_output=True, text=True, timeout=40)
        check(completed.returncode == 0, 'Allowed-UID helper observation failed')
        return json.loads(completed.stdout)

    def _nonbusy_observation(self):
        from publication_crash_fixture import wait_for
        def attempt():
            response = self._observe()
            if response['status'] == 503 and response['body'].strip() == 'smoke busy':
                return None
            return response
        return wait_for(attempt, 'Helper observation timed out: smoke_busy', 45)

    @staticmethod
    def _failure_class(response):
        # Never include arbitrary helper response content in failure artifacts.
        status = response.get('status')
        status = status if type(status) is int and 100 <= status <= 599 else 'invalid'
        kind = 'generation_unavailable' if response.get('body', '').strip() == 'generation unavailable' else 'unexpected_response'
        return 'status=' + str(status) + ' class=' + kind

    def observe(self):
        response = self._nonbusy_observation()
        check(response['status'] == 200, 'Helper observation failed: ' + self._failure_class(response))
        return json.loads(response['body'])

    def observe_denied(self):
        response = self._nonbusy_observation()
        # Busy/peer denial is not evidence of enforcement drift detection.
        check(response['status'] == 503 and response['body'].strip() == 'generation unavailable',
              'Helper drift refusal differs: ' + self._failure_class(response))
        return True

    def restart(self):
        import subprocess
        from pathlib import Path
        from publication_crash_fixture import wait_for
        from runtime_install_fixture import installed_configuration_hashes
        from node_memory_pressure import host_guard
        host_guard()
        old = self.runtime.node()
        peers = self.runtime.peers()
        configs = installed_configuration_hashes()
        identity_path = Path('/var/lib/agents-cloud/service-agent/identity.json')
        identity = json.loads(identity_path.read_text())
        check(self.runtime.node() == old, 'Node changed before ordinary restart')
        subprocess.run(['systemctl', 'restart', 'agents-cloud-node.service'], check=True,
                       capture_output=True, timeout=45)
        new = wait_for(lambda: replacement_candidate(self.runtime, old),
                       'Exact replacement node did not become ready', 45)
        def heartbeat():
            current = json.loads(identity_path.read_text())
            check(all(current.get(k) == identity.get(k) for k in ('node_id','key_pem','csr_pem','certificate_pem')),
                  'Restart changed enrolled identity')
            return current.get('sequence',0) > identity.get('sequence',0)
        wait_for(heartbeat, 'Replacement heartbeat absent', 45)
        check(self.runtime.peers() == peers and installed_configuration_hashes() == configs,
              'Restart changed peers or configuration')
        return {'completed':True,'old_pid':old['pid'],'new_pid':new['pid'],
                'identity_preserved':True,'configuration_unchanged':True}

    def scoped_drift(self):
        from contextlib import contextmanager
        import os
        from pathlib import Path
        from node_memory_pressure import protected_directory, LEAF
        @contextmanager
        def drift():
            # Bound to the existing authorized lab, not a configurable host path.
            from node_memory_pressure import host_guard
            host_guard()
            old = self.runtime.node()
            identity = protected_directory(LEAF)
            directory = os.open(LEAF, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            descriptor = None
            try:
                st = os.fstat(directory)
                check([st.st_dev,st.st_ino] == identity, 'Node cgroup changed before opening')
                check(set((Path(LEAF)/'cgroup.procs').read_text().split()) == {str(old['pid'])},
                      'Foreign node cgroup member')
                descriptor = os.open('memory.max', os.O_RDWR | os.O_NOFOLLOW, dir_fd=directory)
                original = os.pread(descriptor, 128, 0).decode().strip()
                check(original == str(256 << 20) and self.runtime.node() == old,
                      'Unexpected node limit or process')
                try:
                    os.write(descriptor, str((256 << 20) + 4096).encode())
                    check(os.pread(descriptor,128,0).decode().strip() == str((256 << 20)+4096),
                          'Owned leaf drift did not apply')
                    yield
                finally:
                    os.lseek(descriptor,0,0)
                    os.write(descriptor, original.encode())
                    check(os.pread(descriptor,128,0).decode().strip() == original
                          and protected_directory(LEAF) == identity and self.runtime.node() == old,
                          'Owned leaf restoration or process identity failed')
            finally:
                if descriptor is not None:os.close(descriptor)
                os.close(directory)
        return drift()


def replacement_candidate(runtime, old):
    """Type=simple restart may return before exec; only exact owned identity passes."""
    import subprocess
    try:
        current = runtime.node()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        return None
    if current['pid'] == old['pid'] or current['start_time'] == old['start_time']:
        return None
    return current

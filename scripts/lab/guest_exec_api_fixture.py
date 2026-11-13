"""Actual authenticated CLI exec acceptance against two caller-owned guests.

Callbacks request/viewer_request/outsider_request(path, body=None,
 omit_csrf=False) return (HTTP status, decoded JSON). Root owns their sessions,
 worker enablement, machine lifecycle and cleanup. No credentials are inspected.
"""
import base64
import json
import secrets
import subprocess
import time
from pathlib import Path


def run(*, work, vmctl, origin, ca_file, admin_state_dir, project_id, machines,
        request, viewer_request, outsider_request, timeout_seconds=180):
    if len(machines) != 2 or machines[0]['id'] == machines[1]['id']:
        raise ValueError('Two distinct running machines required')
    deadline = time.monotonic() + timeout_seconds
    common = ['--origin', origin, '--ca-file', str(ca_file), '--state-dir',
              str(admin_state_dir), '--project', project_id, '--interval', '1s']
    records, expected = [], []
    request_names = set()

    def check(value, message):
        if not value:
            raise RuntimeError(message)

    def cli(action, machine, *flags, payload=None):
        remaining = int(deadline-time.monotonic())
        check(remaining > 1, 'Authenticated exec fixture deadline exceeded')
        seconds = min(120, remaining)
        argv = [str(vmctl), 'user', action, *common, '--machine', machine,
                '--timeout', str(seconds)+'s', *flags]
        try:
            done = subprocess.run(argv, input=None if payload is None else json.dumps(payload).encode(),
                                  capture_output=True, timeout=seconds+1)
        except subprocess.TimeoutExpired:
            raise RuntimeError('Authenticated exec CLI deadline exceeded') from None
        # Never export stderr or a subprocess exception carrying private stdin.
        check(done.returncode == 0, 'Authenticated exec CLI failed: '+action)
        if action == 'exec':
            request_names.add(flags[flags.index('--request')+1])
        check(len(done.stdout) <= 65536, 'CLI response exceeds bound')
        return json.loads(done.stdout)

    def input_for(argv, maximum=1024, timeout=3000):
        return {'argv': argv, 'env': [], 'cwd': '/', 'timeout_ms': timeout,
                'max_output_bytes': maximum}

    def output(record):
        result = record.get('result') or {}
        return (base64.b64decode(result.get('stdout', ''), validate=True) +
                base64.b64decode(result.get('stderr', ''), validate=True))

    def wait(machine, identifier):
        while time.monotonic() < deadline:
            record = cli('exec-result', machine, '--exec-id', identifier)
            if record.get('status') != 'pending':
                return record
            time.sleep(1)
        raise RuntimeError('Guest execution did not become terminal')

    for machine in machines:
        mid = machine['id']
        marker = 'api-exec-'+secrets.token_hex(8)
        stem = '/data/'+marker
        command = input_for(['/bin/sh', '-c',
            'printf %s "$1" > /api-exec-marker; printf %s "$1" > /data/api-exec-marker; '
            'printf x >> "$2"; /bin/busybox sync; /bin/busybox cat /api-exec-marker /data/api-exec-marker',
            'sh', marker, stem])
        name = 'api-exec-'+secrets.token_hex(8)
        admitted = cli('exec', mid, '--command-stdin', '--request', name, '--wait=false', payload=command)
        identifier = admitted['exec']['id']
        result = wait(mid, identifier)
        check(result.get('id') == identifier and result.get('machine_id') == mid and
              result.get('status') == 'completed' and result['result'].get('exit_code') == 0 and
              output(result) == (marker*2).encode(), 'Wrong target or guest marker result')
        replay = cli('exec', mid, '--command-stdin', '--request', name, '--wait=true', payload=command)
        check(replay == result, 'Exact exec retry changed immutable result')
        probe = cli('exec', mid, '--command-stdin', '--request', 'count-'+secrets.token_hex(8), '--wait=true',
                    payload=input_for(['/bin/busybox', 'cat', stem]))
        check(probe.get('status') == 'completed' and output(probe) == b'x', 'Exec retry repeated side effect')
        readback = cli('exec-result', mid, '--exec-id', identifier)
        check(readback == result, 'CLI result retrieval changed receipt')
        expected.append((mid, marker))
        records.append({'machine_id': mid, 'exec_id': identifier, 'command_sha256': result['command_sha256'],
                        'root_data_markers_verified': True, 'exact_retry': True, 'side_effect_count': 1})

    for mid, marker in expected:
        probe = cli('exec', mid, '--command-stdin', '--request', 'peer-'+secrets.token_hex(8), '--wait=true',
                    payload=input_for(['/bin/busybox', 'cat', '/api-exec-marker', '/data/api-exec-marker']))
        check(output(probe) == (marker*2).encode(), 'Guest target isolation failed')

    mid = machines[0]['id']
    path = '/v1/projects/'+project_id+'/machines/'+mid+'/exec'
    denied_body = dict(key=secrets.token_hex(16), **input_for(['/bin/busybox', 'true']))
    for callback, label in ((viewer_request, 'viewer'), (outsider_request, 'cross_project')):
        check(callback(path, denied_body)[0] == 403, label+' exec mutation was not denied')
        check(callback(path+'/'+records[0]['exec_id'])[0] == 403, label+' private result was not denied')
    check(request(path, denied_body, omit_csrf=True)[0] == 403, 'Exec CSRF denial failed')
    bounded = cli('exec', mid, '--command-stdin', '--request', 'bounded-'+secrets.token_hex(8), '--wait=true',
                  payload=input_for(['/bin/busybox', 'yes', 'x'], maximum=64, timeout=200))
    result = bounded.get('result') or {}
    check(bounded.get('status') == 'completed' and result.get('timed_out') and
          result.get('truncated') and len(output(bounded)) <= 64, 'Guest exec output/timeout bound failed')

    # Only opaque request metadata/digests may persist in the CLI state.
    paths = list(Path(admin_state_dir).glob('request-exec-*.json'))
    check(len(request_names) == 7 and {path.name for path in paths} ==
          {'request-exec-'+name+'.json' for name in request_names},
          'CLI request metadata files missing or unexpected')
    allowed = {'version', 'kind', 'origin', 'user_id', 'project', 'machine', 'key', 'input_sha256'}
    for path in paths:
        raw = path.read_bytes()
        check(len(raw) <= 65536 and all(marker.encode() not in raw for _, marker in expected),
              'Private command content persisted in CLI request state')
        metadata = json.loads(raw)
        check(isinstance(metadata, dict) and set(metadata) == allowed and
              metadata['version'] == 1 and metadata['kind'] == 'guest_exec' and
              metadata['origin'] == origin and metadata['project'] == project_id and
              metadata['machine'] in {machine['id'] for machine in machines},
              'CLI request state contains unexpected metadata')
    return {'scope': 'authenticated_cli_guest_exec', 'guests': records,
            'viewer_mutation_and_result_denied': True, 'cross_project_mutation_and_result_denied': True,
            'csrf_denied': True, 'output_timeout_verified': True, 'private_cli_metadata_only': True,
            'lost_response_injection_verified': False, 'machine_cleanup_owned_by_caller': True}

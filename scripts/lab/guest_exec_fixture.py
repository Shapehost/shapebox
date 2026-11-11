"""Bounded helper-only acceptance; caller owns two running guests and cleanup.

run(work=Path, agent_request=callback, project_id=str, start_commands=[start command, ...])
agent_request(socket, path, body_bytes, timeout_seconds) -> (HTTP code, body_bytes).
The caller transports bytes privately as the configured agent; never argv/logs.
returns sanitized assertions. No public API, service management or remote access.
"""
import base64
import datetime
import hashlib
import json
import secrets
import subprocess
import tempfile
import time
from pathlib import Path


def _json(value):
    # Match encoding/json HTML escaping and declaration order, not sorted keys.
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False).replace('&', '\\u0026').replace('<', '\\u003c').replace('>', '\\u003e').replace('\u2028', '\\u2028').replace('\u2029', '\\u2029').encode()


def _start_hash(start):
    # Mirror omitempty before machines.Command's recursive map-key sorting.
    value = json.loads(json.dumps(start))
    for name in ('previous_operation_id', 'previous_command_sha256', 'disk_owner_operation_id'):
        if not value.get(name):
            value.pop(name, None)
    if not value['template'].get('network_mode'):
        value['template'].pop('network_mode', None)
    return hashlib.sha256(_json(json.loads(json.dumps(value, sort_keys=True)))).hexdigest()


def run(*, work, agent_request, project_id, start_commands, helper_socket='/run/agents-cloud-helper/helper.sock', timeout_seconds=120):
    if len(start_commands) != 2:
        raise ValueError('Exactly two owned running start commands required')
    deadline = time.monotonic() + timeout_seconds
    key = Path(work) / 'execution-key.pem'
    pub = subprocess.check_output(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'], timeout=5)[-32:]
    key_id = hashlib.sha256(pub).hexdigest()
    records = []
    expected_markers = []

    def check(condition, message):
        if not condition:
            raise RuntimeError(message)

    def timestamp(offset=0):
        return (datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) + datetime.timedelta(seconds=offset)).isoformat().replace('+00:00', 'Z')

    def command(start, argv, output=1024, duration=3000):
        return dict(version=1, exec_id=secrets.token_hex(16), project_id=project_id, machine_id=start['machine_id'], assignment_id=start['assignment_id'], start_operation_id=start['operation_id'], start_command_sha256=_start_hash(start), node_id=start['node_id'], node_generation_sha256=start['node_generation_sha256'], machine_generation=start['generation'], assignment_epoch=start['assignment_epoch'], argv=argv, env=[], cwd='/', timeout_ms=duration, max_output_bytes=output, issued_at=timestamp(), expires_at=timestamp(240))

    def grant(cmd, negative=None):
        payload = {}
        if negative != 'start_scope':
            payload['exec_operation_id'] = cmd['exec_id']
        payload.update(version=1, scope='linux_machine_start' if negative == 'start_scope' else 'linux_guest_exec', key_id=key_id, command_sha256='0'*64 if negative == 'hash' else hashlib.sha256(_json(cmd)).hexdigest(), node_id='wrong-node' if negative == 'node' else cmd['node_id'], node_generation_sha256=cmd['node_generation_sha256'], operation_id=cmd['start_operation_id'], issued_at=timestamp(-60 if negative == 'expired' else 0), expires_at=timestamp(-1 if negative == 'expired' else 60))
        # Ed25519 one-shot signing needs a regular input file on OpenSSL 3.
        with tempfile.TemporaryDirectory(prefix='exec-sign-', dir=work) as tmp:
            source = Path(tmp)/'input'
            source.write_bytes(b'agents-cloud/execution-grant/v1\0' + _json(payload))
            source.chmod(0o600)
            signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(source)], timeout=5)
        return dict(payload=payload, signature=base64.urlsafe_b64encode(signature).decode().rstrip('='))

    def send(cmd, negative=None):
        remaining = deadline-time.monotonic()
        check(remaining > 1, 'Guest exec fixture deadline exceeded')
        raw = _json(dict(command=cmd, grant=grant(cmd, negative)))
        code, body = agent_request(helper_socket, '/v1/linux-runtime/exec', raw, min(35, int(remaining)))
        check(isinstance(code, int) and isinstance(body, bytes) and len(body) <= 65536, 'Invalid helper transport response')
        if negative:
            check(code == 403, 'Helper accepted invalid exec authority: '+negative)
            return None
        check(code == 200, 'Helper exec returned HTTP '+str(code))
        result = json.loads(body)
        check(result.get('exec_id') == cmd['exec_id'] and result.get('command_sha256') == hashlib.sha256(_json(cmd)).hexdigest(), 'Exec receipt binding mismatch')
        return result

    def output(result):
        return base64.b64decode(result.get('stdout', ''), validate=True) + base64.b64decode(result.get('stderr', ''), validate=True)

    for index, start in enumerate(start_commands):
        marker = 'exec-fixture-'+secrets.token_hex(8)
        expected_markers.append(marker)
        script = 'printf %s "$1" > /exec-fixture-marker; printf %s "$1" > /data/exec-fixture-marker; printf x >> /data/exec-fixture-count; /bin/busybox sync; /bin/busybox cat /exec-fixture-marker /data/exec-fixture-marker'
        cmd = command(start, ['/bin/sh', '-c', script, 'sh', marker])
        result = send(cmd)
        check(result.get('status') == 'completed' and result.get('exit_code') == 0 and output(result) == (marker*2).encode(), 'Wrong guest marker result')
        check(send(cmd) == result, 'Exact replay changed result')
        probe = send(command(start, ['/bin/sh', '-c', '/bin/busybox cat /exec-fixture-marker /data/exec-fixture-marker; /bin/busybox wc -c < /data/exec-fixture-count']))
        check(output(probe) == (marker*2+'1\n').encode(), 'Replay repeated guest side effect')
        records.append({'machine_id': start['machine_id'], 'exec_id': cmd['exec_id'], 'command_sha256': result['command_sha256'], 'root_data_marker_verified': True, 'exact_replay': True, 'side_effect_count': 1})

    for start, marker in zip(start_commands, expected_markers):
        current = send(command(start, ['/bin/sh', '-c', '/bin/busybox cat /exec-fixture-marker /data/exec-fixture-marker']))
        check(output(current) == (marker*2).encode(), 'Cross-guest marker isolation failed')

    for negative in ('start_scope', 'hash', 'node', 'expired'):
        send(command(start_commands[0], ['/bin/busybox', 'true']), negative)
    bounded = send(command(start_commands[0], ['/bin/busybox', 'yes', 'x'], output=64, duration=200))
    check(bounded.get('status') == 'completed' and bounded.get('timed_out') and bounded.get('truncated') and len(output(bounded)) <= 64, 'Output/deadline bounds not enforced')
    return {'scope': 'owned_helper_guest_exec', 'public_api_verified': False, 'guests': records, 'authority_negatives': ['start_scope', 'hash', 'node', 'expired'], 'output_timeout_verified': True}

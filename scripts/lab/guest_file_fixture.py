"""Private helper acceptance for two owned guests; caller owns lifecycle/cleanup.

File bytes travel only through the signed helper file endpoint. setup_exec is
used solely to construct symlink/FIFO attacks. Reports contain hashes, not data.
Returns (sanitized_report, verify_after_restart(new_start_command)).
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

from guest_exec_fixture import _json, _start_hash


def run(*, work, agent_request, project_id, start_commands, setup_exec,
        helper_socket='/run/agents-cloud-helper/helper.sock', timeout_seconds=120):
    def check(value, message):
        if not value:
            raise RuntimeError(message)

    check(len(start_commands) == 2, 'Two owned running guests required')
    deadline = [time.monotonic() + timeout_seconds]
    key = Path(work) / 'execution-key.pem'
    pub = subprocess.check_output(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'], timeout=5)[-32:]
    key_id = hashlib.sha256(pub).hexdigest()
    prefix = 'file-' + secrets.token_hex(8)
    binary_name, empty_name = prefix + '-binary', prefix + '-empty'
    expected = [bytes(range(256)) + secrets.token_bytes(32768 - 256) for _ in start_commands]
    report = {'scope': 'owned_helper_guest_files', 'public_api_verified': False,
              'lost_reply_crash_verified_live': False, 'guests': [], 'cold_restart_verified': False}

    def timestamp(offset=0):
        return (datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) + datetime.timedelta(seconds=offset)).isoformat().replace('+00:00', 'Z')

    def command(start, action, name, data=b''):
        value = dict(version=1, file_id=secrets.token_hex(16), project_id=project_id,
                     machine_id=start['machine_id'], assignment_id=start['assignment_id'],
                     start_operation_id=start['operation_id'], start_command_sha256=_start_hash(start),
                     node_id=start['node_id'], node_generation_sha256=start['node_generation_sha256'],
                     machine_generation=start['generation'], assignment_epoch=start['assignment_epoch'],
                     action=action, name=name, size=len(data) if action == 'put' else 0)
        if action == 'put':
            value['content_sha256'] = hashlib.sha256(data).hexdigest()
            if data:
                value['data'] = base64.b64encode(data).decode()
        value.update(timeout_ms=5000, issued_at=timestamp(), expires_at=timestamp(240))
        return value

    def grant(cmd, negative=None):
        payload = {}
        if negative != 'scope':
            payload['file_operation_id'] = cmd['file_id']
        payload.update(version=1, scope='linux_machine_start' if negative == 'scope' else 'linux_guest_file',
                       key_id=key_id, command_sha256='0'*64 if negative == 'hash' else hashlib.sha256(_json(cmd)).hexdigest(),
                       node_id=cmd['node_id'], node_generation_sha256=cmd['node_generation_sha256'],
                       operation_id=cmd['start_operation_id'], issued_at=timestamp(), expires_at=timestamp(60))
        with tempfile.TemporaryDirectory(prefix='file-sign-', dir=work) as tmp:
            source = Path(tmp) / 'input'
            source.write_bytes(b'agents-cloud/execution-grant/v1\0' + _json(payload))
            source.chmod(0o600)
            signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(source)], timeout=5)
        return dict(payload=payload, signature=base64.urlsafe_b64encode(signature).decode().rstrip('='))

    def send(cmd, negative=None, expected_http=200):
        remaining = deadline[0] - time.monotonic()
        check(remaining > 1, 'Guest file fixture deadline exceeded')
        raw = _json(dict(command=cmd, grant=grant(cmd, negative)))
        check(len(raw) <= 65536, 'File fixture exceeded helper frame bound')
        code, body = agent_request(helper_socket, '/v1/linux-runtime/file', raw, min(35, int(remaining)))
        check(isinstance(code, int) and isinstance(body, bytes) and len(body) <= 65536, 'Invalid file helper transport response')
        check(code == expected_http, 'File helper returned unexpected HTTP status: ' + str(code))
        if code != 200:
            return None
        result = json.loads(body)
        check(result.get('file_id') == cmd['file_id'] and result.get('command_sha256') == hashlib.sha256(_json(cmd)).hexdigest(), 'File result binding mismatch')
        check(result.get('version') == 1 and result.get('completed_at'), 'File result metadata missing')
        return result

    def completed(cmd, data, replay=False):
        result = send(cmd)
        check(result.get('status') == 'completed' and not result.get('error_code') and
              result.get('size') == len(data) and result.get('content_sha256') == hashlib.sha256(data).hexdigest(), 'File content receipt mismatch')
        returned = base64.b64decode(result.get('data', ''), validate=True)
        check(returned == (data if cmd['action'] == 'get' else b''), 'File returned wrong exact bytes')
        if replay:
            check(send(cmd) == result, 'Exact file replay changed result')
        return result

    def rejected(cmd, error):
        result = send(cmd)
        check(result.get('status') == 'rejected' and result.get('error_code') == error and
              result.get('size', 0) == 0 and not result.get('data') and not result.get('content_sha256'), 'File rejection mismatch: ' + error)

    for start, data in zip(start_commands, expected):
        receipts = []
        for name, content in ((empty_name, b''), (binary_name, data)):
            put = command(start, 'put', name, content)
            receipt = completed(put, content, replay=True)
            get = command(start, 'get', name)
            completed(get, content, replay=True)
            receipts.append({'name': name, 'size': len(content), 'sha256': hashlib.sha256(content).hexdigest(),
                             'put_file_id': put['file_id'], 'put_command_sha256': receipt['command_sha256'], 'exact_replay': True})
        rejected(command(start, 'put', binary_name, b'must-not-overwrite'), 'already_exists')
        completed(command(start, 'get', binary_name), data)
        report['guests'].append({'machine_id': start['machine_id'], 'files': receipts, 'create_only_verified': True})

    unique_name = prefix + '-first-only'
    completed(command(start_commands[0], 'put', unique_name, b'first guest only'), b'first guest only')
    rejected(command(start_commands[1], 'get', unique_name), 'not_found')
    check(expected[0] != expected[1], 'Peer test requires distinct bytes')
    for start, data in zip(start_commands, expected):
        completed(command(start, 'get', binary_name), data)
    report['peer_isolation_verified'] = True

    for negative in ('scope', 'hash'):
        send(command(start_commands[0], 'get', binary_name), negative, 403)
    for field, value in (('start_operation_id', start_commands[1]['operation_id']),
                         ('start_command_sha256', '0'*64), ('node_generation_sha256', '0'*64)):
        invalid = command(start_commands[0], 'get', binary_name)
        invalid[field] = value
        send(invalid, expected_http=409)
    # Runtime ownership independently binds the active start operation/hash and
    # node generation. Project/assignment/scalar machine generation are attested
    # by the trusted grant issuer and covered by its signed command hash.
    report['authority_negatives'] = ['scope', 'hash', 'start_operation', 'start_hash', 'node_generation']
    report['identity_authority_boundary'] = 'active start operation/hash and node generation checked by runtime; remaining identity fields attested by trusted signer'

    for name in ('../outside', '/etc/passwd', '.', 'a/b', 'a'*129):
        send(command(start_commands[0], 'get', name), expected_http=400)
    symlink, fifo = prefix + '-symlink', prefix + '-fifo'
    setup_exec(start_commands[0]['operation_id'], ['/bin/sh', '-c',
        '/bin/busybox ln -s /etc/passwd "/data/workspace/$1"; /bin/busybox mkfifo "/data/workspace/$2"', 'sh', symlink, fifo])
    rejected(command(start_commands[0], 'get', symlink), 'unsafe_path')
    rejected(command(start_commands[0], 'get', fifo), 'not_regular')
    report['unsafe_paths_rejected'] = True
    report['symlink_fifo_rejected'] = True

    def verify_after_restart(new_start):
        deadline[0] = time.monotonic() + 60
        old = start_commands[0]
        check(new_start['machine_id'] == old['machine_id'] and new_start['generation'] > old['generation'] and
              new_start['operation_id'] != old['operation_id'], 'Cold restart did not change incarnation')
        completed(command(new_start, 'get', binary_name), expected[0], replay=True)
        completed(command(new_start, 'get', empty_name), b'')
        completed(command(start_commands[1], 'get', binary_name), expected[1])
        send(command(old, 'get', binary_name), expected_http=409)
        report['cold_restart_verified'] = True
        report['cold_restart_operation_id'] = new_start['operation_id']
        report['stale_incarnation_denied'] = True
        report['peer_data_preserved_after_restart'] = True

    return report, verify_after_restart

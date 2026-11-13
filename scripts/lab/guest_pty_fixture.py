"""Bounded helper PTY acceptance on two caller-owned Ubuntu guests.

No lease, terminal transcript or private key enters progress/stdout. Caller owns
machine cleanup on failure. Each helper request is a separate connection; this
checks reattachment, not transport-loss/process-crash recovery or agent restart.
"""
import base64
import datetime
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

from guest_exec_fixture import _json, _start_hash


HELPER = '/run/agents-cloud-helper/helper.sock'


def run(*, work, agent_request, project_id, start_commands, progress, timeout_seconds=180):
    def check(value, message):
        if not value:
            raise RuntimeError(message)
    check(len(start_commands) == 2 and 0 < timeout_seconds <= 180, 'Invalid PTY fixture scope/budget')
    deadline = [time.monotonic() + timeout_seconds]
    key = Path(work) / 'execution-key.pem'
    public = subprocess.check_output(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'], timeout=5)
    check(len(public) == 44, 'Unexpected PTY signing public key')
    key_id = hashlib.sha256(public[-32:]).hexdigest()
    progress.update(scope='owned_helper_guest_pty', completed=False, stage='discovery',
                    public_api_verified=False, agent_restart_verified=False, live_crash_or_lost_reply_verified=False,
                    requests=0, bytes_read=0, sessions_opened=0, sessions_closed=0)

    def timestamp(offset=0):
        return (datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) + datetime.timedelta(seconds=offset)).isoformat().replace('+00:00', 'Z')

    def discovery(start):
        return dict(version=1, project_id=project_id, machine_id=start['machine_id'], assignment_id=start['assignment_id'],
                    start_operation_id=start['operation_id'], start_command_sha256=_start_hash(start), node_id=start['node_id'],
                    node_generation_sha256=start['node_generation_sha256'], machine_generation=start['generation'], assignment_epoch=start['assignment_epoch'])

    def signed(value, discover, negative):
        identity = value if discover else value['identity']
        payload = {}
        if not discover and negative != 'scope':
            payload['pty_session_id'] = identity['session_id']
        payload.update(version=1, scope='linux_machine_start' if negative == 'scope' else ('linux_guest_pty_discovery' if discover else 'linux_guest_pty'),
                       key_id=key_id, command_sha256='0'*64 if negative == 'hash' else hashlib.sha256(_json(value)).hexdigest(),
                       node_id='wrong-node' if negative == 'node' else identity['node_id'],
                       node_generation_sha256=identity['node_generation_sha256'], operation_id=identity['start_operation_id'],
                       issued_at=timestamp(-60 if negative == 'expired' else 0), expires_at=timestamp(-1 if negative == 'expired' else 60))
        with tempfile.TemporaryDirectory(prefix='pty-sign-', dir=work) as tmp:
            source = Path(tmp) / 'input'
            source.write_bytes(b'agents-cloud/execution-grant/v1\0' + _json(payload))
            source.chmod(0o600)
            signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(source)], timeout=5)
        return dict(payload=payload, signature=base64.urlsafe_b64encode(signature).decode().rstrip('='))

    def send(value, discover=False, negative=None, expected_http=200):
        remaining = int(deadline[0] - time.monotonic())
        check(remaining > 0, 'PTY fixture phase deadline exceeded')
        body = _json({'discovery' if discover else 'request': value, 'grant': signed(value, discover, negative)})
        check(len(body) <= 65536, 'PTY envelope exceeds bound')
        path = '/v1/linux-runtime/pty-discovery' if discover else '/v1/linux-runtime/pty'
        code, raw = agent_request(HELPER, path, body, min(15, remaining))
        progress['requests'] += 1
        check(code == expected_http and isinstance(raw, bytes) and len(raw) <= 65536, 'PTY helper response status/size mismatch')
        if code != 200:
            return None
        result = json.loads(raw)
        check(result.get('version') == 1 and result.get('request_sha256') == hashlib.sha256(_json(value)).hexdigest(), 'PTY response request binding mismatch')
        if discover:
            check(result.get('capability') == 'pty-v1' and re.fullmatch('[a-f0-9]{32}', result.get('agent_epoch', '')), 'PTY discovery invalid')
        else:
            check(result.get('session_id') == value['identity']['session_id'] and result.get('agent_epoch') == value['identity']['agent_epoch'], 'PTY response identity mismatch')
            data = base64.b64decode(result.get('data', ''), validate=True)
            check(len(data) <= 16384 and (not data or value['op'] == 'read'), 'PTY output escaped its read bound')
            if value['op'] == 'read' and result.get('status') in ('running', 'exited', 'closed'):
                check(result.get('next_offset') == value.get('cursor', 0) + len(data), 'PTY read cursor skipped bytes')
            progress['bytes_read'] += len(data)
        return result

    def request(session, op, **fields):
        # Preserve Go declaration order and omitempty for canonical hashing.
        result = dict(version=1, op=op, identity=session['identity'])
        for name in ('open', 'cursor', 'max_bytes', 'writer_lease', 'sequence', 'data', 'rows', 'cols'):
            if fields.get(name):
                result[name] = fields[name]
        return result

    def open_session(start, epoch):
        d = discovery(start)
        identity = dict(session_id=secrets.token_hex(16), open_id=secrets.token_hex(16))
        identity.update({k: v for k, v in d.items() if k != 'version'})
        identity['agent_epoch'] = epoch
        session = {'identity': identity, 'sequence': 0, 'cursor': 0}
        q = request(session, 'open', open=dict(rows=24, cols=80, idle_timeout_ms=120000, max_lifetime_ms=240000))
        result = send(q)
        check(result.get('status') == 'running' and re.fullmatch('[a-f0-9]{32}', result.get('writer_lease', '')), 'PTY open failed')
        session.update(lease=result['writer_lease'], open_request=q)
        progress['sessions_opened'] += 1
        return session

    def input_request(session, text):
        check(len(text.encode()) <= 4096, 'PTY fixture input exceeds bound')
        session['sequence'] += 1
        return request(session, 'input', writer_lease=session['lease'], sequence=session['sequence'], data=base64.b64encode(text.encode()).decode())

    def write(session, text):
        q = input_request(session, text)
        result = send(q)
        check(result.get('status') == 'running', 'PTY input was not accepted; no automatic new attempt')
        return q, result

    def until(session, marker):
        end = min(deadline[0], time.monotonic() + 10)
        transcript = b''
        while time.monotonic() < end:
            result = send(request(session, 'read', cursor=session['cursor'], max_bytes=16384))
            check(result.get('status') == 'running', 'PTY marker read was incomplete or gapped')
            session['cursor'] = result['next_offset']
            transcript += base64.b64decode(result.get('data', ''), validate=True)
            check(len(transcript) <= 65536, 'PTY marker capture exceeded bound')
            # Exact complete lines cannot be satisfied by terminal echo of the
            # printf command: its marker is constructed from separate arguments.
            if marker.encode() in [line.strip() for line in transcript.replace(b'\r\n', b'\n').split(b'\n')[:-1]]:
                return
            time.sleep(.05)
        raise RuntimeError('PTY expected output marker absent')

    def marker_command(token):
        return "printf '%s%s\\n' 'PTY-' '" + token + "'\n"

    def close_session(session):
        result = send(request(session, 'close'))
        check(result.get('status') == 'closed' and result.get('closed') is True, 'PTY explicit cleanup incomplete')
        progress['sessions_closed'] += 1

    epochs = [send(discovery(start), discover=True)['agent_epoch'] for start in start_commands]
    check(epochs[0] != epochs[1], 'Two guests share PTY agent epoch')
    sessions = [open_session(start, epoch) for start, epoch in zip(start_commands, epochs)]
    progress.update(stage='reattach_and_retry', epoch_sha256=[hashlib.sha256(v.encode()).hexdigest() for v in epochs])
    first, peer = sessions
    token = secrets.token_hex(8)
    directory = '/tmp/pty-fixture-' + token
    write(first, 'mkdir -p ' + directory + '; cd ' + directory + '; PTY_PRIVATE=first; ' + marker_command(token))
    until(first, 'PTY-' + token)
    # A distinct request/connection reads the same shell's cwd and environment.
    cwd_token = secrets.token_hex(8)
    write(first, "test \"$PWD\" = '" + directory + "' && test \"$PTY_PRIVATE\" = first && " + marker_command(cwd_token))
    until(first, 'PTY-' + cwd_token)
    count_token = secrets.token_hex(8)
    q, accepted = write(first, "printf x >> count; " + marker_command(count_token))
    until(first, 'PTY-' + count_token)
    check(send(q) == accepted, 'Exact PTY input retry changed acknowledgement')
    count_check = secrets.token_hex(8)
    write(first, "test \"$(wc -c < count)\" -eq 1 && " + marker_command(count_check))
    until(first, 'PTY-' + count_check)
    changed = json.loads(json.dumps(q))
    changed['sequence'] = first['sequence']
    changed['data'] = base64.b64encode(b'printf must-not-run\n').decode()
    rejected = send(changed)
    check(rejected.get('status') == 'rejected' and rejected.get('error_code') == 'conflict', 'Changed PTY sequence accepted')
    progress.update(reconnect_cwd_environment=True, exact_input_retry=True, append_side_effect_count=1, changed_sequence_rejected=True,
                    input_request_sha256=hashlib.sha256(_json(q)).hexdigest(), stage='resize_and_isolation')
    first['sequence'] += 1
    resized = send(request(first, 'resize', writer_lease=first['lease'], sequence=first['sequence'], rows=37, cols=101))
    check(resized.get('status') == 'running' and (resized.get('rows'), resized.get('cols')) == (37, 101), 'PTY resize metadata mismatch')
    size_token = secrets.token_hex(8)
    write(first, "test \"$(stty size)\" = '37 101' && " + marker_command(size_token))
    until(first, 'PTY-' + size_token)
    peer_token = secrets.token_hex(8)
    write(peer, "test \"${PTY_PRIVATE-unset}\" = unset && test \"$PWD\" = / && " + marker_command(peer_token))
    until(peer, 'PTY-' + peer_token)
    progress.update(resize_stty_verified=True, peer_session_isolation=True, stage='session_capacity')
    extras = [open_session(start_commands[0], epochs[0]) for _ in range(3)]
    local_token = secrets.token_hex(8)
    write(extras[0], "test \"${PTY_PRIVATE-unset}\" = unset && test \"$PWD\" = / && " + marker_command(local_token))
    until(extras[0], 'PTY-' + local_token)
    progress['same_guest_session_isolation'] = True
    fifth = json.loads(json.dumps(first['open_request']))
    fifth['identity']['session_id'], fifth['identity']['open_id'] = secrets.token_hex(16), secrets.token_hex(16)
    denied = send(fifth)
    check(denied.get('status') == 'rejected' and denied.get('error_code') == 'session_limit', 'PTY fifth concurrent session accepted')
    for extra in extras:
        close_session(extra)
    progress.update(max_four_sessions_verified=True, stage='authority_negatives')
    for negative in ('scope', 'hash', 'node', 'expired'):
        send(request(first, 'inspect'), negative=negative, expected_http=403)
    for field, value in (('agent_epoch', '0'*32), ('start_operation_id', start_commands[1]['operation_id']),
                         ('start_command_sha256', '0'*64), ('node_generation_sha256', '0'*64)):
        invalid = json.loads(json.dumps(request(first, 'inspect')))
        invalid['identity'][field] = value
        send(invalid, expected_http=409)
    progress.update(authority_negatives=['scope', 'hash', 'node', 'expired', 'agent_epoch', 'start_operation', 'start_hash', 'node_generation'], stage='bounded_output')
    noise_token = secrets.token_hex(8)
    noise_start = send(request(first, 'inspect'))['next_offset']
    write(first, "head -c 1200000 /dev/zero; printf '\\n'; " + marker_command(noise_token))
    end = min(deadline[0], time.monotonic() + 10)
    while time.monotonic() < end:
        tail = send(request(first, 'inspect'))
        if tail.get('next_offset', 0) - noise_start >= 1200000 and tail.get('next_offset', 0) - tail.get('first_offset', 0) == 1048576 and tail.get('first_offset', 0) > 0:
            break
        time.sleep(.05)
    else:
        raise RuntimeError('PTY output did not wrap bounded ring')
    gap = send(request(first, 'read', max_bytes=16384))
    check(gap.get('status') == 'gap' and gap.get('error_code') == 'output_gap' and
          gap.get('first_offset', 0) > 0 and gap.get('next_offset') == gap['first_offset'] and not gap.get('data'), 'PTY cursor gap was silently skipped')
    # Wait for bounded producer completion by seeking explicitly near the tail.
    first['cursor'] = max(gap['first_offset'], tail['next_offset'] - 16384)
    until(first, 'PTY-' + noise_token)
    progress.update(output_ring_bound=1048576, read_bound=16384, explicit_cursor_gap=True, stage='explicit_close')
    close_session(first)
    close_session(peer)
    check(progress['sessions_opened'] == progress['sessions_closed'], 'PTY fixture left opened sessions')
    progress.update(initial_completed=True, explicit_close_verified=True, stage='awaiting_cold_restart')

    def verify_after_restart(new_start_command):
        deadline[0] = time.monotonic() + 60
        old = start_commands[0]
        check(new_start_command['machine_id'] == old['machine_id'] and new_start_command['operation_id'] != old['operation_id'] and
              new_start_command['generation'] > old['generation'], 'PTY cold callback lacks new incarnation')
        fresh = send(discovery(new_start_command), discover=True)
        check(fresh['agent_epoch'] != epochs[0], 'Cold restart adopted old PTY agent epoch')
        send(discovery(old), discover=True, expected_http=409)
        send(request(first, 'inspect'), expected_http=409)
        fresh_identity = dict(first['identity'])
        fresh_identity.update({k: v for k, v in discovery(new_start_command).items() if k != 'version'})
        fresh_identity['agent_epoch'] = fresh['agent_epoch']
        missing = send(request({'identity': fresh_identity}, 'inspect'))
        check(missing.get('status') == 'rejected' and missing.get('error_code') == 'not_found', 'Old PTY session adopted under new runtime identity')
        progress.update(cold_restart_epoch_changed=True, old_start_denied=True, old_session_not_adopted=True,
                        cold_epoch_sha256=hashlib.sha256(fresh['agent_epoch'].encode()).hexdigest(), completed=True, stage='complete')
    return verify_after_restart

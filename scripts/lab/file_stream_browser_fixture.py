"""Explicit browser receipts plus independent guest hashes; no inferred UI pass."""
import hashlib
import os
from pathlib import Path
import secrets
import stat
import time
from urllib.parse import urlsplit
from browser_machine_fixture import _Relay, _route, _read_private, _write_private, _require, HEX32

SIZE = 64 * 1024 * 1024
# Includes bidirectional TLS/WebSocket/framing overhead; payload stays 64 MiB.
WIRE_BUDGET = 128 * 1024 * 1024
BLOCK = bytes(range(256)) * 256
_hash = hashlib.sha256()
for _ in range(1024):
    _hash.update(BLOCK)
DIGEST = _hash.hexdigest()
CHECKS = frozenset(('upload_64m', 'download_64m_hash', 'zero_upload_download',
                    'partial_cancel_released', 'prepared_cancel_released',
                    'viewer_denied', 'foreign_project_denied', 'progress',
                    'desktop', 'mobile', 'project_teardown', 'machine_teardown',
                    'console_clean', 'explicit_verified_save'))


def validate_receipt(receipt, binding, required):
    _require(isinstance(receipt, dict) and set(receipt) == set(binding) | {'checks'}
             and type(binding.get('generation')) is int and binding['generation'] > 0
             and type(receipt.get('generation')) is int
             and all(receipt.get(k) == v for k, v in binding.items())
             and isinstance(receipt['checks'], dict)
             and set(receipt['checks']) == required
             and all(v is True for v in receipt['checks'].values()),
             'Invalid or incomplete file browser receipt')


def run(*, work, origin, password, project_id, machines, execute, sql, progress,
        parent_deadline):
    work = Path(work)
    info = work.lstat()
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o700, 'Unsafe file browser work directory')
    _require(len(machines) == 2 and all(HEX32.fullmatch(m['id']) for m in machines)
             and HEX32.fullmatch(project_id), 'Invalid file browser bindings')
    parsed = urlsplit(origin)
    _require(parsed.scheme == 'https' and parsed.hostname in ('127.0.0.1', 'localhost')
             and parsed.port and not parsed.username and not parsed.password
             and parsed.path in ('', '/') and not parsed.query and not parsed.fragment,
             'File browser requires loopback TLS')
    viewer, foreign = secrets.token_hex(16), secrets.token_hex(16)
    sql("INSERT INTO auth_users(id,email,password_hash) SELECT '" + viewer + "','file-browser-viewer@example.test',password_hash FROM auth_users WHERE email='node-lab@example.test'; INSERT INTO project_memberships(project_id,user_id,role) VALUES('" + project_id + "','" + viewer + "','viewer'); INSERT INTO projects(id,name) VALUES('" + foreign + "','File browser foreign project'); INSERT INTO project_memberships(project_id,user_id,role) SELECT '" + foreign + "',id,'owner' FROM auth_users WHERE email='node-lab@example.test'")
    name = 'browser-stream-' + secrets.token_hex(8) + '.bin'
    progress.update(completed=False, scope='authenticated_browser_file_stream')

    def hold(machine, phase):
        binding = dict(project_id=project_id, machine_id=machine['id'],
                       generation=machine['generation'], phase=phase,
                       receipt_id=secrets.token_hex(16))
        required = CHECKS if phase == 'initial' else frozenset((
            'cold_download_hash', 'old_generation_refused', 'mobile', 'console_clean'))
        connection = work / 'file-browser-connection.json'
        done = work / ('file-browser-' + phase + '-done.json')
        _require(not connection.exists() and not done.exists(), 'Browser files already exist')
        source, gateway = _route()
        relay = _Relay(source, gateway, ('127.0.0.1', parsed.port), max_bytes=WIRE_BUDGET)
        progress.update(stage='awaiting_browser_' + phase, relay_closed=False,
                        credentials_removed=False)
        try:
            _write_private(connection, dict(binding, origin=origin, password=password,
                email='node-lab@example.test', viewer_email='file-browser-viewer@example.test',
                other_project_id=foreign, peer_machine_id=machines[1]['id'],
                relay_ip=source, relay_port=relay.port, name=name, size=SIZE,
                sha256=DIGEST, payload_pattern='byte[index % 256]',
                required_checks=sorted(required), completion_file=str(done)))
            deadline = min(parent_deadline, time.monotonic() + 20 * 60)
            while time.monotonic() < deadline:
                receipt = _read_private(done)
                if receipt is not None:
                    validate_receipt(receipt, binding, required)
                    progress[phase] = receipt
                    break
                time.sleep(.25)
            else:
                raise RuntimeError('File browser hold timed out')
            actual = execute(['/usr/bin/sha256sum', '/data/workspace/' + name]).split()
            _require(len(actual) == 2 and actual[0] == DIGEST, 'Browser upload guest hash differs')
            progress[phase + '_guest_hash_verified'] = True
        finally:
            try:
                relay.close()
                progress['relay_closed'] = True
            finally:
                connection.unlink(missing_ok=True)
                done.unlink(missing_ok=True)
                progress['credentials_removed'] = not connection.exists() and not done.exists()

    hold(machines[0], 'initial')

    def after_restart(machine):
        _require(machine['id'] == machines[0]['id'] and
                 machine['generation'] == machines[0]['generation'] + 1,
                 'Browser cold restart identity differs')
        hold(machine, 'cold_restart')
        progress['completed'] = True
    return after_restart

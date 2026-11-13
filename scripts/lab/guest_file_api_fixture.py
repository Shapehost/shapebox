"""Authenticated CLI file acceptance; caller owns guests, schema and cleanup.

Private source/download bytes stay below the caller's private work directory.
Only hashes, sizes and opaque operation IDs enter progress or stdout. This does
not simulate clock expiry, process crashes, or lost replies on the live system.
"""
import hashlib
import http.cookiejar
import json
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import time
import urllib.error
import urllib.request


def run(*, work, vmctl, origin, ca_file, admin_state_dir, project_id, machines,
        request, sql, password, progress, parent_deadline, timeout_seconds=600):
    def check(value, message):
        if not value:
            raise RuntimeError(message)

    check(len(machines) == 2 and machines[0]['id'] != machines[1]['id'], 'Two distinct running guests required')
    check(re.fullmatch('[a-f0-9]{32}', project_id), 'Unexpected owned project ID')
    private = Path(work) / 'file-api-private'
    private.mkdir(mode=0o700)
    check(private.stat().st_mode & 0o777 == 0o700, 'File fixture directory is not private')
    deadline = [min(parent_deadline, time.monotonic() + timeout_seconds)]
    common = ['--origin', origin, '--ca-file', str(ca_file), '--state-dir', str(admin_state_dir),
              '--project', project_id, '--interval', '1s', '--operation-timeout-ms', '5000']
    request_names = set()
    progress.update(scope='authenticated_cli_guest_files', completed=False, cold_restart_verified=False,
                    live_ttl_clock_test=False, live_lost_reply_crash_test=False, guests=[], stage='transfers')

    def metadata_only(value):
        if isinstance(value, dict):
            check('data' not in value, 'CLI stdout exposed file bytes')
            for child in value.values():
                metadata_only(child)
        elif isinstance(value, list):
            for child in value:
                metadata_only(child)

    def cli(action, machine, *flags, success=True):
        remaining = int(deadline[0] - time.monotonic())
        check(remaining > 1, 'Guest file API fixture deadline exceeded')
        seconds = min(120, remaining)
        argv = [str(vmctl), 'user', action, *common, '--machine', machine,
                '--timeout', str(seconds) + 's', *map(str, flags)]
        try:
            done = subprocess.run(argv, capture_output=True, timeout=seconds + 1)
        except subprocess.TimeoutExpired:
            raise RuntimeError('Guest file CLI deadline exceeded') from None
        check((done.returncode == 0) == success, 'Guest file CLI returned unexpected exit status: ' + action)
        check(len(done.stdout) <= 16384, 'File CLI metadata exceeded bound')
        value = json.loads(done.stdout) if done.stdout.strip() else None
        if value is not None:
            metadata_only(value)
        if '--request' in flags:
            request_names.add(str(flags[flags.index('--request') + 1]))
        if success:
            check(isinstance(value, dict) and value.get('status') == 'completed' and value.get('machine_id') == machine,
                  'File CLI returned wrong target or incomplete result')
        return value

    def name():
        return 'api-file-' + secrets.token_hex(8)

    def write_private(path, data):
        with open(path, 'xb') as stream:
            path.chmod(0o600)
            stream.write(data)

    def verify_receipt(record, data):
        result = record.get('result') or {}
        check(result.get('status') == 'completed' and result.get('size') == len(data) and
              result.get('content_sha256') == hashlib.sha256(data).hexdigest(), 'File metadata digest/size mismatch')

    def verify_download(path, data):
        check(path.is_file() and not path.is_symlink() and path.stat().st_mode & 0o777 == 0o600 and
              path.read_bytes() == data, 'Private download bytes or mode mismatch')

    binary_name, empty_name = name(), name()
    expected = [bytes(range(256)) + secrets.token_bytes(32768 - 256) for _ in machines]
    check(expected[0] != expected[1], 'Peer content must differ')
    get_records = []
    put_request = None
    for index, (machine, binary) in enumerate(zip(machines, expected)):
        mid = machine['id']
        records = []
        for kind, guest_name, data in (('empty', empty_name, b''), ('binary', binary_name, binary)):
            source = private / (str(index) + '-' + kind + '-input')
            write_private(source, data)
            stable = name()
            put = cli('file-put', mid, '--name', guest_name, '--input', source, '--request', stable)
            verify_receipt(put, data)
            check(cli('file-put', mid, '--name', guest_name, '--input', source, '--request', stable) == put,
                  'Named upload retry changed immutable receipt')
            get_name = name()
            target = private / (str(index) + '-' + kind + '-download')
            get = cli('file-get', mid, '--name', guest_name, '--output', target, '--request', get_name)
            verify_receipt(get, data)
            verify_download(target, data)
            replay_target = private / (str(index) + '-' + kind + '-replay')
            check(cli('file-get', mid, '--name', guest_name, '--output', replay_target, '--request', get_name) == get,
                  'Named download retry changed immutable receipt')
            verify_download(replay_target, data)
            check(cli('file-result', mid, '--file-id', get['id']) == get, 'Metadata retrieval changed receipt')
            records.append({'kind': kind, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                            'put_id': put['id'], 'get_id': get['id'], 'named_retry_exact': True})
            if kind == 'binary':
                get_records.append(get)
                if index == 0:
                    put_request = stable
        progress['guests'].append({'machine_id': mid, 'files': records})

    mid = machines[0]['id']
    changed = private / 'changed-input'
    write_private(changed, b'changed request must not overwrite guest data')
    check(cli('file-put', mid, '--name', binary_name, '--input', changed, '--request', put_request, success=False) is None,
          'Changed named input returned a successful receipt')
    conflict = cli('file-put', mid, '--name', binary_name, '--input', changed, '--request', name(), success=False)
    check(conflict and conflict.get('status') == 'rejected' and conflict.get('result', {}).get('error_code') == 'already_exists',
          'Create-only guest conflict was not retained')
    existing = private / 'existing-output'
    write_private(existing, b'local sentinel')
    check(cli('file-result', mid, '--file-id', get_records[0]['id'], '--output', existing, success=False) is None and
          existing.read_bytes() == b'local sentinel', 'CLI overwrote existing local output')
    progress.update(changed_named_input_rejected=True, create_conflict_verified=True,
                    local_no_overwrite_verified=True, metadata_only_stdout=True, stage='authorization')

    # Only this fixture's disposable schema is exposed through the supplied SQL
    # callback. Copy the existing hash; never place the password in SQL or logs.
    viewer, outsider, other_project = (secrets.token_hex(16) for _ in range(3))
    viewer_email, outsider_email = 'file-viewer-' + viewer + '@example.test', 'file-outsider-' + outsider + '@example.test'
    sql("INSERT INTO auth_users(id,email,password_hash) SELECT '" + viewer + "','" + viewer_email + "',password_hash FROM auth_users WHERE email='node-lab@example.test'; "
        "INSERT INTO auth_users(id,email,password_hash) SELECT '" + outsider + "','" + outsider_email + "',password_hash FROM auth_users WHERE email='node-lab@example.test'; "
        "INSERT INTO project_memberships(project_id,user_id,role) VALUES('" + project_id + "','" + viewer + "','viewer'); "
        "INSERT INTO projects(id,name) VALUES('" + other_project + "','File outsider project'); "
        "INSERT INTO project_memberships(project_id,user_id,role) VALUES('" + other_project + "','" + outsider + "','owner')")

    def identity(email):
        tls = ssl.create_default_context(cafile=str(ca_file))
        browser = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls),
                    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        csrf = ''

        def call(path, body=None):
            headers = {}
            if body is not None:
                headers = {'Content-Type': 'application/json', 'Origin': origin}
                if csrf:
                    headers['X-CSRF-Token'] = csrf
            req = urllib.request.Request(origin + path, data=None if body is None else json.dumps(body).encode(), headers=headers)
            try:
                response = browser.open(req, timeout=15)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                raw = response.read(65537)
                check(len(raw) <= 65536, 'Identity response exceeds bound')
                return response.status, json.loads(raw) if raw else {}
        code, session = call('/v1/login', {'email': email, 'password': password})
        check(code == 200, 'File fixture identity login failed')
        csrf = session['csrf']
        return call

    path = '/v1/projects/' + project_id + '/machines/' + mid + '/files'
    denied = {'key': secrets.token_hex(16), 'action': 'get', 'name': binary_name, 'size': 0, 'timeout_ms': 5000}
    for callback in (identity(viewer_email), identity(outsider_email)):
        check(callback(path, denied)[0] == 403, 'Unauthorized file admission accepted')
        check(callback(path + '/' + get_records[0]['id'])[0] == 403, 'Unauthorized private file retrieval accepted')
    check(request(path, denied, omit_csrf=True)[0] == 403, 'File CSRF mutation accepted')
    progress.update(viewer_denied=True, outsider_denied=True, csrf_denied=True, stage='peer_readback')

    def download_pair(label):
        receipts = []
        for index, (machine, data) in enumerate(zip(machines, expected)):
            target = private / (label + '-' + str(index))
            row = cli('file-get', machine['id'], '--name', binary_name, '--output', target, '--request', name())
            verify_receipt(row, data)
            verify_download(target, data)
            receipts.append({'machine_id': machine['id'], 'file_id': row['id'],
                             'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
        return receipts
    download_pair('peer-isolation')
    progress.update(peer_isolation_verified=True, initial_transfers_complete=True, stage='awaiting_cold_restart')

    def verify_after_restart(restarted):
        deadline[0] = min(parent_deadline, time.monotonic() + 180)
        check(restarted['id'] == machines[0]['id'] and restarted['generation'] > machines[0]['generation'], 'File persistence callback lacks a new incarnation')
        progress['cold_restart_readbacks'] = download_pair('cold-restart')
        target = private / 'cold-empty'
        row = cli('file-get', restarted['id'], '--name', empty_name, '--output', target, '--request', name())
        verify_receipt(row, b'')
        verify_download(target, b'')
        progress['cold_restart_readbacks'].append({'machine_id': restarted['id'], 'file_id': row['id'],
                                                  'size': 0, 'sha256': hashlib.sha256(b'').hexdigest()})
        paths = [Path(admin_state_dir) / ('request-file-' + item + '.json') for item in request_names]
        for item in paths:
            check(item.is_file() and not item.is_symlink() and item.stat().st_mode & 0o777 == 0o600, 'Unsafe CLI request metadata')
            raw = item.read_bytes()
            check(len(raw) <= 4096, 'CLI request metadata exceeds bound')
            value = json.loads(raw)
            check(set(value) == {'version', 'kind', 'origin', 'user_id', 'project', 'machine', 'input_sha256', 'key'}, 'CLI retained private request fields')
        progress.update(cold_restart_verified=True, peer_preserved_after_restart=True, request_metadata_only=True,
                        completed=True, stage='complete')
    return verify_after_restart

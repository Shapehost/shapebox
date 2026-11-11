#!/usr/bin/env python3
"""Actual-process operation SSE protocol proof in the isolated M0 lab; no guests."""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import time
import urllib.parse

BASE = Path('/opt/agents-cloud-lab')
REPORTS = Path('/var/lib/agents-cloud/reports')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def cursor(project, operation, revision):
    encode = lambda value: base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')
    return 'v1:' + encode(project) + ':' + encode(operation) + ':' + str(revision)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--control-plane', type=Path, required=True)
    parser.add_argument('--vmctl', type=Path, required=True)
    parser.add_argument('--user-cli', action='store_true', help='Also validate actual authenticated vmctl SSE watch processes')
    options = parser.parse_args()
    require(os.geteuid() == 0 and socket.gethostname() == 'agents-cloud-m0-01', 'Wrong lab host or user')
    require(all(path.is_absolute() and path.is_file() and not path.is_symlink() for path in (options.control_plane, options.vmctl)), 'Expected explicit regular binary paths')
    dsn = urllib.parse.urlsplit(os.environ['AGENTS_CLOUD_TEST_DATABASE_URL'])
    require(dsn.scheme in ('postgres', 'postgresql') and dsn.hostname in ('127.0.0.1', 'localhost') and dsn.path == '/agents_cloud_test', 'Only isolated disposable database allowed')
    ident = 'operation-events-' + secrets.token_hex(6)
    work, report = BASE / ident, REPORTS / ident
    work.mkdir(mode=0o700)
    report.mkdir(mode=0o700)
    schema = 'event_smoke_' + secrets.token_hex(6)
    pg = os.environ.copy()
    pg.update(PGHOST=dsn.hostname, PGPORT=str(dsn.port or 5432), PGUSER=urllib.parse.unquote(dsn.username or ''), PGPASSWORD=urllib.parse.unquote(dsn.password or ''), PGDATABASE='agents_cloud_test', PGCONNECT_TIMEOUT='5')
    result = {'id': ident, 'passed': False, 'scope': 'actual control-plane TLS SSE protocol with synthetic transactional operation fixtures; no microVM/runtime proof',
              'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'binary_sha256': {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in [('control-plane', options.control_plane), ('vmctl', options.vmctl)]}}
    process, log, created = None, None, False
    started, deadline = time.monotonic(), time.monotonic() + 240
    open_streams = []
    cli_processes = []
    cli_files = []
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    origin = 'https://127.0.0.1:' + str(port)
    cookie, csrf = '', ''

    def remaining(bound=30):
        value = min(bound, deadline - time.monotonic())
        require(value > 0, 'SSE fixture exceeded total deadline')
        return value

    def command(*args):
        proc = subprocess.run(args, capture_output=True, timeout=remaining(30))
        require(proc.returncode == 0, 'Scoped setup command failed: ' + Path(args[0]).name)

    def private(name, data):
        path = work / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        return path

    def sql(statement, scalar=False, cleanup=False):
        proc = subprocess.run(['psql', '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-c', statement], env=pg, capture_output=True, timeout=15 if cleanup else remaining(15))
        require(proc.returncode == 0 and len(proc.stdout) <= 65536, 'Owned event schema query failed')
        return proc.stdout.decode().strip() if scalar else None

    def scoped(statement, scalar=False):
        return sql('SET search_path TO ' + schema + '; ' + statement, scalar)

    def connect(timeout=15):
        return http.client.HTTPSConnection('127.0.0.1', port, context=tls, timeout=remaining(timeout))

    def request(path, body=None):
        connection = connect()
        headers = {'Cookie': cookie} if cookie else {}
        if body is not None:
            headers.update({'Origin': origin, 'Content-Type': 'application/json', 'X-CSRF-Token': csrf})
        try:
            connection.request('GET' if body is None else 'POST', path, body=None if body is None else json.dumps(body).encode(), headers=headers)
            response = connection.getresponse()
            data = response.read(65537)
            require(len(data) <= 65536, 'API result exceeds bound')
            return response.status, json.loads(data) if data else {}, response.getheaders()
        finally:
            connection.close()

    def launch():
        nonlocal process
        process = subprocess.Popen([str(options.control_plane), '--config', str(work / 'server.json')], stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        until = time.monotonic() + remaining(10)
        while time.monotonic() < until:
            require(process.poll() is None, 'Control plane exited during startup')
            try:
                if request('/healthz')[0] == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(.1)
        raise RuntimeError('Control plane did not become ready')

    def stop():
        nonlocal process
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise RuntimeError('Control plane required forced cleanup')
            require(process.returncode == 0, 'Control plane shutdown failed')

    def open_events(project, operation, last=None, expected=200, timeout=75):
        connection = connect(timeout)
        headers = {'Cookie': cookie, 'Accept': 'text/event-stream', 'Origin': origin}
        if last is not None:
            headers['Last-Event-ID'] = last
        connection.request('GET', '/v1/projects/' + project + '/operations/' + operation + '/events', headers=headers)
        response = connection.getresponse()
        require(response.status == expected, 'Unexpected SSE HTTP status')
        if expected != 200:
            data = response.read(8193)
            require(len(data) <= 8192 and b'never-stream' not in data, 'Unsafe SSE failure body')
            response.close()
            connection.close()
            return None
        require(response.getheader('Content-Type') == 'text/event-stream' and response.getheader('Cache-Control') == 'no-store', 'Missing SSE headers')
        stream = (connection, response)
        open_streams.append(stream)
        return stream

    def close_stream(stream):
        stream[1].close()
        stream[0].close()
        if stream in open_streams:
            open_streams.remove(stream)

    def frame(stream):
        lines, size = [], 0
        while True:
            line = stream[1].readline(2049)
            if not line:
                require(not lines, 'Truncated SSE frame')
                return None
            size += len(line)
            require(size <= 2048 and line.endswith(b'\n'), 'SSE frame exceeds bound')
            if line == b'\n':
                return b''.join(lines).decode()
            lines.append(line)

    def next_event(stream):
        for _ in range(20):
            value = frame(stream)
            require(value is not None, 'Stream ended before expected event')
            if 'data: ' in value:
                return decode_event(value)
        raise RuntimeError('Expected event unavailable')

    def decode_event(value):
        lines = value.splitlines()
        ids = [line[4:] for line in lines if line.startswith('id: ')]
        payload = [line[6:] for line in lines if line.startswith('data: ')]
        require(len(ids) == 1 and len(payload) == 1 and 'event: operation' in lines, 'Invalid SSE envelope')
        data = json.loads(payload[0])
        require(set(data) == {'operation_id', 'type', 'revision', 'created_at'} and 'never-stream' not in value, 'SSE leaked privileged payload')
        return ids[0], data

    def seed(operation):
        event = secrets.token_hex(16)
        raw = json.dumps({'fixture': 'synthetic', 'secret': 'never-stream'})
        digest = hashlib.sha256(raw.encode()).hexdigest()
        scoped("BEGIN; INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('" + operation + "','" + project + "','fixture.synthetic','" + operation + "',decode('" + digest + "','hex'),'" + raw + "'); INSERT INTO outbox_events(id,operation_id,event_type,payload,lease_owner,lease_token,lease_until,delivered_at) VALUES('" + event + "','" + operation + "','operation.requested','" + raw + "','fixture-worker',7,clock_timestamp()+interval '1 day',clock_timestamp()); COMMIT;")

    def transition(operation, revision, state, rollback=False):
        event, key = secrets.token_hex(16), secrets.token_hex(16)
        raw = json.dumps({'fixture': 'synthetic', 'secret': 'never-stream'})
        digest = hashlib.sha256(raw.encode()).hexdigest()
        scoped("BEGIN; SELECT id FROM operations WHERE id='" + operation + "' AND revision=" + str(revision - 1) + " FOR UPDATE; UPDATE operations SET status='" + state + "',revision=" + str(revision) + " WHERE id='" + operation + "'; INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,observed_state) VALUES('" + operation + "','" + key + "',decode('" + digest + "','hex')," + str(revision - 1) + "," + str(revision) + ",'" + state + "','" + raw + "'); INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) VALUES('" + event + "','" + operation + "','operation.transitioned'," + str(revision) + ",'" + raw + "'); " + ('ROLLBACK;' if rollback else 'COMMIT;'))

    def leases():
        return json.loads(scoped("SELECT COALESCE(jsonb_object_agg(id,jsonb_build_object('lease_owner',lease_owner,'lease_token',lease_token,'lease_until',lease_until,'delivered_at',delivered_at,'available_at',available_at)),'{}'::jsonb)::text FROM outbox_events", True))

    def unchanged(before):
        after = leases()
        require(all(after.get(key) == value for key, value in before.items()), 'SSE changed outbox dispatch state')
        return after

    def cli_watch_fixture():
        state = work / 'cli-state'
        state.mkdir(mode=0o700)
        common = ['--origin', origin, '--ca-file', str(work / 'tls.pem'), '--state-dir', str(state)]
        login = subprocess.run([str(options.vmctl), 'user', 'login', *common, '--email', 'events-lab@example.test', '--password-stdin'], input=(password + '\n').encode(), capture_output=True, timeout=remaining(15))
        require(login.returncode == 0 and len(login.stdout) <= 65536, 'Actual CLI login failed')
        require(state.stat().st_mode & 0o777 == 0o700 and all(p.stat().st_mode & 0o777 == 0o600 for p in state.iterdir()), 'CLI state permissions unsafe')

        def start_watch(op, name):
            output = private(name + '.stdout', '')
            errors = private(name + '.stderr', '')
            out, err = open(output, 'ab'), open(errors, 'ab')
            cli_files.extend([out, err])
            proc = subprocess.Popen([str(options.vmctl), 'user', 'watch', *common, '--project', project, '--operation', op, '--interval', '1s', '--timeout', '40s'], stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            cli_processes.append(proc)
            return proc, output, errors

        def snapshots(path, op):
            require(path.stat().st_size <= 65536, 'CLI output exceeded fixture bound')
            raw = path.read_bytes()
            records = []
            text = raw.decode()
            decoder = json.JSONDecoder()
            while text.strip():
                text = text.lstrip()
                try:
                    value, end = decoder.raw_decode(text)
                except json.JSONDecodeError:
                    break  # The child may still be writing its next snapshot.
                text = text[end:]
                require(value.get('ID') == op and value.get('ProjectID') == project, 'CLI snapshot crossed operation scope')
                records.append({'operation_id': value['ID'], 'status': value['Status'], 'revision': value['Revision']})
            return records

        def wait_snapshot(proc, path, op, predicate):
            until = time.monotonic() + remaining(12)
            while time.monotonic() < until:
                values = snapshots(path, op)
                if predicate(values):
                    return values
                require(proc.poll() is None, 'CLI watch exited before expected snapshot')
                time.sleep(.1)
            raise RuntimeError('CLI did not observe expected operation snapshot')

        op = secrets.token_hex(16)
        seed(op)
        before = leases()
        watcher, output, errors = start_watch(op, 'watch')
        # Two pending snapshots distinguish initial GET from consumption of the
        # requested notification. The original polling CLI never emits this
        # second snapshot immediately; metadata is still not status authority.
        wait_snapshot(watcher, output, op, lambda values: len(values) >= 2)
        transition(op, 1, 'running')
        before = unchanged(before)
        wait_snapshot(watcher, output, op, lambda values: any(v['status'] == 'running' and v['revision'] == 1 for v in values))
        # Crash only the disposable fixture control plane. The same CLI process
        # must survive stream loss and a temporarily unavailable snapshot GET.
        old_pid = process.pid
        process.kill()
        process.wait(timeout=5)
        time.sleep(1.5)
        launch()
        require(process.pid != old_pid and watcher.poll() is None, 'CLI did not survive control-plane restart')
        transition(op, 2, 'succeeded')
        before = unchanged(before)
        require(watcher.wait(timeout=remaining(15)) == 0, 'CLI terminal watch failed')
        values = snapshots(output, op)
        require(values[-1]['status'] == 'succeeded' and values[-1]['revision'] == 2, 'CLI did not refresh terminal snapshot')
        require(errors.stat().st_size == 0, 'CLI successful watch emitted an error')
        unchanged(before)

        gap = secrets.token_hex(16)
        seed(gap)
        # Deliberately incomplete synthetic history: no production writer does
        # this. The nonterminal GET remains readable; SSE must reject the gap.
        scoped("UPDATE operations SET status='running',revision=1 WHERE id='" + gap + "'")
        rejected, gap_output, gap_errors = start_watch(gap, 'gap')
        require(rejected.wait(timeout=remaining(10)) != 0, 'CLI silently accepted unavailable event history')
        require(gap_errors.stat().st_size <= 4096, 'CLI error exceeded bound')
        message = gap_errors.read_text()
        require('event_history_unavailable' in message and 'cursor was not reset' in message, 'CLI did not explicitly reject history loss')
        require(len(snapshots(gap_output, gap)) == 1, 'CLI retried or skipped invalid history')
        result['user_cli'] = {'passed': True, 'scope': 'actual vmctl process over verified TLS; synthetic operations only', 'same_process_control_plane_crash_recovery': True, 'fresh_snapshot_states': sorted(set(v['status'] for v in values)), 'terminal_revision': 2, 'history_gap_rejected_without_reset': True, 'private_state_verified': True}

    try:
        sql('CREATE SCHEMA ' + schema)
        created = True
        query = urllib.parse.parse_qs(dsn.query)
        query['search_path'] = [schema]
        private('database.url', urllib.parse.urlunsplit(dsn._replace(query=urllib.parse.urlencode(query, doseq=True))))
        command('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(work / 'tls-key.pem'), '-out', str(work / 'tls.pem'), '-days', '1', '-subj', '/CN=operation-events-lab', '-addext', 'subjectAltName=IP:127.0.0.1')
        (work / 'tls-key.pem').chmod(0o600)
        private('server.json', json.dumps({'listen': '127.0.0.1:' + str(port), 'external_origin': origin, 'database_url_file': str(work / 'database.url'), 'tls_cert_file': str(work / 'tls.pem'), 'tls_key_file': str(work / 'tls-key.pem')}))
        command(str(options.vmctl), 'bootstrap', '--config', str(work / 'server.json'), '--token-file', str(work / 'bootstrap.token'))
        tls = ssl.create_default_context(cafile=str(work / 'tls.pem'))
        log = open(report / 'control-plane.log', 'xb')
        os.chmod(report / 'control-plane.log', 0o600)
        launch()
        password = secrets.token_urlsafe(24)
        code, session, headers = request('/v1/bootstrap', {'token': (work / 'bootstrap.token').read_text().strip(), 'email': 'events-lab@example.test', 'password': password, 'project': 'Events lab'})
        require(code == 200, 'SSE fixture bootstrap failed')
        cookies = [value.split(';', 1)[0] for name, value in headers if name.lower() == 'set-cookie']
        require(len(cookies) == 1 and cookies[0].startswith('__Host-agents-cloud='), 'Missing secure session cookie')
        cookie, csrf = cookies[0], session['csrf']
        code, projects, _ = request('/v1/projects')
        require(code == 200 and len(projects['projects']) == 1, 'Scoped SSE project unavailable')
        project = projects['projects'][0]['id']
        operation, pending, revocation, foreign = [secrets.token_hex(16) for _ in range(4)]
        for item in (operation, pending, revocation):
            seed(item)
        scoped("INSERT INTO projects(id,name) VALUES('" + foreign + "','Foreign fixture project')")
        baseline = leases()
        stream = open_events(project, operation)
        first_id, first = next_event(stream)
        require(first_id == cursor(project, operation, 0) and first['revision'] == 0 and first['type'] == 'operation.requested', 'Revision zero not delivered')
        close_stream(stream)
        transition(operation, 1, 'running', rollback=True)
        require(scoped("SELECT revision::text FROM operations WHERE id='" + operation + "'", True) == '0', 'Synthetic rollback changed durable head')
        old_pid = process.pid
        stop()
        transition(operation, 1, 'running')
        baseline = unchanged(baseline)
        launch()
        require(process.pid != old_pid, 'Control plane process did not restart')
        stream = open_events(project, operation, first_id)
        resumed_id, resumed = next_event(stream)
        require(resumed_id == cursor(project, operation, 1) and resumed['revision'] == 1, 'Restart replay skipped or duplicated revision')
        close_stream(stream)
        transition(operation, 2, 'succeeded')
        baseline = unchanged(baseline)
        stream = open_events(project, operation, resumed_id)
        terminal_id, terminal = next_event(stream)
        require(terminal['revision'] == 2 and terminal_id == cursor(project, operation, 2) and frame(stream) is None, 'Terminal stream did not drain and close')
        close_stream(stream)
        stream = open_events(project, operation, terminal_id)
        require(frame(stream).startswith(':') and frame(stream) is None, 'Completed cursor replayed duplicate event')
        close_stream(stream)
        open_events(project, operation, cursor(project, operation, 3), expected=409)
        open_events(project, operation, cursor(foreign, operation, 1), expected=400)
        open_events(foreign, operation, expected=404)
        result.update(actual_process_restart=True, exact_resume_revisions=[0, 1, 2], terminal_eof=True, duplicate_and_cross_scope_denied=True, rollback_invisible=True)

        # This intentionally exceeds the production HTTP server's initial 30s
        # WriteTimeout, proving heartbeat writes refresh ResponseController deadlines.
        stream = open_events(project, pending)
        life_started, heartbeats, events = time.monotonic(), 0, []
        while True:
            value = frame(stream)
            if value is None:
                break
            if value.startswith(': heartbeat'):
                heartbeats += 1
            if 'data: ' in value:
                events.append(decode_event(value)[1]['revision'])
        lifetime = time.monotonic() - life_started
        close_stream(stream)
        require(55 <= lifetime <= 70 and heartbeats >= 8 and events == [0], 'Actual pending stream lifetime/heartbeat contract failed')
        result.update(pending_stream_seconds=round(lifetime, 3), pending_heartbeats=heartbeats, production_write_timeout_extended=True)

        if options.user_cli:
            cli_watch_fixture()
            baseline = unchanged(baseline)

        stream = open_events(project, revocation)
        next_event(stream)
        require(request('/v1/logout', {})[0] == 204, 'Session logout failed')
        transition(revocation, 1, 'running')
        baseline = unchanged(baseline)
        revoked_started = time.monotonic()
        value = frame(stream)
        require(value is None and time.monotonic() - revoked_started <= 6, 'Revoked stream emitted data or did not close promptly')
        close_stream(stream)
        open_events(project, revocation, cursor(project, revocation, 0), expected=401)
        unchanged(baseline)
        result.update(auth_revocation_closed=True, outbox_dispatch_unchanged=True, passed=True)
    except BaseException as error:
        result['error'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        failures = []
        for child in cli_processes:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
        for handle in cli_files:
            handle.close()
        for stream in list(open_streams):
            try:
                close_stream(stream)
            except BaseException:
                failures.append('stream cleanup failed')
        try:
            stop()
        except BaseException:
            failures.append('control-plane cleanup failed')
        if log:
            log.close()
        if created:
            try:
                sql('DROP SCHEMA ' + schema + ' CASCADE', cleanup=True)
            except BaseException:
                failures.append('schema cleanup failed')
        try:
            shutil.rmtree(work)
        except BaseException:
            failures.append('private fixture cleanup failed')
        result['cleanup_verified'] = not failures and not work.exists() and (process is None or process.poll() is not None)
        result['total_seconds'] = round(time.monotonic() - started, 3)
        if failures:
            result.update(passed=False, cleanup_errors=failures)
        path = report / 'result.json'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(result, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps({'id': ident, 'passed': result['passed'], 'cleanup_verified': result['cleanup_verified']}), flush=True)
        require(not failures, 'SSE lab cleanup incomplete')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Disposable real-process TLS enrollment test, only in agents-cloud-m0-01."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = Path('/opt/agents-cloud-lab')
BIN = BASE / 'node-rotation-bin'
REPORTS = Path('/var/lib/agents-cloud/reports')


def require(value, message):
    if not value:
        raise RuntimeError(message)


def main():
    require(os.geteuid() == 0 and socket.gethostname() == 'agents-cloud-m0-01', 'Wrong host or user')
    dsn = urllib.parse.urlsplit(os.environ['AGENTS_CLOUD_TEST_DATABASE_URL'])
    require(dsn.scheme in ('postgres', 'postgresql') and dsn.hostname in ('127.0.0.1', 'localhost') and
            dsn.path == '/agents_cloud_test', 'Only isolated disposable database is allowed')
    # Reserve a free loopback port; admission fails if another process takes it.
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    origin = 'https://127.0.0.1:' + str(port)
    ident = 'node-rotation-' + secrets.token_hex(6)
    work, report = BASE / ident, REPORTS / ident
    work.mkdir(mode=0o700)
    report.mkdir(mode=0o700)
    schema = 'node_smoke_' + secrets.token_hex(6)
    pg = os.environ.copy()
    pg.update(PGHOST=dsn.hostname, PGPORT=str(dsn.port or 5432),
              PGUSER=urllib.parse.unquote(dsn.username or ''), PGPASSWORD=urllib.parse.unquote(dsn.password or ''),
              PGDATABASE='agents_cloud_test', PGCONNECT_TIMEOUT='5')
    result = {'id': ident, 'passed': False, 'scope': 'same isolated VM, real server and node-agent processes; no installer or Ready qualification',
              'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'binary_sha256': {name: hashlib.sha256((BIN / name).read_bytes()).hexdigest()
                                for name in ('control-plane', 'vmctl', 'node-agent')}}
    process, service_log, created = None, None, False
    daemon, daemon_log = None, None
    started = time.monotonic()

    def command(*args, check=True):
        completed = subprocess.run(args, capture_output=True, timeout=30)
        if check:
            require(completed.returncode == 0, 'Scoped command failed: ' + Path(args[0]).name)
        return completed.returncode

    def private(name, data):
        path = work / name
        with open(path, 'xb') as stream:
            os.chmod(path, 0o600)
            stream.write(data if isinstance(data, bytes) else data.encode())
        return path

    def sql(statement):
        proc = subprocess.run(['psql', '-X', '-v', 'ON_ERROR_STOP=1', '-c', statement], env=pg,
                              capture_output=True, timeout=15)
        require(proc.returncode == 0, 'Owned test schema operation failed')

    def launch():
        nonlocal process
        process = subprocess.Popen([str(BIN / 'control-plane'), '--config', str(work / 'server.json')],
                                   stdout=service_log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(process.poll() is None, 'Control plane exited during startup')
            try:
                if request('/healthz')[0] == 200:
                    return
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(.1)
        raise RuntimeError('Control plane readiness timeout')

    def stop():
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise RuntimeError('Control plane required forced cleanup')

    try:
        sql('CREATE SCHEMA ' + schema)
        created = True
        query = urllib.parse.parse_qs(dsn.query)
        query['search_path'] = [schema]
        private('database.url', urllib.parse.urlunsplit(dsn._replace(query=urllib.parse.urlencode(query, doseq=True))))
        command(str(BIN / 'vmctl'), 'node-ca-init', '--directory', str(work / 'issuer'))
        command('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(work / 'tls-key.pem'),
                '-out', str(work / 'tls.pem'), '-days', '1', '-subj', '/CN=isolated-node-lab',
                '-addext', 'subjectAltName=IP:127.0.0.1')
        (work / 'tls-key.pem').chmod(0o600)
        cfg = {'listen': '127.0.0.1:' + str(port), 'external_origin': origin,
               'database_url_file': str(work / 'database.url'), 'tls_cert_file': str(work / 'tls.pem'),
               'tls_key_file': str(work / 'tls-key.pem'), 'node_ca_cert_file': str(work / 'issuer/ca.pem'),
               'node_ca_key_file': str(work / 'issuer/ca-key.pem')}
        private('server.json', json.dumps(cfg))
        command(str(BIN / 'vmctl'), 'bootstrap', '--config', str(work / 'server.json'),
                '--token-file', str(work / 'bootstrap.token'))
        context = ssl.create_default_context(cafile=str(work / 'tls.pem'))
        jar = http.cookiejar.CookieJar()
        browser = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar))
        machine = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
        csrf = ''

        def request(path, body=None, admin=False, opener=None):
            headers = {}
            if body is not None:
                headers['Content-Type'] = 'application/json'
                if admin:
                    headers.update(Origin=origin)
                    if csrf:
                        headers['X-CSRF-Token'] = csrf
            req = urllib.request.Request(origin + path, data=None if body is None else json.dumps(body).encode(), headers=headers)
            try:
                response = (opener or browser).open(req, timeout=15)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                data = response.read(65537)
                require(len(data) <= 65536, 'Response bound exceeded')
                return response.status, json.loads(data) if data else {}

        service_log = open(report / 'service.log', 'wb')
        launch()
        first_pid = process.pid
        status, session = request('/v1/bootstrap', {'token': (work / 'bootstrap.token').read_text().strip(),
            'email': 'node-lab@example.test', 'password': secrets.token_urlsafe(24), 'project': 'Node lab'}, admin=True)
        require(status == 200, 'Browser bootstrap failed')
        csrf = session['csrf']
        status, ticket = request('/v1/node-enrollments', {'pool': 'lab', 'key': ident, 'ttl_seconds': 600}, admin=True)
        require(status == 200 and ticket['token_available'], 'Ticket issue failed')
        status, replay = request('/v1/node-enrollments', {'pool': 'lab', 'key': ident, 'ttl_seconds': 600}, admin=True)
        require(status == 200 and replay['id'] == ticket['id'] and not replay['token_available'] and not replay['token'], 'Ticket reissue on replay')
        result['ticket_metadata_replay'] = True
        private('ticket', ticket['token'])
        node_cfg = {'server_url': origin, 'server_ca_file': str(work / 'tls.pem'),
                    'node_ca_file': str(work / 'issuer/ca.pem'), 'ticket_file': str(work / 'ticket'),
                    'state_directory': str(work / 'agent')}
        private('node.json', json.dumps(node_cfg))
        command(str(BIN / 'node-agent'), 'enroll', '--config', str(work / 'node.json'))
        identity = json.loads((work / 'agent/identity.json').read_text())
        import base64
        status, retried = request('/v1/node-enrollments/redeem', {'token': ticket['token'],
            'csr_pem': base64.b64decode(identity['csr_pem']).decode()}, opener=machine)
        require(status == 200 and retried['node_id'] == identity['node_id'] and
                retried['certificate_pem'].encode() == base64.b64decode(identity['certificate_pem']), 'CSR replay identity mismatch')
        result['same_csr_exact_certificate_replay'] = True
        status, _ = request('/v1/nodes/heartbeat', {'sequence': 1, 'capabilities': {}}, opener=machine)
        require(status == 401, 'Unauthenticated heartbeat accepted')
        result['missing_client_certificate_denied'] = True
        command(str(BIN / 'node-agent'), 'heartbeat', '--config', str(work / 'node.json'))
        status, inventory = request('/v1/nodes')
        require(status == 200 and len(inventory['nodes']) == 1 and inventory['nodes'][0]['sequence'] == 1 and
                inventory['nodes'][0]['state'] == 'Validating', 'First inventory mismatch')
        result['first_heartbeat'] = inventory['nodes'][0]
        stop()
        launch()
        result['server_restart'] = {'old_pid': first_pid, 'new_pid': process.pid}
        command(str(BIN / 'node-agent'), 'heartbeat', '--config', str(work / 'node.json'))
        after = json.loads((work / 'agent/identity.json').read_text())
        require(identity['key_pem'] == after['key_pem'] and identity['certificate_pem'] == after['certificate_pem'] and
                after['sequence'] == 2, 'Agent restart changed identity or lost sequence')
        status, inventory = request('/v1/nodes')
        require(status == 200 and inventory['nodes'][0]['sequence'] == 2 and inventory['nodes'][0]['state'] == 'Validating', 'Restart inventory mismatch')
        result['agent_identity_and_sequence_survived_restart'] = True
        command(str(BIN / 'node-agent'), 'rotate', '--config', str(work / 'node.json'))
        rotated = json.loads((work / 'agent/identity.json').read_text())
        require(rotated['key_pem'] != identity['key_pem'] and rotated['certificate_pem'] != identity['certificate_pem'] and
                rotated['node_id'] == identity['node_id'] and rotated['sequence'] == 2 and not rotated.get('pending_rotation'), 'Rotation identity mismatch')
        result['rotation_replaced_key_and_certificate_preserving_node_and_sequence'] = True
        private('old-cert.pem', base64.b64decode(identity['certificate_pem']))
        private('old-key.pem', base64.b64decode(identity['key_pem']))
        old_context = ssl.create_default_context(cafile=str(work / 'tls.pem'))
        old_context.load_cert_chain(str(work / 'old-cert.pem'), str(work / 'old-key.pem'))
        old_client = urllib.request.build_opener(urllib.request.HTTPSHandler(context=old_context))
        require(request('/v1/nodes/heartbeat', {'sequence': 3, 'capabilities': {}}, opener=old_client)[0] == 403, 'Retired identity accepted')
        result['retired_certificate_denied'] = True
        command(str(BIN / 'node-agent'), 'heartbeat', '--config', str(work / 'node.json'))
        identity = rotated
        # Start the daemon while the control plane is down, observe retry, then restore.
        stop()
        daemon_log = open(report / 'agent.log', 'wb')
        daemon = subprocess.Popen([str(BIN / 'node-agent'), 'run', '--config', str(work / 'node.json')],
                                  stdout=daemon_log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(daemon.poll() is None, 'Agent exited instead of retrying outage')
            if b'retrying with bounded backoff' in (report / 'agent.log').read_bytes():
                break
            time.sleep(.1)
        else:
            raise RuntimeError('No outage retry observed')
        launch()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(daemon.poll() is None, 'Agent failed during reconnect')
            status, inventory = request('/v1/nodes')
            if status == 200 and inventory['nodes'][0]['sequence'] >= 5:
                break
            time.sleep(.1)
        else:
            raise RuntimeError('Agent did not reconnect')
        daemon.terminate()
        require(daemon.wait(timeout=10) == 0, 'Daemon did not stop cleanly')
        result['daemon_reconnected_after_outage'] = True
        final_sequence = inventory['nodes'][0]['sequence']
        result['reconnected_sequence'] = final_sequence
        node_id = identity['node_id']
        require(request('/v1/nodes/' + node_id + '/revoke', {}, admin=True)[0] == 204, 'Node revoke failed')
        require(command(str(BIN / 'node-agent'), 'heartbeat', '--config', str(work / 'node.json'), check=False) != 0,
                'Revoked node heartbeat succeeded')
        # Verify exact HTTP denial using the revoked certificate, not merely CLI failure.
        private('node-cert.pem', base64.b64decode(identity['certificate_pem']))
        private('node-key.pem', base64.b64decode(identity['key_pem']))
        node_context = ssl.create_default_context(cafile=str(work / 'tls.pem'))
        node_context.load_cert_chain(str(work / 'node-cert.pem'), str(work / 'node-key.pem'))
        revoked = urllib.request.build_opener(urllib.request.HTTPSHandler(context=node_context))
        status, _ = request('/v1/nodes/heartbeat', {'sequence': final_sequence + 2, 'capabilities': {}}, opener=revoked)
        require(status == 403, 'Revoked certificate was not denied by database policy')
        status, inventory = request('/v1/nodes')
        require(status == 200 and inventory['nodes'][0]['state'] == 'Revoked' and inventory['nodes'][0]['sequence'] == final_sequence, 'Revoked inventory changed')
        result['revoked_heartbeat_http_status'] = 403
        result['revoked_inventory'] = inventory['nodes'][0]
        result['passed'] = True
    except BaseException as error:
        result['error'] = str(error)
        raise
    finally:
        failures = []
        if daemon is not None and daemon.poll() is None:
            daemon.terminate()
            try:
                daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)
                failures.append('Agent required forced cleanup')
        if daemon_log:
            daemon_log.close()
        try:
            stop()
        except BaseException as error:
            failures.append(str(error))
        if service_log:
            service_log.close()
        if created:
            try:
                sql('DROP SCHEMA ' + schema + ' CASCADE')
            except BaseException as error:
                failures.append(str(error))
        try:
            shutil.rmtree(work)
        except BaseException as error:
            failures.append(str(error))
        result['cleanup_verified'] = not failures and not work.exists()
        if failures:
            result.update(passed=False, cleanup_errors=failures)
        result['total_seconds'] = round(time.monotonic() - started, 6)
        (report / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps({'id': ident, 'passed': result['passed'], 'cleanup_verified': result['cleanup_verified']}), flush=True)
        require(not failures, 'Lab cleanup incomplete')


if __name__ == '__main__':
    main()

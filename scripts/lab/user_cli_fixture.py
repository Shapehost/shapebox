"""Disposable, loopback-only real-process user CLI acceptance. Never installs services."""
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import threading
import time
from urllib.parse import urlsplit

HEX32 = re.compile(r'^[0-9a-f]{32}$')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class ReplyLossProxy:
    """Verified TLS in both directions; drops one accepted create response.

    The isolated server expects its configured Origin/Host, so this test-only
    proxy translates those two headers between its loopback port and upstream.
    Authentication and CSRF values are forwarded unchanged and never recorded.
    """
    def __init__(self, origin, work, project):
        parsed = urlsplit(origin)
        require(parsed.scheme == 'https' and parsed.hostname == '127.0.0.1' and parsed.port and not parsed.path and not parsed.query and not parsed.fragment and not parsed.username, 'CLI fixture requires exact loopback TLS origin')
        self.upstream, self.origin = parsed, origin
        self.context = ssl.create_default_context(cafile=str(work / 'tls.pem'))
        self.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_context.load_cert_chain(str(work / 'tls.pem'), str(work / 'tls-key.pem'))
        self.create_path = '/v1/projects/' + project + '/machines'
        self.dropped = False
        self.create_hashes = []
        self.accepted_machine = None
        self.accepted_operation = None
        self.failure = False
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.forward()

            def do_POST(self):
                self.forward()

            def forward(self):
                connection = None
                try:
                    require(re.fullmatch(r'/v1/(?:login|logout|session|projects(?:/[a-f0-9]{32}/(?:machine-templates|machines(?:/[a-f0-9]{32}/(?:start|stop|delete))?|operations/[a-f0-9]{32}))?)', self.path), 'Unexpected CLI fixture route')
                    size = int(self.headers.get('Content-Length', '0'))
                    require(0 <= size <= 8192 and not self.headers.get('Transfer-Encoding'), 'CLI fixture request exceeds bound')
                    body = self.rfile.read(size)
                    require(len(body) == size, 'Incomplete CLI fixture request')
                    headers = {'Host': fixture.upstream.netloc}
                    for name in ('Cookie', 'Content-Type', 'X-CSRF-Token', 'Accept'):
                        if self.headers.get(name):
                            headers[name] = self.headers[name]
                    if self.command == 'POST':
                        require(self.headers.get('Origin') == fixture.local_origin, 'CLI omitted its exact Origin')
                        headers['Origin'] = fixture.origin
                    connection = http.client.HTTPSConnection('127.0.0.1', fixture.upstream.port, context=fixture.context, timeout=15)
                    connection.request(self.command, self.path, body=body if size else None, headers=headers)
                    response = connection.getresponse()
                    data = response.read(2 * 1024 * 1024 + 1)
                    require(len(data) <= 2 * 1024 * 1024, 'CLI fixture response exceeds bound')
                    if self.command == 'POST' and self.path == fixture.create_path:
                        fixture.create_hashes.append(hashlib.sha256(body).hexdigest())
                        if response.status == 202 and not fixture.dropped:
                            machine = json.loads(data)['machine']
                            require(HEX32.fullmatch(machine['id']), 'Invalid accepted create identity')
                            fixture.accepted_machine = machine['id']
                            fixture.accepted_operation = machine.get('current_operation_id') or machine.get('operation_id')
                            require(HEX32.fullmatch(fixture.accepted_operation or ''), 'Invalid accepted create operation')
                            fixture.dropped = True
                            self.close_connection = True
                            self.connection.shutdown(socket.SHUT_RDWR)
                            return
                    self.send_response(response.status)
                    for name, value in response.getheaders():
                        if name.lower() in ('content-type', 'set-cookie'):
                            self.send_header(name, value)
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except Exception:
                    fixture.failure = True
                    self.close_connection = True
                finally:
                    if connection:
                        connection.close()

        class Server(http.server.HTTPServer):
            def get_request(self):
                client, address = self.socket.accept()
                client.settimeout(15)
                try:
                    return fixture.server_context.wrap_socket(client, server_side=True), address
                except Exception:
                    client.close()
                    raise

        self.server = Server(('127.0.0.1', 0), Handler)
        self.local_origin = 'https://127.0.0.1:' + str(self.server.server_port)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .1}, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(20)
        require(not self.thread.is_alive(), 'CLI reply-loss proxy did not close')


def run_user_cli(work, report, origin, password, project, template, other_project, binary, guest_exec, sql):
    work, report, binary = Path(work), Path(report), Path(binary)
    info = work.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid(), 'Unsafe CLI fixture work directory')
    require(all(HEX32.fullmatch(value) for value in (project, template, other_project)), 'Invalid CLI fixture scope')
    admin_state, viewer_state = work / 'cli-admin', work / 'cli-viewer'
    admin_state.mkdir(mode=0o700)
    viewer_state.mkdir(mode=0o700)
    deadline = time.monotonic() + 600
    proxy = ReplyLossProxy(origin, work, project)
    evidence = {'completed': False, 'proxy_closed': False, 'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                'fixture_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                'harness_sha256': hashlib.sha256(Path(__file__).with_name('service_split_smoke.py').read_bytes()).hexdigest(), 'transport': 'verified_loopback_tls_fault_proxy', 'commands': []}

    def cli(action, args=(), viewer=False, secret=None, expect_failure=False, duration=120):
        remaining = deadline - time.monotonic()
        require(remaining > 1, 'CLI fixture exceeded 600-second deadline')
        seconds = min(duration, int(remaining))
        command = [str(binary), 'user', action, '--origin', proxy.local_origin, '--ca-file', str(work / 'tls.pem'),
                   '--state-dir', str(viewer_state if viewer else admin_state), '--timeout', str(seconds) + 's', *args]
        result = subprocess.run(command, input=None if secret is None else (secret + '\n').encode(), capture_output=True, timeout=min(remaining, seconds + 5))
        require(len(result.stdout) <= 2 * 1024 * 1024 and len(result.stderr) <= 8192, 'CLI output exceeds fixture bound')
        # Only command names and exit status enter evidence; never credentials or argv.
        evidence['commands'].append({'command': action, 'viewer': viewer, 'exit_code': result.returncode})
        require((result.returncode != 0) == expect_failure, 'CLI ' + action + ' returned an unexpected exit status')
        if expect_failure:
            return result.stderr.decode(errors='replace')
        if action in ('login', 'logout'):
            return None
        if action == 'watch':
            # vmctl emits consecutive formatted JSON objects. Decode each fully.
            decoder, values, text = json.JSONDecoder(), [], result.stdout.decode()
            while text.strip():
                value, used = decoder.raw_decode(text.lstrip())
                values.append(value)
                text = text.lstrip()[used:]
            require(values and values[-1].get('Status') == 'succeeded', 'CLI watch did not prove operation success')
            return values[-1]
        return json.loads(result.stdout)

    def inventory():
        payload = cli('machines', ['--project', project])
        require(isinstance(payload.get('machines'), list) and len(payload['machines']) <= 1000, 'CLI machine inventory missing or exceeds bound')
        require(all(isinstance(machine, dict) and HEX32.fullmatch(machine.get('id', '')) and machine.get('project_id') == project for machine in payload['machines']), 'CLI inventory escaped project binding')
        return {machine['id']: machine for machine in payload['machines']}

    def wait_machine(machine_id, state):
        while time.monotonic() < deadline:
            machine = inventory().get(machine_id)
            if machine and machine.get('observed_state') == state and (state != 'running' or machine.get('runtime_current')):
                return machine
            time.sleep(1)
        raise RuntimeError('CLI machine observation deadline exceeded')

    def watch(operation):
        require(HEX32.fullmatch(operation), 'Invalid CLI operation binding')
        return cli('watch', ['--project', project, '--operation', operation, '--interval', '1s'], duration=150)

    def mutation(action, target, name):
        return cli(action, ['--project', project, '--template' if action == 'create' else '--machine', target, '--request', name])

    try:
        cli('login', ['--email', 'node-lab@example.test', '--password-stdin'], secret=password)
        session = cli('session')
        require('csrf' not in session and 'cookie' not in session and session.get('user', {}).get('email') == 'node-lab@example.test', 'CLI session output not redacted or incorrectly bound')
        projects = cli('projects')
        require(project in {item['id'] for item in projects['projects']}, 'CLI project membership missing')
        catalog = cli('templates', ['--project', project])
        require(catalog.get('can_manage') and template in {item['id'] for item in catalog['templates']}, 'CLI template discovery missing')
        baseline = set(inventory())
        first_args = ['--project', project, '--template', template, '--request', 'first-create']
        cli('create', first_args, expect_failure=True)
        require(proxy.dropped and not proxy.failure, 'Fixture did not drop an actual accepted create reply')
        first = cli('create', first_args)['machine']
        require(first['id'] == proxy.accepted_machine and (first.get('current_operation_id') or first.get('operation_id')) == proxy.accepted_operation and len(proxy.create_hashes) == 2 and proxy.create_hashes[0] == proxy.create_hashes[1], 'Lost reply retry changed bytes or machine identity')
        replay = cli('create', first_args)['machine']
        require(replay == first and len(proxy.create_hashes) == 2, 'Completed replay retransmitted or changed response')
        second = mutation('create', template, 'second-create')['machine']
        require(HEX32.fullmatch(second['id']) and second['id'] != first['id'], 'Second CLI create has invalid or reused identity')
        for machine in (first, second):
            watch(machine['current_operation_id'])
        first = wait_machine(first['id'], 'running')
        second = wait_machine(second['id'], 'running')
        require(set(inventory()) - baseline == {first['id'], second['id']}, 'CLI replay created unexpected machines')
        marker = os.urandom(16).hex()
        for machine in (first, second):
            guest_exec(machine['current_operation_id'], ['/bin/sh', '-c', 'printf "%s" "$1" > /cli-root-marker; printf "%s" "$1" > /data/cli-data-marker; /bin/busybox sync', 'sh', marker])
        peer_operation = second['current_operation_id']
        peer_boot = guest_exec(peer_operation, ['/bin/busybox', 'cat', '/proc/sys/kernel/random/boot_id'])

        def verify(machine):
            op = machine['current_operation_id']
            require(guest_exec(op, ['/bin/busybox', 'cat', '/cli-root-marker']) == marker and guest_exec(op, ['/bin/busybox', 'cat', '/data/cli-data-marker']) == marker, 'CLI lifecycle lost retained root/data markers')

        stopped = mutation('stop', first['id'], 'first-stop')['stop']
        watch(stopped['operation_id'])
        require(cli('operation', ['--project', project, '--operation', stopped['operation_id']]).get('Status') == 'succeeded', 'CLI operation get did not return completed stop')
        wait_machine(first['id'], 'stopped')
        restarted = mutation('start', first['id'], 'first-restart')['machine']
        watch(restarted['current_operation_id'])
        restarted = wait_machine(first['id'], 'running')
        require(restarted['generation'] == first['generation'] + 1 and restarted['current_operation_id'] != first['current_operation_id'], 'CLI cold restart did not create a new incarnation')
        verify(restarted)
        deleted = mutation('delete', first['id'], 'first-delete')['deletion']
        watch(deleted['operation_id'])
        wait_machine(first['id'], 'deleted')
        peer = wait_machine(second['id'], 'running')
        require(peer['current_operation_id'] == peer_operation and guest_exec(peer_operation, ['/bin/busybox', 'cat', '/proc/sys/kernel/random/boot_id']) == peer_boot, 'Peer runtime changed during other machine lifecycle')
        verify(peer)
        guest_exec(peer_operation, ['/bin/busybox', 'wget', '-T', '3', '-q', '-O', '/dev/null', 'http://example.com'])
        cli('login', ['--email', 'viewer-lab@example.test', '--password-stdin'], viewer=True, secret=password)
        require(not cli('templates', ['--project', project], viewer=True).get('can_manage'), 'Viewer CLI incorrectly enabled management')
        denied = cli('stop', ['--project', project, '--machine', second['id'], '--request', 'viewer-stop'], viewer=True, expect_failure=True)
        require('unauthorized' in denied, 'Viewer CLI denial was not authorization failure')
        denied = cli('machines', ['--project', other_project], viewer=True, expect_failure=True)
        require('unauthorized' in denied, 'Cross-project CLI denial was not authorization failure')
        verify(peer)
        deleted = mutation('delete', second['id'], 'second-delete')['deletion']
        watch(deleted['operation_id'])
        wait_machine(second['id'], 'deleted')
        ids = "'" + first['id'] + "','" + second['id'] + "'"
        sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE project_id='" + project + "' AND machine_id IN (" + ids + ") AND released_at IS NULL) THEN RAISE EXCEPTION 'CLI reservations remain active'; END IF; END $$;")
        cli('logout', viewer=True)
        cli('logout')
        require(not proxy.failure, 'CLI fixture proxy recorded a forwarding failure')
        evidence.update(completed=True, machine_ids=[first['id'], second['id']], lost_accepted_reply_exact_replay=True,
                        request_sha256=proxy.create_hashes[0], accepted_machine_id=proxy.accepted_machine, accepted_operation_id=proxy.accepted_operation, two_running=True, cold_restart_root_data_preserved=True,
                        running_delete_peer_preserved=True, viewer_and_crossproject_denied=True, all_created_deleted=True, reservations_released=True)
    finally:
        proxy.close()
        evidence['proxy_closed'] = True
        path = report / 'user-cli-receipt.json'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(evidence, stream, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
    return evidence

"""Opt-in, disposable-lab browser acceptance bridge; never changes host policy."""
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import stat
import subprocess
import threading
import time
from urllib.parse import urlsplit

HEX32 = re.compile(r'^[0-9a-f]{32}$')
ACTION_ID = re.compile(r'^[0-9a-f]{16,64}$')


def _require(ok, message):
    if not ok:
        raise RuntimeError(message)


def _read_private(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.geteuid(), 'Unsafe browser fixture input')
        data = stream.read(8193)
    _require(len(data) <= 8192, 'Browser fixture input exceeds bound')
    value = json.loads(data)
    _require(isinstance(value, dict), 'Invalid browser fixture input')
    return value


def _write_private(path, value):
    temporary = path.with_name('.browser-' + secrets.token_hex(12))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _route():
    def query(*args):
        completed = subprocess.run(['/usr/sbin/ip', '-j', '-4', *args], capture_output=True, timeout=5, check=True)
        _require(len(completed.stdout) <= 16384, 'Route inventory exceeds bound')
        return json.loads(completed.stdout)
    routes = query('route', 'show', 'default')
    _require(len(routes) == 1 and routes[0].get('gateway') and routes[0].get('dev'), 'Ambiguous lab default route')
    gateway = ipaddress.IPv4Address(routes[0]['gateway'])
    selected = query('route', 'get', str(gateway))
    _require(len(selected) == 1 and selected[0].get('dev') == routes[0]['dev'], 'Lab route identity changed')
    source = ipaddress.IPv4Address(selected[0].get('prefsrc', selected[0].get('src', '')))
    _require(not source.is_loopback and not source.is_unspecified and not source.is_multicast and not gateway.is_unspecified and not gateway.is_multicast, 'Invalid lab relay addresses')
    return str(source), str(gateway)


class _Relay:
    def __init__(self, source, gateway, target, *, idle_seconds=30, max_bytes=64*1024*1024, lifetime_seconds=300):
        _require(type(idle_seconds) is int and 0 < idle_seconds <= 90 and type(max_bytes) is int and 0 < max_bytes <= 256*1024*1024 and type(lifetime_seconds) is int and idle_seconds <= lifetime_seconds <= 1200, 'Invalid browser relay bounds')
        self.idle_seconds, self.max_bytes, self.lifetime_seconds = idle_seconds, max_bytes, lifetime_seconds
        self.gateway, self.target = gateway, target
        self.stop = threading.Event()
        self.guard = threading.Lock()
        self.clients = set()
        self.threads = []
        self.slots = threading.BoundedSemaphore(8)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind((source, 0))
        self.listener.listen(8)
        self.listener.settimeout(.25)
        self.port = self.listener.getsockname()[1]
        self.acceptor = threading.Thread(target=self._accept, daemon=True)
        self.acceptor.start()

    def _accept(self):
        while not self.stop.is_set():
            try:
                client, peer = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if peer[0] != self.gateway or not self.slots.acquire(blocking=False):
                client.close()
                continue
            thread = threading.Thread(target=self._forward, args=(client,), daemon=True)
            with self.guard:
                self.clients.add(client)
                self.threads = [item for item in self.threads if item.is_alive()]
                self.threads.append(thread)
            thread.start()

    def _forward(self, client):
        upstream = None
        try:
            upstream = socket.create_connection(self.target, timeout=5)
            with self.guard:
                self.clients.add(upstream)
            client.settimeout(5)
            upstream.settimeout(5)
            deadline, idle = time.monotonic() + self.lifetime_seconds, time.monotonic() + self.idle_seconds
            transferred = 0
            while not self.stop.is_set() and time.monotonic() < min(deadline, idle):
                ready, _, _ = select.select([client, upstream], [], [], .25)
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    transferred += len(data)
                    if transferred > self.max_bytes:
                        return
                    (upstream if source is client else client).sendall(data)
                    idle = time.monotonic() + self.idle_seconds
        except OSError:
            pass
        finally:
            with self.guard:
                for stream in (client, upstream):
                    if stream is not None:
                        self.clients.discard(stream)
                        stream.close()
            self.slots.release()

    def close(self):
        self.stop.set()
        self.listener.close()
        self.acceptor.join(2)
        with self.guard:
            for stream in tuple(self.clients):
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                stream.close()
            threads = list(self.threads)
        for thread in threads:
            thread.join(6)
        with self.guard:
            _require(not self.acceptor.is_alive() and not any(thread.is_alive() for thread in threads) and not self.clients, 'Browser relay cleanup incomplete')


def hold_browser_session(work, report, origin, password, project_id, template_id, request, guest_exec, sql):
    work, report = Path(work), Path(report)
    info = work.lstat()
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, 'Unsafe browser work directory')
    _require(HEX32.fullmatch(project_id) and HEX32.fullmatch(template_id), 'Invalid browser project binding')
    parsed = urlsplit(origin)
    _require(parsed.scheme == 'https' and parsed.hostname in ('127.0.0.1', 'localhost') and parsed.port and not parsed.username and not parsed.password and parsed.path in ('', '/') and not parsed.query and not parsed.fragment, 'Browser relay requires loopback TLS origin')
    endpoint = '/v1/projects/' + project_id + '/machines'
    def inventory():
        code, payload = request(endpoint)
        _require(code == 200 and isinstance(payload.get('machines'), list) and len(payload['machines']) <= 1000, 'Scoped browser inventory unavailable')
        result = {}
        for machine in payload['machines']:
            _require(isinstance(machine, dict) and HEX32.fullmatch(machine.get('id', '')) and machine.get('project_id') == project_id, 'Invalid scoped browser machine')
            result[machine['id']] = machine
        return result
    baseline = set(inventory())
    source, gateway = _route()
    relay = _Relay(source, gateway, ('127.0.0.1', parsed.port))
    connection = work / 'browser-connection.json'
    actions, markers, events = {}, {}, []
    evidence = {'completed': False, 'relay_closed': False, 'events': events}
    try:
        _write_private(connection, {'origin': origin, 'relay_ip': source, 'relay_port': relay.port, 'email': 'node-lab@example.test', 'password': password, 'project_id': project_id, 'template_id': template_id})
        deadline = time.monotonic() + 20 * 60
        while time.monotonic() < deadline:
            action = _read_private(work / 'browser-action.json')
            if action is not None:
                _require(set(action) == {'id', 'type', 'machine_id'} and isinstance(action['id'], str) and ACTION_ID.fullmatch(action['id']) and action['type'] in ('mark', 'check') and isinstance(action['machine_id'], str) and HEX32.fullmatch(action['machine_id']), 'Invalid browser action')
                action_id, machine_id = action['id'], action['machine_id']
                if action_id in actions:
                    _require(actions[action_id][0] == action, 'Browser action identity reused')
                else:
                    _require(len(actions) < 256, 'Browser action retention exceeded')
                    machine = inventory().get(machine_id)
                    _require(machine and machine_id not in baseline and machine.get('observed_state') == 'running' and machine.get('runtime_current') is True and machine.get('desired_state') == 'running' and HEX32.fullmatch(machine.get('current_operation_id', '')), 'Browser action requires a new running project machine')
                    operation = machine['current_operation_id']
                    generation = machine.get('generation')
                    _require(type(generation) is int and generation >= 1, 'Invalid browser incarnation generation')
                    result = {'id': action_id, 'type': action['type'], 'machine_id': machine_id, 'operation_id': operation, 'generation': generation, 'ok': True}
                    if action['type'] == 'mark':
                        _require(machine_id not in markers, 'Browser machine already marked')
                        marker = secrets.token_hex(24)
                        guest_exec(operation, ['/bin/sh', '-c', 'set -eu; printf "%s" "$1" > /data/browser-marker; /bin/busybox sync', 'sh', marker])
                        markers[machine_id] = (operation, generation, marker)
                    else:
                        _require(machine_id in markers, 'Browser marker missing')
                        original, original_generation, marker = markers[machine_id]
                        _require(guest_exec(operation, ['/bin/busybox', 'cat', '/data/browser-marker']) == marker, 'Browser retained marker mismatch')
                        _require((original == operation and generation == original_generation) or (original != operation and generation > original_generation), 'Browser incarnation identity regressed')
                        result['incarnation_changed'] = original != operation
                    actions[action_id] = (action, result)
                    events.append(result)
                _write_private(work / 'browser-action-result.json', actions[action_id][1])
            done = _read_private(work / 'browser-done.json')
            if done is not None:
                _require(set(done) == {'done'} and done['done'] is True, 'Invalid browser completion request')
                current = inventory()
                created = {key: value for key, value in current.items() if key not in baseline}
                _require(len(markers) >= 2 and any(event.get('incarnation_changed') for event in events), 'Browser persistence acceptance incomplete')
                _require(set(markers).issubset(created) and all(value.get('observed_state') == 'deleted' and value.get('desired_state') == 'deleted' for value in created.values()), 'Browser machines remain undeleted')
                ids = ','.join("'" + key + "'" for key in created)
                sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE project_id='" + project_id + "' AND machine_id IN (" + ids + ") AND released_at IS NULL) THEN RAISE EXCEPTION 'browser reservations remain active'; END IF; END $$;")
                evidence.update(completed=True, machine_ids=sorted(created), marked_machines=len(markers), retained_marker_after_restart=True, reservations_released=True)
                break
            time.sleep(.25)
        _require(evidence['completed'], 'Browser acceptance deadline exceeded')
    finally:
        try:
            relay.close()
            evidence['relay_closed'] = True
        finally:
            connection.unlink(missing_ok=True)
            _write_private(report / 'browser-runtime.json', evidence)
    return evidence

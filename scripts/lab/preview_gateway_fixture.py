"""Owned local-domain browser acceptance; parent networking remains untouched."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import time
from urllib.parse import urlsplit
from browser_machine_fixture import _Relay, _route, _read_private, _write_private, _require, HEX32

DASHBOARD = 'console.control.test'
INITIAL = frozenset(('http_guest_marker', 'peer_http_isolation', 'ws_echo_renewal',
    'revoke_ws_closure', 'anonymous_denied', 'viewer_denied', 'foreign_project_denied',
    'cookie_origin_isolation', 'credentials_stripped', 'guest_cookie_filter',
    'foreign_ws_origin_denied', 'bootstrap_single_use', 'bootstrap_wrong_origin',
    'service_worker_denied', 'desktop', 'mobile', 'idempotent_prepare',
    'project_teardown', 'console_clean', 'active_ws_before_stop'))
COLD = frozenset(('old_route_denied', 'old_ws_closed', 'current_http_ws',
    'peer_preserved', 'mobile', 'console_clean'))


class HostsGuard:
    """Replace only exact owned bytes and retain recovery data if another writer intervenes."""
    def __init__(self, work, ident, hosts_path=None):
        if hosts_path is None:
            _require(os.geteuid() == 0 and socket.gethostname() == 'agents-cloud-m0-01', 'Wrong hosts fixture target')
        _require(re.fullmatch(r'service-split-[0-9a-f]{12}', ident) is not None, 'Invalid hosts owner')
        self.path = Path(hosts_path) if hosts_path is not None else Path('/etc/hosts')
        self.work = Path(work)
        self.ident = ident
        self.original = self.expected = None
        self.identity = None
        self.restored = False
        self.evidence = {'scope': 'isolated_vm_exact_hosts_mapping', 'restored': False}

    def _open(self):
        fd = os.open(self.path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1 and not info.st_mode & 0o022 and info.st_size <= 65536, 'Unsafe hosts fixture file')
            identity = (info.st_dev, info.st_ino)
            _require(self.identity is None or self.identity == identity, 'Hosts file identity changed')
            _require((self.path.lstat().st_dev, self.path.lstat().st_ino) == identity, 'Hosts path changed')
            self.identity = identity
            return os.fdopen(fd, 'r+b')
        except BaseException:
            os.close(fd)
            raise

    def _write(self, stream, value):
        stream.seek(0); stream.write(value); stream.truncate(); stream.flush(); os.fsync(stream.fileno())
        _require((self.path.lstat().st_dev, self.path.lstat().st_ino) == self.identity, 'Hosts path changed during write')

    def install(self):
        _require(self.original is None, 'Hosts fixture already initialized')
        with self._open() as stream:
            original = stream.read(65537)
            _require(len(original) <= 65536, 'Hosts input exceeds bound')
            for line in original.decode('utf-8').splitlines():
                _require(DASHBOARD not in line.split('#', 1)[0].lower().split()[1:], 'Existing lab domain must not be adopted')
            suffix = ('\n# ' + self.ident + ' preview acceptance\n127.0.0.1 ' + DASHBOARD + '\n').encode()
            _require(len(original) + len(suffix) <= 65536, 'Hosts mapping exceeds bound')
            self.original, self.expected = original, original + suffix
            backup = self.work / 'preview-hosts-original'
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as saved:
                saved.write(original); saved.flush(); os.fsync(saved.fileno())
            self._write(stream, self.expected)
        self.evidence.update(original_sha256=hashlib.sha256(original).hexdigest(), installed_sha256=hashlib.sha256(self.expected).hexdigest())

    def close(self):
        if self.original is not None:
            with self._open() as stream:
                current = stream.read(65537)
                _require(current in (self.original, self.expected), 'Hosts drift: retain recovery data without overwriting another writer')
                if current != self.original:
                    self._write(stream, self.original)
        self.restored = True
        self.evidence['restored'] = True


def validate_receipt(value, binding, required):
    _require(isinstance(value, dict) and set(value) == set(binding) | {'checks', 'route_id', 'preview_host'} and all(value.get(k) == v for k, v in binding.items()), 'Invalid preview browser binding')
    _require(isinstance(value['checks'], dict) and set(value['checks']) == required and all(v is True for v in value['checks'].values()), 'Incomplete preview browser observations')
    _require(isinstance(value['route_id'], str) and HEX32.fullmatch(value['route_id']) and isinstance(value['preview_host'], str) and re.fullmatch(r'[0-9a-f]{32}\.preview\.test', value['preview_host']), 'Invalid preview route receipt')


def run(*, work, vmctl, origin, password, project_id, machines, execute, sql,
        progress, parent_deadline, preview_base_origin):
    work = Path(work)
    info = work.lstat()
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, 'Unsafe preview browser workspace')
    dashboard, preview = urlsplit(origin), urlsplit(preview_base_origin)
    _require(dashboard.scheme == preview.scheme == 'https' and dashboard.hostname == DASHBOARD and preview.hostname == 'preview.test' and dashboard.port and preview.port and dashboard.port != preview.port and not any((dashboard.username, preview.username, dashboard.path, preview.path, dashboard.query, preview.query, dashboard.fragment, preview.fragment)), 'Unexpected local preview origins')
    _require(len(machines) == 2 and HEX32.fullmatch(project_id) and all(HEX32.fullmatch(m['id']) for m in machines), 'Invalid owned preview machines')
    viewer, foreign = secrets.token_hex(16), secrets.token_hex(16)
    sql("INSERT INTO auth_users(id,email,password_hash) SELECT '" + viewer + "','preview-browser-viewer@example.test',password_hash FROM auth_users WHERE email='node-lab@example.test'; INSERT INTO project_memberships(project_id,user_id,role) VALUES('" + project_id + "','" + viewer + "','viewer'); INSERT INTO projects(id,name) VALUES('" + foreign + "','Preview browser foreign project'); INSERT INTO project_memberships(project_id,user_id,role) SELECT '" + foreign + "',id,'owner' FROM auth_users WHERE email='node-lab@example.test'")
    progress.update(completed=False, scope='local_https_browser_preview', public_dns_verified=False)

    def start(machine):
        marker, unit = 'preview-web-' + secrets.token_hex(10), 'ac-preview-' + secrets.token_hex(8)
        script = 'set -eu; [ "$(systemctl show "$1" -p LoadState --value)" = not-found ]; systemd-run --quiet --collect --unit="$1" --property=RuntimeMaxSec=2400 --property=KillMode=control-group --property=MemoryMax=64M --property=TasksMax=32 --property=NoNewPrivileges=yes /usr/local/bin/preview-http-fixture --marker "$2"; for n in $(seq 1 10); do if response=$(/usr/bin/busybox wget -T 1 -q -O - http://127.0.0.1:8080/); then [ "$response" = "$2" ]; exit 0; fi; sleep 1; done; exit 1'
        execute(['/bin/sh', '-c', script, 'sh', unit, marker], machine_id=machine['id'], timeout=30000)
        return marker

    first_marker, peer_marker = start(machines[0]), start(machines[1])
    source, gateway = _route()
    relays = []
    def cleanup():
        failures = []
        for relay in relays:
            try: relay.close()
            except BaseException as error: failures.append(error)
        progress['relays_closed'] = not failures
        if failures: raise RuntimeError('Preview relay cleanup incomplete') from failures[0]
    try:
        for port in (dashboard.port, preview.port):
            relays.append(_Relay(source, gateway, ('127.0.0.1', port), idle_seconds=90, max_bytes=128*1024*1024, lifetime_seconds=1200))
    except BaseException:
        cleanup()
        raise

    def hold(machine, phase, marker):
        binding = dict(project_id=project_id, machine_id=machine['id'], generation=machine['generation'], phase=phase, receipt_id=secrets.token_hex(16))
        required = INITIAL if phase == 'initial' else COLD
        connection, done = work / 'preview-browser-connection.json', work / ('preview-browser-' + phase + '-done.json')
        _require(not connection.exists() and not done.exists(), 'Preview browser files already exist')
        progress.update(stage='awaiting_browser_' + phase, relays_closed=False, credentials_removed=False)
        try:
            _write_private(connection, dict(binding, origin=origin, preview_base_origin=preview_base_origin, password=password, email='node-lab@example.test', viewer_email='preview-browser-viewer@example.test', other_project_id=foreign, peer_machine_id=machines[1]['id'], marker=marker, peer_marker=peer_marker, relay_ip=source, dashboard_relay_port=relays[0].port, preview_relay_port=relays[1].port, required_checks=sorted(required), completion_file=str(done), previous_route=progress.get('initial')))
            deadline = min(parent_deadline - 125, time.monotonic() + (700 if phase == 'initial' else 300))
            while time.monotonic() < deadline:
                receipt = _read_private(done)
                if receipt is not None:
                    validate_receipt(receipt, binding, required)
                    progress[phase] = receipt
                    break
                time.sleep(.25)
            else:
                raise RuntimeError('Preview browser acceptance deadline')
            for mid, expected in ((machine['id'], marker), (machines[1]['id'], peer_marker)):
                observed = execute(['/usr/bin/busybox', 'wget', '-T', '2', '-q', '-O', '-', 'http://127.0.0.1:8080/'], machine_id=mid)
                _require(observed == expected + '\n', 'Preview browser marker differs from owned guest')
            progress[phase + '_guest_markers_verified'] = True
        finally:
            connection.unlink(missing_ok=True); done.unlink(missing_ok=True)
            progress['credentials_removed'] = not connection.exists() and not done.exists()

    try:
        hold(machines[0], 'initial', first_marker)
    except BaseException:
        cleanup()
        raise

    def after_restart(machine):
        _require(machine['id'] == machines[0]['id'] and machine['generation'] == machines[0]['generation'] + 1, 'Preview cold identity differs')
        hold(machine, 'cold_restart', start(machine))
        progress.update(completed=True, stage='complete')
    after_restart.cleanup = cleanup
    return after_restart

"""Bounded interactive terminal acceptance hold; no browser result is inferred."""
import os
from pathlib import Path
import stat
import secrets
import time
from urllib.parse import urlsplit
from browser_machine_fixture import _Relay, _route, _read_private, _write_private, _require, HEX32

CHECKS = frozenset(('typing', 'unicode', 'resize', 'ctrl_c', 'reconnect', 'logout',
                    'desktop', 'mobile', 'escape_handling', 'viewer_denied',
                    'project_teardown', 'close_shell', 'console_clean',
                    'natural_exit', 'expired_reconnect'))


def hold(*, work, origin, password, project_id, machine_id, progress, parent_deadline, sql):
    work = Path(work)
    info = work.lstat()
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and
             stat.S_IMODE(info.st_mode) == 0o700, 'Unsafe terminal browser work directory')
    _require(HEX32.fullmatch(project_id) and HEX32.fullmatch(machine_id), 'Invalid terminal browser binding')
    parsed = urlsplit(origin)
    _require(parsed.scheme == 'https' and parsed.hostname in ('127.0.0.1', 'localhost') and
             parsed.port and not parsed.username and not parsed.password and parsed.path in ('', '/') and
             not parsed.query and not parsed.fragment, 'Terminal browser requires loopback TLS origin')
    connection, done = work/'browser-connection.json', work/'terminal-browser-done.json'
    _require(not connection.exists() and not done.exists(), 'Browser hold files already exist')
    viewer, other_project = secrets.token_hex(16), secrets.token_hex(16)
    viewer_email = 'terminal-browser-viewer@example.test'
    sql("INSERT INTO auth_users(id,email,password_hash) SELECT '"+viewer+"','"+viewer_email+"',password_hash FROM auth_users WHERE email='node-lab@example.test'; INSERT INTO project_memberships(project_id,user_id,role) VALUES('"+project_id+"','"+viewer+"','viewer'); INSERT INTO projects(id,name) VALUES('"+other_project+"','Terminal teardown project'); INSERT INTO project_memberships(project_id,user_id,role) SELECT '"+other_project+"',id,'owner' FROM auth_users WHERE email='node-lab@example.test'")
    source, gateway = _route()
    relay = _Relay(source, gateway, ('127.0.0.1', parsed.port))
    progress.update(completed=False, stage='awaiting_browser', relay_closed=False,
                    credentials_removed=False, browser_cold_restart_verified=False,
                    browser_process_crash_verified=False)
    try:
        _write_private(connection, dict(origin=origin, relay_ip=source, relay_port=relay.port,
                       email='node-lab@example.test', password=password, project_id=project_id,
                       machine_id=machine_id, viewer_email=viewer_email, other_project_id=other_project, required_checks=sorted(CHECKS)))
        deadline = min(parent_deadline, time.monotonic()+15*60)
        while time.monotonic() < deadline:
            receipt = _read_private(done)
            if receipt is not None:
                _require(set(receipt)=={'project_id','machine_id','checks'} and
                         receipt['project_id']==project_id and receipt['machine_id']==machine_id and
                         isinstance(receipt['checks'],dict) and set(receipt['checks'])==CHECKS and
                         all(value is True for value in receipt['checks'].values()),
                         'Invalid or incomplete terminal browser receipt')
                progress.update(completed=True, stage='browser_assertions_complete', checks=receipt['checks'])
                return
            time.sleep(.25)
        raise RuntimeError('Terminal browser hold timed out')
    finally:
        # Remove credentials even if relay shutdown fails; the caller continues
        # its existing service/runtime cleanup on any raised error.
        try:
            relay.close()
            progress['relay_closed']=True
        finally:
            connection.unlink(missing_ok=True)
            done.unlink(missing_ok=True)
            progress['credentials_removed']=not connection.exists() and not done.exists()

"""Bounded public terminal relay acceptance. No terminal bytes or tokens persist."""
import json
from pathlib import Path
import selectors
import subprocess
import time


def run(*, work, origin, ca_file, password, project_id, machine_id, progress, parent_deadline, sql):
    client = Path('/opt/agents-cloud-lab/service-split-bin/terminal-relay-client')
    if not client.is_file():
        raise RuntimeError('Terminal relay lab client is absent')
    import secrets
    viewer=secrets.token_hex(16)
    sql("INSERT INTO auth_users(id,email,password_hash) SELECT '"+viewer+"','terminal-viewer@example.test',password_hash FROM auth_users WHERE email='node-lab@example.test'; INSERT INTO project_memberships(project_id,user_id,role) VALUES('"+project_id+"','"+viewer+"','viewer')")
    progress.update(scope='authenticated_terminal_websocket', completed=False, stage='starting',
                    browser_ui_verified=False, process_crash_verified=False)
    proc = subprocess.Popen([str(client)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, bufsize=1)
    # Every process is bounded internally. The caller's existing finally owns VM
    # service cleanup; this child retains credentials only in memory.
    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait(timeout=3)
    def result(seconds):
        timeout = min(seconds, parent_deadline-time.monotonic())
        if timeout <= 0:
            raise RuntimeError('Terminal relay fixture deadline exhausted')
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            if not selector.select(timeout):
                progress['error']='phase_timeout'
                raise RuntimeError('Terminal relay fixture phase timeout')
            line = proc.stdout.readline(4097)
        if len(line)>4096:
            raise RuntimeError('Terminal relay metadata exceeds bound')
        if not line.strip():
            progress['error']='client_exit_without_metadata'
            raise RuntimeError('Terminal relay client exited without metadata')
        value=json.loads(line)
        allowed={'stage','completed','same_shell','sequence_retry_once','resize','ticket_replay_denied','lease_redacted','old_incarnation_denied','other_login_denied','viewer_denied','wrong_path_denied','error'}
        stages={'configuration','login','create','negative_ownership','attach','shell_setup','sequence_resize','reconnect','ticket_replay','close','awaiting_restart','cold_incarnation','before_restart','after_restart'}
        if not isinstance(value,dict) or set(value)-allowed or value.get('stage') not in stages:
            raise RuntimeError('Terminal relay fixture metadata invalid')
        if value.get('completed') is not True:
            if value.get('error') != 'assertion_failed':
                raise RuntimeError('Terminal relay fixture error metadata invalid')
            progress.update(stage=value['stage'],error='assertion_failed')
            raise RuntimeError('Terminal relay fixture assertion failed at '+value['stage'])
        return value
    try:
        proc.stdin.write(json.dumps(dict(Origin=origin,CA=str(ca_file),Password=password,
                                        Project=project_id,Machine=machine_id))+'\n')
        proc.stdin.flush()
        progress['initial']=result(120)
        progress['stage']='awaiting_cold_restart'
    except BaseException:
        stop(); raise
    def after_restart(_machine):
        try:
            proc.stdin.write('restart-complete\n');proc.stdin.flush()
            progress['cold_restart']=result(30)
            proc.stdin.close()
            if proc.wait(timeout=5)!=0:
                raise RuntimeError('Terminal relay client failed')
            progress.update(completed=True,stage='complete')
        finally:
            stop()
    # The harness registers this callback for failures before cold restart.
    after_restart.cleanup=stop
    return after_restart

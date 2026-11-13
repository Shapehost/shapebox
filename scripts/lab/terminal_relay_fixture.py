"""Bounded public terminal relay acceptance. No terminal bytes or tokens persist."""
import json
from pathlib import Path
import selectors
import subprocess
import time


LEGACY_FIELDS = {'stage','completed','same_shell','sequence_retry_once','resize','ticket_replay_denied','lease_redacted','old_incarnation_denied','other_login_denied','viewer_denied','wrong_path_denied','error'}
LEGACY_STAGES = {'configuration','login','create','negative_ownership','attach','shell_setup','sequence_resize','reconnect','ticket_replay','close','awaiting_restart','cold_incarnation','before_restart','after_restart'}
CRASH_FIELDS = {'outcome','same_epoch','exact_replay_once','no_replacement','marker_exactly_once'}
CRASH_STAGES = {'mutation_sent_unacknowledged','gateway_recovery','gateway_create','gateway_setup','gateway_send','gateway_wait_restart','gateway_reconnect','gateway_exact_replay','gateway_marker','gateway_wait_cold','gateway_cold_incarnation'}


def _validate_metadata(value, gateway_crash=False):
    allowed = LEGACY_FIELDS | (CRASH_FIELDS if gateway_crash else set())
    stages = LEGACY_STAGES | (CRASH_STAGES if gateway_crash else set())
    if not isinstance(value, dict) or set(value)-allowed or value.get('stage') not in stages:
        raise RuntimeError('Terminal relay fixture metadata invalid')
    if value.get('completed') is not True:
        if value.get('completed') is not False or value.get('error') != 'assertion_failed':
            raise RuntimeError('Terminal relay fixture error metadata invalid')
        return value
    if gateway_crash:
        stage = value['stage']
        if stage == 'mutation_sent_unacknowledged':
            if set(value) != {'stage', 'completed'}:
                raise RuntimeError('Terminal relay mutation-stage metadata invalid')
        elif stage == 'gateway_recovery':
            fields = {'stage','completed','outcome','same_epoch','same_shell','exact_replay_once','no_replacement','marker_exactly_once'}
            if set(value) != fields or value['outcome'] not in ('exactly_once','unknown') or any(value[k] is not True for k in ('same_epoch','exact_replay_once','no_replacement')):
                raise RuntimeError('Terminal relay recovery metadata invalid')
            confirmed = value['outcome'] == 'exactly_once'
            if value['same_shell'] is not confirmed or value['marker_exactly_once'] is not confirmed:
                raise RuntimeError('Terminal relay recovery evidence is inconsistent')
        elif stage == 'after_restart':
            if set(value) != {'stage','completed','old_incarnation_denied'} or value['old_incarnation_denied'] is not True:
                raise RuntimeError('Terminal relay cold-restart metadata invalid')
        else:
            raise RuntimeError('Unexpected successful terminal relay phase')
    return value



def _validate_gateway_restart(value):
    flags = {'old_process_killed','replacement_ready','same_config','node_process_preserved','helper_process_preserved','guest_boots_preserved','peer_data_preserved'}
    if not isinstance(value, dict) or set(value) != flags | {'old_pid','new_pid','old_exit_code'}:
        raise RuntimeError('Gateway restart metadata invalid')
    if any(value[k] is not True for k in flags) or value['old_exit_code'] != -9:
        raise RuntimeError('Gateway crash boundary was not verified')
    if any(type(value[k]) is not int or value[k] <= 0 for k in ('old_pid','new_pid')) or value['old_pid'] == value['new_pid']:
        raise RuntimeError('Gateway process identity invalid')
    return dict(value)


def _wait_gateway_attachment(parent_deadline):
    # The old gateway is gone and cannot release its attachment. A fixed wait
    # exceeds its maximum 60s lease, while the guest uses a 600s idle timeout.
    start = time.monotonic()
    if parent_deadline - start <= 65:
        raise RuntimeError('Insufficient time for gateway attachment expiry')
    end = start + 65
    while time.monotonic() < end:
        remaining = min(end, parent_deadline) - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('Gateway attachment expiry wait exhausted')
        time.sleep(min(.25, remaining))
    return time.monotonic() - start

def run(*, work, origin, ca_file, password, project_id, machine_id, progress, parent_deadline, sql,
        gateway_crash=False, restart_gateway=None):
    if gateway_crash and not callable(restart_gateway):
        raise RuntimeError('Gateway crash requires an owned restart callback')
    client = Path('/opt/agents-cloud-lab/service-split-bin/terminal-relay-client')
    if not client.is_file():
        raise RuntimeError('Terminal relay lab client is absent')
    import secrets
    viewer=secrets.token_hex(16)
    sql("INSERT INTO auth_users(id,email,password_hash) SELECT '"+viewer+"','terminal-viewer@example.test',password_hash FROM auth_users WHERE email='node-lab@example.test'; INSERT INTO project_memberships(project_id,user_id,role) VALUES('"+project_id+"','"+viewer+"','viewer')")
    progress.update(scope='authenticated_terminal_websocket', completed=False, stage='starting',
                    browser_ui_verified=False, process_crash_verified=False)
    if gateway_crash:
        progress['scope']='authenticated_terminal_owned_gateway_crash'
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
        value = _validate_metadata(value, gateway_crash)
        if value.get('completed') is not True:
            if value.get('error') != 'assertion_failed':
                raise RuntimeError('Terminal relay fixture error metadata invalid')
            progress.update(stage=value['stage'],error='assertion_failed')
            raise RuntimeError('Terminal relay fixture assertion failed at '+value['stage'])
        return value
    try:
        proc.stdin.write(json.dumps(dict(Origin=origin,CA=str(ca_file),Password=password,
                                        Project=project_id,Machine=machine_id,**({'GatewayCrash':True} if gateway_crash else {})))+'\n')
        proc.stdin.flush()
        first = result(120)
        if gateway_crash:
            if first['stage'] != 'mutation_sent_unacknowledged':
                raise RuntimeError('Gateway crash began at an unexpected phase')
            progress['mutation_sent_unacknowledged'] = first
            progress['stage'] = 'restarting_owned_gateway'
            if parent_deadline-time.monotonic() <= 65:
                raise RuntimeError('Insufficient time for owned gateway recovery')
            progress['gateway_restart'] = _validate_gateway_restart(restart_gateway())
            progress['stage'] = 'awaiting_old_attachment_expiry'
            progress['attachment_expiry_wait_seconds'] = _wait_gateway_attachment(parent_deadline)
            progress['stage'] = 'awaiting_gateway_recovery'
            proc.stdin.write('gateway-restarted\n'); proc.stdin.flush()
            recovered = result(120)
            if recovered['stage'] != 'gateway_recovery':
                raise RuntimeError('Gateway recovery ended at an unexpected phase')
            progress['gateway_recovery'] = recovered
            progress['process_crash_verified'] = True
        else:
            progress['initial'] = first
        progress['stage']='awaiting_cold_restart'
    except BaseException:
        stop(); raise
    def after_restart(_machine):
        try:
            proc.stdin.write('restart-complete\n');proc.stdin.flush()
            progress['cold_restart']=result(30)
            if gateway_crash and progress['cold_restart']['stage'] != 'after_restart':
                raise RuntimeError('Unexpected gateway cold-restart phase')
            proc.stdin.close()
            if proc.wait(timeout=5)!=0:
                raise RuntimeError('Terminal relay client failed')
            progress.update(completed=True,stage='complete')
        finally:
            stop()
    # The harness registers this callback for failures before cold restart.
    after_restart.cleanup=stop
    return after_restart

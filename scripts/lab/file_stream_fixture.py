"""Real authenticated file-stream acceptance in caller-owned microVMs.

Only bounded metadata and digests enter progress. The caller owns the image,
services, schema, cold restart and final deletion/preservation checks.
"""
import hashlib
import json
import os
import stat
import ssl
import urllib.request
import urllib.error
from pathlib import Path
import secrets
import signal
import subprocess
import time


def check(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    sha = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(65536), b''):
            sha.update(block)
    return sha.hexdigest()


def records(stdout):
    check(len(stdout) <= 65536, 'Transfer metadata output exceeds bound')
    values = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    def metadata(value):
        if isinstance(value, dict):
            check('data' not in value, 'Transfer stdout contains payload field')
            for child in value.values():
                metadata(child)
        elif isinstance(value, list):
            for child in value:
                metadata(child)
    for value in values:
        metadata(value)
    return values


def run(*, work, vmctl, origin, ca_file, admin_state_dir, project_id, machines,
        request, execute, sql, password, progress, parent_deadline, faults=False, retention=False, replay=False, integrity=False, retention_node_pid=None, retention_node_sha256=None):
    check(len(machines) == 2, 'Two running guests required')
    machine, peer = machines
    mid, peer_id = machine['id'], peer['id']
    private = Path(work) / 'file-stream-private'
    private.mkdir(mode=0o700)
    progress.update(stage='upload', completed=False, cold_restart_verified=False,
                    scope='authenticated_cli_file_stream', files=[])
    # Each CLI profile owns an exclusive state lock for its entire operation.
    # A separate authenticated profile lets the control client run concurrently.
    transfer_state = private/'user-state'
    check(transfer_state != Path(admin_state_dir), 'Transfer and control profiles must differ')
    login = subprocess.run([str(vmctl),'user','login','--origin',origin,'--ca-file',str(ca_file),
                            '--state-dir',str(transfer_state),'--email','node-lab@example.test',
                            '--password-stdin'], input=(password+'\n').encode(),capture_output=True,timeout=20)
    check(login.returncode==0, 'Transfer CLI login failed')
    progress['separate_transfer_control_sessions'] = True
    transfer_request = profile_request(transfer_state, origin, ca_file)
    common = [str(vmctl), 'user']
    flags = ['--origin', origin, '--ca-file', str(ca_file), '--state-dir', str(transfer_state),
             '--project', project_id, '--machine', mid, '--timeout', '240s']
    def cli(action, *args, success=True, during=None):
        remaining = min(241, int(parent_deadline-time.monotonic()))
        check(remaining > 1, 'Transfer fixture deadline exceeded')
        proc = subprocess.Popen([*common, action, *flags, *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            if during is not None:
                # A full 64 MiB paced stream remains active while the separate
                # guest execution path serves a small command.
                time.sleep(2)
                check(proc.poll() is None, 'Transfer ended before concurrency observation')
                during(proc)
            stdout, stderr = proc.communicate(timeout=remaining)
        except BaseException:
            proc.terminate()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.communicate(timeout=10)
            raise
        values = records(stdout)
        progress['last_cli'] = {'action':action, 'exit_code':proc.returncode,
                                'phase':values[-1].get('phase') if values else None}
        check((proc.returncode == 0) == success, 'Unexpected transfer CLI result: '+action)
        check(not success or values, 'Missing transfer completion metadata')
        return values[-1] if values else None
    big = private/'source.bin'
    block = bytes(range(256))*256
    with big.open('xb') as stream:
        for _ in range(1024):
            stream.write(block)
    big.chmod(0o600)
    expected = digest(big)
    name = 'stream-'+secrets.token_hex(8)+'.bin'
    retry = secrets.token_hex(16)
    def concurrent_exec(proc):
        check(execute(['/bin/cat','/proc/sys/kernel/random/boot_id'], machine_id=peer_id).strip(), 'Concurrent peer execution failed')
        progress['peer_exec_during_upload'] = True
        check(proc.poll() is None, 'Transfer ended before same-machine concurrency observation')
        check(execute(['/bin/cat','/proc/sys/kernel/random/boot_id']).strip(), 'Same-machine execution blocked by transfer')
        progress['same_machine_exec_during_upload'] = True
    started = time.monotonic()
    uploaded = cli('file-upload', '--input', big, '--name', name, '--request', retry, during=concurrent_exec)
    check(uploaded.get('phase') == 'committed' and uploaded['receipt']['state'] == 'committed', 'Upload not committed')
    check(uploaded['descriptor']['size'] == 64<<20 and uploaded['descriptor']['content_sha256'] == expected, 'Upload descriptor mismatch')
    progress.update(upload_id=uploaded['id'], upload_seconds=time.monotonic()-started,
                    bytes=64<<20, sha256=expected, stage='download')
    check(execute(['/usr/bin/sha256sum','/data/workspace/'+name]).split()[0] == expected, 'Guest bytes differ independently')
    commit_replay = cli('file-upload','--input',big,'--name',name,'--request',retry)
    check(commit_replay['id'] == uploaded['id'] and commit_replay['receipt'] == uploaded['receipt'], 'Commit replay changed receipt')
    progress['exact_commit_replay'] = True
    progress['authorization'] = {}
    verify_roles(work=work,origin=origin,ca_file=ca_file,sql=sql,password=password,project_id=project_id,machine_id=mid,transfer_id=uploaded['id'],progress=progress['authorization'])
    target = private/'download.bin'
    downloaded = cli('file-download','--output',target,'--name',name,'--request',secrets.token_hex(16))
    check(downloaded.get('phase') == 'released' and digest(target) == expected, 'Download hash or release failed')
    check(target.stat().st_mode & 0o777 == 0o600, 'Download is not private')
    cli('file-download','--output',target,'--name',name,'--request',secrets.token_hex(16),success=False)
    check(digest(target) == expected, 'Existing download was overwritten')
    wrong = '/v1/projects/'+project_id+'/machines/'+peer_id+'/file-transfers/'+uploaded['id']
    check(transfer_request(wrong)[0] in (403,404), 'Cross-machine transfer lookup succeeded')
    progress.update(download_verified=True, existing_output_preserved=True, cross_machine_denied=True)
    partial_name = 'partial-'+secrets.token_hex(8)
    def interrupt_upload(proc):
        size_text = execute(['/bin/sh','-c', 'set -eu; for d in /data/.agents-cloud-file-stream/*; do if test -f "$d/payload" && grep -F -- "$1" "$d/intent.json" >/dev/null; then stat -c %s "$d/payload"; fi; done', 'sh', '"name":"'+partial_name+'"']).strip()
        sizes = [int(value) for value in size_text.splitlines() if value]
        check(len(sizes)==1 and 0<sizes[0]<(64<<20), 'No owned partial upload observed')
        progress['partial_upload_bytes_before_cancel'] = sizes[0]
        proc.send_signal(signal.SIGINT)
    partial = cli('file-upload','--input',big,'--name',partial_name,'--request',secrets.token_hex(16),success=False,during=interrupt_upload)
    check(partial and partial.get('id'), 'Interrupted upload lost its admitted identity')
    released_partial = cli('file-cancel','--transfer-id',partial['id'])
    check(released_partial['phase']=='released' and released_partial['receipt']['state']=='released', 'Partial upload retained an unresolved hold')
    check(execute(['/bin/sh','-c','test ! -e "$1" && printf absent','sh','/data/workspace/'+partial_name]).strip()=='absent', 'Interrupted upload published a destination')
    progress['partial_upload_cancel_and_release'] = True
    zero = private/'empty'; zero.write_bytes(b''); zero.chmod(0o600)
    zero_name = 'empty-'+secrets.token_hex(8)
    empty_put = cli('file-upload','--input',zero,'--name',zero_name,'--request',secrets.token_hex(16))
    empty_target = private/'empty-download'
    empty_get = cli('file-download','--output',empty_target,'--name',zero_name,'--request',secrets.token_hex(16))
    check(empty_put['phase']=='committed' and empty_get['phase']=='released' and empty_target.stat().st_size==0, 'Zero-length transfer failed')
    progress['zero_length_verified'] = True
    prefix = '/v1/projects/'+project_id+'/machines/'+mid+'/file-transfers'
    cancelled_name = 'cancel-'+secrets.token_hex(8)
    code, admitted = transfer_request(prefix, {'key':secrets.token_hex(32),'action':'put','name':cancelled_name,'size':1,'content_sha256':hashlib.sha256(b'x').hexdigest(),'max_bytes':0})
    check(code in (200,201,202), 'Cancel fixture admission failed')
    cancelled_id = admitted['transfer']['id']
    code, prepared = transfer_request(prefix+'/'+cancelled_id+'/prepare', {})
    check(code==200 and prepared['phase']=='allocated', 'Cancel fixture was not prepared')
    cancelled = cli('file-cancel','--transfer-id',cancelled_id)
    check(cancelled['phase']=='released' and cancelled['receipt']['state']=='released', 'Prepared transfer release not confirmed')
    check(execute(['/bin/sh','-c','test ! -e "$1" && printf absent','sh','/data/workspace/'+cancelled_name]).strip()=='absent', 'Canceled upload published a destination')
    progress.update(prepared_cancel_verified=True, cancel_id=cancelled_id, stage='awaiting_cold_restart')
    if faults:
        from file_stream_fault_fixture import run as run_faults
        progress['faults'] = {}
        run_faults(work=work,vmctl=vmctl,fault_client=Path(vmctl).parent/'file-stream-fault-client',origin=origin,ca_file=ca_file,project_id=project_id,machine_id=mid,password=password,execute=execute,sql=sql,request=request,progress=progress['faults'],parent_deadline=parent_deadline)
    if retention:
        from file_stream_retention_fixture import run as run_retention
        progress['retention'] = {}
        run_retention(work=work,vmctl=vmctl,observer=(Path(vmctl).parent/'file-stream-retention-observer').resolve(strict=True),origin=origin,ca_file=ca_file,project_id=project_id,machine_id=mid,password=password,execute=execute,sql=sql,request=request,progress=progress['retention'],parent_deadline=parent_deadline,source_name=name,node_pid=retention_node_pid,expected_node_sha256=retention_node_sha256)
    if replay:
        from file_stream_replay_fixture import run as run_replay
        progress['replay'] = {}
        run_replay(work=work,vmctl=vmctl,helper=Path(vmctl).parent/'file-stream-replay-client',origin=origin,ca_file=ca_file,project_id=project_id,machine_id=mid,password=password,execute=execute,sql=sql,request=request,progress=progress['replay'],parent_deadline=parent_deadline)
    if integrity:
        from file_stream_integrity_fixture import run as run_integrity
        progress['integrity'] = {}
        run_integrity(work=work,vmctl=vmctl,helper=Path(vmctl).parent/'file-stream-integrity-client',origin=origin,ca_file=ca_file,project_id=project_id,machine_id=mid,password=password,execute=execute,sql=sql,request=request,progress=progress['integrity'],parent_deadline=parent_deadline)
    code, stale = transfer_request(prefix, {'key':secrets.token_hex(32),'action':'get','name':name,'size':0,'content_sha256':'','max_bytes':64<<20})
    check(code==202 and stale['transfer']['phase']=='pending_discovery' and stale['transfer']['discovery']['machine_generation']==machine['generation'], 'Old-generation admission not established')
    stale_id = stale['transfer']['id']
    def verify_cold(second):
        check(second['generation']>machine['generation'], 'Machine generation did not advance')
        check(transfer_request(prefix+'/'+stale_id)[0]==200, 'Original issuer cannot inspect old admission')
        code, _ = transfer_request(prefix+'/'+stale_id+'/prepare', {})
        check(code==409, 'Old-generation admission received fresh preparation authority')
        canceled_stale = cli('file-cancel','--transfer-id',stale_id)
        check(canceled_stale['phase']=='canceled' and not canceled_stale.get('command'), 'Undispatched stale admission not canceled')
        output = private/'cold-download.bin'
        current = cli('file-download','--output',output,'--name',name,'--request',secrets.token_hex(16))
        check(current['phase']=='released' and digest(output)==expected, 'Cold restart file persistence failed')
        progress.update(cold_restart_verified=True, old_generation_prepare_denied=True,
                        completed=True, stage='complete')
    return verify_cold


def profile_request(directory, origin, ca_file):
    """Use the exact CLI issuer session; never expose its private credentials."""
    fd = os.open(Path(directory)/'session.json', os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and info.st_uid==os.geteuid() and info.st_size<=16384, 'Unsafe transfer session state')
        with os.fdopen(fd, 'r', closefd=False) as stream:
            session = json.load(stream)
    finally:
        os.close(fd)
    check(session.get('origin')==origin and session.get('cookie') and session.get('csrf'), 'Transfer session binding differs')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    browser = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_file))))
    def call(path, body=None):
        check(path.startswith('/v1/projects/'), 'Unexpected transfer request path')
        headers = {'Cookie':'__Host-agents-cloud='+session['cookie']}
        if body is not None:
            headers.update({'Origin':origin,'Content-Type':'application/json','X-CSRF-Token':session['csrf']})
        req = urllib.request.Request(origin+path, headers=headers, data=None if body is None else json.dumps(body).encode())
        try:
            response = browser.open(req,timeout=35)
        except urllib.error.HTTPError as error:
            response = error
        except Exception:
            raise RuntimeError('Transfer profile request failed') from None
        with response:
            raw=response.read(65537)
            check(len(raw)<=65536,'Transfer response exceeded bound')
            return response.status,json.loads(raw) if raw else {}
    return call

def verify_roles(*, work, origin, ca_file, sql, password, project_id, machine_id,
                 transfer_id, progress):
    """Exercise real fresh sessions against only the caller's disposable schema.

    Authentication remains in memory. Copying the existing fixture password hash
    avoids putting password material into SQL, progress, files or error output.
    """
    import http.cookiejar
    import re
    import ssl
    import urllib.error
    import urllib.request

    check(all(re.fullmatch(r'[0-9a-f]{32}', value)
              for value in (project_id, machine_id, transfer_id)),
          'Role fixture identifiers invalid')
    viewer, outsider, foreign_project = (secrets.token_hex(16) for _ in range(3))
    viewer_email = 'stream-viewer-' + viewer + '@example.test'
    outsider_email = 'stream-outsider-' + outsider + '@example.test'
    sql("INSERT INTO auth_users(id,email,password_hash) SELECT '" + viewer + "','" + viewer_email + "',password_hash FROM auth_users WHERE email='node-lab@example.test'; "
        "INSERT INTO auth_users(id,email,password_hash) SELECT '" + outsider + "','" + outsider_email + "',password_hash FROM auth_users WHERE email='node-lab@example.test'; "
        "INSERT INTO project_memberships(project_id,user_id,role) VALUES('" + project_id + "','" + viewer + "','viewer'); "
        "INSERT INTO projects(id,name) VALUES('" + foreign_project + "','Stream foreign project'); "
        "INSERT INTO project_memberships(project_id,user_id,role) VALUES('" + foreign_project + "','" + outsider + "','owner')")

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    sessions = []

    def identity(email):
        browser = urllib.request.build_opener(
            NoRedirect(), urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_file))),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        csrf = ''

        def call(path, body=None):
            headers = {}
            if body is not None:
                headers = {'Content-Type': 'application/json', 'Origin': origin}
                if csrf:
                    headers['X-CSRF-Token'] = csrf
            req = urllib.request.Request(origin + path, headers=headers,
                data=None if body is None else json.dumps(body).encode())
            try:
                response = browser.open(req, timeout=15)
            except urllib.error.HTTPError as error:
                response = error
            except Exception:
                raise RuntimeError('Role fixture request transport failed') from None
            with response:
                raw = response.read(65537)
                check(len(raw) <= 65536, 'Role fixture response exceeds bound')
                try:
                    value = json.loads(raw) if raw else {}
                except (ValueError, UnicodeError):
                    raise RuntimeError('Role fixture response invalid') from None
                return response.status, value
        code, session = call('/v1/login', {'email': email, 'password': password})
        check(code == 200 and isinstance(session.get('csrf'), str) and session['csrf'],
              'Role fixture login failed')
        csrf = session['csrf']
        sessions.append(call)
        return call

    path = '/v1/projects/' + project_id + '/machines/' + machine_id + '/file-transfers'
    read = {'key': secrets.token_hex(32), 'action': 'get', 'name': 'role-denied',
            'size': 0, 'content_sha256': '', 'max_bytes': 1}
    write = {'key': secrets.token_hex(32), 'action': 'put', 'name': 'role-denied',
             'size': 0, 'content_sha256': hashlib.sha256(b'').hexdigest(), 'max_bytes': 0}
    try:
        viewer_call, outsider_call = identity(viewer_email), identity(outsider_email)
        for label, call in [('viewer', viewer_call), ('outsider', outsider_call)]:
            check(call(path, read)[0] == 403, label + ' stream download admission accepted')
            check(call(path, write)[0] == 403, label + ' stream upload admission accepted')
            check(call(path + '/' + transfer_id)[0] == 403,
                  label + ' private transfer metadata disclosed')
            check(call(path + '/' + transfer_id + '/tickets', {})[0] == 403,
                  label + ' stream ticket accepted')
        # Existing, owned foreign project: denial is not merely a nonexistent ID.
        foreign_path = '/v1/projects/' + foreign_project + '/machines/' + machine_id + '/file-transfers'
        check(outsider_call(foreign_path + '/' + transfer_id)[0] in (403, 404),
              'Foreign-project route disclosed transfer')
        check(outsider_call(foreign_path, write)[0] in (403, 404),
              'Foreign-project route admitted original machine')
        progress.update(viewer_download_denied=True, viewer_upload_denied=True,
                        outsider_denied=True, foreign_project_route_denied=True,
                        private_transfer_metadata_denied=True, unauthorized_tickets_denied=True)
    finally:
        cleanup_ok = True
        for call in sessions:
            try:
                cleanup_ok = call('/v1/logout', {})[0] == 204 and cleanup_ok
            except Exception:
                cleanup_ok = False
        check(cleanup_ok, 'Role fixture session logout failed')

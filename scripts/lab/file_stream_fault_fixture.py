"""Owned live transfer faults; metadata-only evidence, no product fault hooks."""
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import secrets
import stat
import subprocess
import time
from urllib.parse import urlsplit, parse_qs, unquote
from file_stream_fixture import check, records, profile_request

ID = re.compile(r'^[a-f0-9]{32}$')

def private_read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        s = os.fstat(stream.fileno())
        check(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1, 'Unsafe private fault input')
        data = stream.read(16385)
    check(len(data) <= 16384, 'Private fault input exceeds bound')
    return data

def database_reader(work):
    u = urlsplit(private_read(Path(work)/'database.url').decode().strip())
    schema = parse_qs(u.query).get('search_path', [''])[0]
    check(u.hostname == '127.0.0.1' and u.path == '/agents_cloud_test' and re.fullmatch(r'node_smoke_[a-f0-9]{12}', schema), 'Fault database identity differs')
    env = dict(os.environ, PGHOST='127.0.0.1', PGPORT=str(u.port or 5432), PGDATABASE='agents_cloud_test', PGUSER=unquote(u.username or ''), PGPASSWORD=unquote(u.password or ''), PGOPTIONS='-c search_path='+schema)
    def read(identifier):
        check(ID.fullmatch(identifier), 'Invalid owned transfer ID')
        query = "SELECT json_build_object('body',body,'session',auth_session_id,'project',project_id,'machine',machine_id,'attachment_active',COALESCE(attachment_expires_at>clock_timestamp(),false))::text FROM file_transfers WHERE id='"+identifier+"'"
        p = subprocess.run(['psql','-XAt','-v','ON_ERROR_STOP=1','-c',query], env=env, capture_output=True, timeout=10)
        check(p.returncode == 0 and len(p.stdout) <= 32768, 'Fault metadata lookup failed')
        lines = p.stdout.splitlines()
        check(len(lines) == 1, 'Owned transfer metadata missing')
        return json.loads(lines[0])
    return read

def terminal(record, identifier, phase):
    check(record.get('id') == identifier and record.get('phase') == phase and record.get('receipt', {}).get('state') == phase, 'Exact terminal transfer missing')
    c, r = record['command'], record['receipt']
    check(c['transfer_id'] == identifier and r['transfer_id'] == identifier, 'Terminal transfer identity differs')
    d = record.get('descriptor')
    if d:
        check(d['transfer_id'] == identifier and r['command_sha256'] == d['command_sha256'], 'Terminal descriptor differs')
        canonical={k:d[k] for k in ('version','transfer_id','command_sha256','size','content_sha256')}
        digest=hashlib.sha256(json.dumps(canonical,separators=(',',':')).encode()).hexdigest()
        check(r.get('descriptor_sha256')==digest,'Terminal receipt descriptor hash differs')
    else:
        check(phase == 'released' and not r.get('descriptor_sha256'), 'Unverified release has descriptor hash')
    return r

def run(*, work, vmctl, fault_client, origin, ca_file, project_id, machine_id,
        password, execute, sql, request, progress, parent_deadline):
    check(ID.fullmatch(project_id) and ID.fullmatch(machine_id), 'Invalid fault owner')
    read = database_reader(work)
    private = Path(work)/'file-stream-fault-private'
    private.mkdir(mode=0o700)
    source = private/'source.bin'
    block = bytes(range(256))*256
    with source.open('xb') as f:
        for _ in range(1024): f.write(block)
    source.chmod(0o600)
    small = private/'commit-source.bin'
    small.write_bytes(block*2)
    small.chmod(0o600)
    expected = hashlib.sha256(block*2).hexdigest()
    progress.update(completed=False, stage='revocation')
    def profile(label):
        directory = private/label
        p = subprocess.run([str(vmctl),'user','login','--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(directory),'--email','node-lab@example.test','--password-stdin'],input=(password+'\n').encode(),capture_output=True,timeout=20)
        check(p.returncode == 0, 'Fault profile login failed')
        return directory
    def flags(directory):
        return ['--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(directory),'--project',project_id,'--machine',machine_id]
    def reap(p):
        if p.poll() is None:
            p.terminate()
            try: p.communicate(timeout=5)
            except subprocess.TimeoutExpired: p.kill();p.communicate(timeout=5)
    def line(p, deadline):
        data=bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout, selectors.EVENT_READ)
            while len(data)<=32768:
                check(selector.select(max(0,deadline-time.monotonic())), 'Fault client metadata deadline')
                byte=os.read(p.stdout.fileno(),1)
                check(byte,'Fault client metadata ended')
                if byte==b'\n':break
                data.extend(byte)
        check(data and len(data)<=32768,'Invalid fault metadata')
        return json.loads(data)
    def owned(identifier):
        row = read(identifier)
        check(row['project']==project_id and row['machine']==machine_id, 'Foreign transfer metadata')
        return row
    def wait_terminal(identifier, phase, seconds=60):
        deadline=min(parent_deadline,time.monotonic()+seconds)
        while time.monotonic()<deadline:
            row=owned(identifier)
            if row['body']['phase']==phase:
                terminal(row['body'],identifier,phase)
                return row['body']
            time.sleep(.25)
        raise RuntimeError('Exact terminal receipt deadline')
    revoke_profile=profile('revoked-user')
    name='revoked-'+secrets.token_hex(8)
    p=subprocess.Popen([str(vmctl),'user','file-upload',*flags(revoke_profile),'--input',str(source),'--name',name,'--request',secrets.token_hex(16),'--timeout','240s'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    try:
        admitted=line(p,min(parent_deadline,time.monotonic()+30));identifier=admitted['id'];check(ID.fullmatch(identifier),'Invalid transfer ID')
        deadline=min(parent_deadline,time.monotonic()+20)
        observed=0
        while time.monotonic()<deadline:
            check(p.poll() is None,'Upload ended before revocation boundary')
            value=execute(['/bin/sh','-c','test ! -f "$1" || stat -c %s "$1"','sh','/data/.agents-cloud-file-stream/'+identifier+'/payload']).strip()
            if value: observed=int(value)
            if 0<observed<64*1024*1024:break
            time.sleep(.2)
        check(0<observed<64*1024*1024,'No exact partial payload')
        row=owned(identifier)
        check(row['body']['phase']=='allocated' and not row['body'].get('receipt'),'Revocation missed active unverified boundary')
        session=row['session'];check(re.fullmatch(r'[A-Za-z0-9_-]{1,128}',session),'Invalid session identity')
        # Mutate only the session referenced by this exact owned transfer.
        started=time.monotonic()
        sql("UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id='"+session+"' AND id=(SELECT auth_session_id FROM file_transfers WHERE id='"+identifier+"' AND project_id='"+project_id+"' AND machine_id='"+machine_id+"')")
        p.communicate(timeout=min(15,max(1,parent_deadline-time.monotonic())))
        check(p.returncode!=0,'Revoked upload reported success')
        revoked_request=profile_request(revoke_profile,origin,ca_file)
        code,_=revoked_request('/v1/projects/'+project_id+'/machines/'+machine_id+'/file-transfers/'+identifier)
        check(code==401,'Revoked session remained authorized')
        elapsed=time.monotonic()-started
        released=wait_terminal(identifier,'released')
        check(not released.get('descriptor'),'Partial revocation falsely verified stage')
        absent=execute(['/bin/sh','-c','test ! -e "$1" && test ! -e "$2" && printf absent','sh','/data/workspace/'+name,'/data/.agents-cloud-file-stream/'+identifier+'/payload']).strip()
        check(absent=='absent','Revoked payload/destination remains')
        check(request('/v1/session')[0]==200,'Original control session changed')
        progress['revocation']={'transfer_id':identifier,'partial_bytes':observed,'failed_after_seconds':elapsed,'revoked_session_denied':True,'system_release_verified':True,'guest_payload_absent':True,'control_session_preserved':True}
    finally:reap(p)
    progress['stage']='lost_commit_reply'
    directory=profile('lost-reply-user');name='lost-reply-'+secrets.token_hex(8);key=secrets.token_hex(16)
    p=subprocess.Popen([str(fault_client),*flags(directory),'--request',key,'--input',str(small),'--name',name],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    try:
        deadline=min(parent_deadline,time.monotonic()+240)
        identifier=None
        while True:
            message=line(p,deadline)
            if message.get('stage')=='admitted':identifier=message['transfer']['id']
            if message.get('stage')=='commit_sent':
                check(identifier and message.get('transfer_id')==identifier,'Lost-reply transfer binding differs')
                break
        committed=wait_terminal(identifier,'committed')
        check(committed['command']==message['command'] and committed['descriptor']==message['descriptor'],'Commit-sent identity differs')
        closed_output,_=p.communicate(input=b'close\n',timeout=10)
        check(p.returncode==0,'Lost-reply client did not close cleanly')
        closed=records(closed_output)
        check(len(closed)==1 and closed[0].get('stage')=='closed_without_reply' and closed[0].get('transfer_id')==identifier,'Lost-reply close proof differs')
    finally:reap(p)
    replay=subprocess.run([str(vmctl),'user','file-upload',*flags(directory),'--request',key,'--input',str(small),'--name',name],capture_output=True,timeout=30)
    check(replay.returncode==0,'Lost commit reply replay failed')
    values=records(replay.stdout);check(values,'Missing replay metadata');same=values[-1]
    terminal(same,identifier,'committed')
    check(same['receipt']==committed['receipt'] and same['command']==committed['command'] and same['descriptor']==committed['descriptor'],'Replay changed immutable completion')
    actual=execute(['/usr/bin/sha256sum','/data/workspace/'+name]).split()
    check(actual and actual[0]==expected,'Lost-reply guest hash differs')
    check(request('/v1/session')[0]==200,'Control session changed')
    progress['lost_commit_reply']={'transfer_id':identifier,'exact_receipt_replayed':True,'guest_hash_verified':True,'reply_not_read':True}
    progress.update(completed=True,stage='complete')

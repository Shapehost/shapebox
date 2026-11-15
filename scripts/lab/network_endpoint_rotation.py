"""Completed-run endpoint rotation v2. No SSH or automatic rollback.

Existing zero-sequence transition v1 remains unchanged. The caller supplies
protected, pinned artifacts and performs independent controller authorization.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import time

from network_endpoint_transition import (Host, STATE, UNIT, TRANSITIONS, check, digest,
    read_file, read_credential, json_bytes, write_new, atomic, sync_directory,
    ensure_root_directory, preflight_root_directory, protected_package_path, make_unit)
from checkpoint_network_terminal import terminal_client

FIELDS = ('lock_device','lock_inode','version','run_id','payload_bytes','max_sequence',
          'sequence','payload_sha256','response_sha256','committed_at','mac')


def strict(raw):
    def unique(rows):
        out = {}
        for k,v in rows:
            check(k not in out); out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=unique)


def authenticated_journal(raw, credential):
    check(0 < len(raw) <= 4096)
    value = strict(raw); check(type(value) is dict and set(value) == set(FIELDS))
    for key in ('lock_device','lock_inode','version','payload_bytes','max_sequence','sequence'):
        check(type(value[key]) is int)
    check(value['version'] == 1 and value['payload_bytes'] == 32768 and value['max_sequence'] == 200000)
    check(0 <= value['sequence'] <= 200000 and re.fullmatch('[0-9a-f]{32}',value['run_id']) is not None)
    check(value['lock_device'] > 0 and value['lock_inode'] > 0)
    check(re.fullmatch(b'[0-9a-f]{64}\n?', credential) is not None)
    canonical = {key:value[key] for key in FIELDS}; canonical['mac'] = ''
    message = b'agents-cloud-lab-network-journal-v1\n'+json.dumps(canonical,separators=(',',':'),ensure_ascii=False).encode()
    expected = hmac.new(bytes.fromhex(credential.decode().strip()),message,hashlib.sha256).hexdigest()
    check(type(value['mac']) is str and hmac.compare_digest(expected,value['mac']))
    if value['sequence'] == 0:
        check(value['payload_sha256'] == value['response_sha256'] == '' and value['committed_at'] == '0001-01-01T00:00:00Z')
    else:
        check(all(re.fullmatch('[0-9a-f]{64}',value[k]) is not None for k in ('payload_sha256','response_sha256')))
        check(re.fullmatch(r'20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z',value['committed_at']) is not None)
    return value


def validate_plan(p):
    check(p['version'] == 2 and p['scope'] == 'completed_network_run_rotation')
    for k in ('old_run_id','new_run_id','machine_id'):
        check(type(p[k]) is str and re.fullmatch('[0-9a-f]{32}',p[k]) is not None)
    check(p['old_run_id'] != p['new_run_id'])
    for k in ('binary_sha256','old_unit_sha256','new_unit_sha256','old_credential_sha256','new_credential_sha256','report_sha256','acceptance_sha256','terminal_sha256'):
        check(re.fullmatch('[0-9a-f]{64}',p[k]) is not None)
    # Rotation keeps the exact already deployed endpoint executable. An upgrade
    # is a separate operation with its own binary validation.
    check(p['binary_path'] == '/usr/local/lib/ac-net-fixture/releases/'+p['binary_sha256']+'/lab-network-endpoint')
    check(p['old_credential_path'] == '/etc/agents-cloud-network-witness/runs/'+p['old_run_id']+'/credential')
    check(p['credential_path'] == '/etc/agents-cloud-network-witness/runs/'+p['new_run_id']+'/credential')
    return p


def validate_evidence(p, report_raw, acceptance_raw, terminal_raw):
    check(digest(report_raw) == p['report_sha256'] and digest(acceptance_raw) == p['acceptance_sha256'] and digest(terminal_raw) == p['terminal_sha256'])
    acceptance = strict(acceptance_raw); terminal = strict(terminal_raw)
    check(terminal == terminal_client(report_raw, acceptance) and terminal['run_id'] == p['old_run_id'])
    if 'terminal_client_sha256' in acceptance:
        check(acceptance['terminal_client_sha256'] == digest(terminal_raw))
    return terminal


class RotationHost(Host):
    def state_for(self, path, credential):
        path = Path(path); info = path.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == self.uid and info.st_gid == self.gid and stat.S_IMODE(info.st_mode) == 0o700)
        names=[]
        with os.scandir(path) as entries:
            for entry in entries:
                names.append(entry.name); check(len(names)<=2)
        check(sorted(names) == ['owner.lock','state.json'])
        raw = read_file(path/'state.json',4096,self.uid)
        value = authenticated_journal(raw,credential)
        lock = (path/'owner.lock').lstat(); journal = (path/'state.json').lstat()
        check(stat.S_ISREG(lock.st_mode) and lock.st_uid == self.uid and lock.st_gid == self.gid and lock.st_nlink == 1 and stat.S_IMODE(lock.st_mode) == 0o600)
        check(journal.st_gid == self.gid and stat.S_IMODE(journal.st_mode) == 0o600)
        check((value['lock_device'],value['lock_inode']) == (lock.st_dev,lock.st_ino))
        return dict(run_id=value['run_id'],sequence=value['sequence'],journal_sha256=digest(raw),
                    directory_device=info.st_dev,directory_inode=info.st_ino,lock_device=lock.st_dev,lock_inode=lock.st_ino,
                    journal_device=journal.st_dev,journal_inode=journal.st_ino)

    def inspect_rotation(self,p,terminal):
        validate_plan(p)
        check(not os.path.lexists(self.path(UNIT+'.pending')))
        check(read_file(self.path('/etc/machine-id'),128,0).decode().strip() == p['machine_id'])
        check(digest(read_file(self.path(UNIT),16384,0)) == p['old_unit_sha256'])
        check(digest(read_file(self.path(p['binary_path']),64<<20,0)) == p['binary_sha256'])
        credential = read_credential(self.path(p['old_credential_path']),self.uid)
        check(digest(credential) == p['old_credential_sha256'])
        runtime = self.runtime()
        check(runtime['active'] and runtime['binary_path'] == p['binary_path'] and runtime['binary_sha256'] == p['binary_sha256'])
        state = self.state_for(self.path(STATE),credential)
        check(state['run_id'] == p['old_run_id'] == terminal['run_id'] and state['sequence'] >= terminal['last_acknowledged_sequence'] > 0)
        return dict(version=2,plan_sha256=digest(json_bytes(p)),runtime=runtime,state=state)

    def rotate(self,directory,p,baseline):
        # No retries: the unique intent directory is created before any service
        # operation. Any interruption requires explicit operator reconciliation.
        directory = Path(directory); protected_package_path(directory,0); validate_plan(p)
        def pinned(name,key,limit):
            data = read_file(directory/name,limit,0); check(digest(data) == p[key]); return data
        report = pinned('lab-result.json','report_sha256',32<<20)
        acceptance = pinned('acceptance.json','acceptance_sha256',1<<20)
        terminal_raw = pinned('terminal-client.json','terminal_sha256',65536)
        terminal = validate_evidence(p,report,acceptance,terminal_raw)
        key = pinned('credential','new_credential_sha256',65)
        check(re.fullmatch(b'[0-9a-f]{64}\n?',key) is not None)
        check(p['new_credential_sha256'] != p['old_credential_sha256'])
        old_unit = read_file(self.path(UNIT),16384,0)
        new_unit = make_unit(old_unit,p['new_run_id'],p['binary_path'],p['credential_path'])
        check(digest(new_unit) == p['new_unit_sha256'])
        check(self.inspect_rotation(p,terminal) == baseline)
        destination = self.path(p['credential_path']); check(not os.path.lexists(destination))
        preflight_root_directory(destination.parent,0o750)
        preflight_root_directory(self.path(TRANSITIONS),0o700)
        transition = self.path(TRANSITIONS)/('rotation-'+p['new_run_id'])
        ensure_root_directory(transition.parent,0o700)
        transition.mkdir(mode=0o700); sync_directory(transition.parent)
        check(transition.stat().st_dev == self.path(STATE).stat().st_dev)
        for name,data in [('plan.json',json_bytes(p)),('baseline.json',json_bytes(baseline)),('old.service',old_unit),('lab-result.json',report),('acceptance.json',acceptance),('terminal-client.json',terminal_raw)]:
            write_new(transition/name,data)
        self.phase(transition,dict(phase='prepared'))
        self.control('stop'); runtime=self.runtime(); check(not runtime['active'] and runtime['pid'] == 0)
        old_key=read_credential(self.path(p['old_credential_path']),self.uid)
        check(digest(old_key) == p['old_credential_sha256'])
        check(self.state_for(self.path(STATE),old_key) == baseline['state'])
        self.phase(transition,dict(phase='stopped'))
        os.rename(self.path(STATE),transition/'old-state'); sync_directory(self.path(STATE).parent); sync_directory(transition)
        self.phase(transition,dict(phase='archived'))
        ensure_root_directory(destination.parent,0o750); os.chown(destination.parent,0,self.gid)
        write_new(destination,key); os.chown(destination,self.uid,self.gid)
        fd=os.open(destination,os.O_RDONLY|os.O_NOFOLLOW); os.fsync(fd); os.close(fd); sync_directory(destination.parent)
        self.path(STATE).mkdir(mode=0o700); os.chown(self.path(STATE),self.uid,self.gid); sync_directory(self.path(STATE)); sync_directory(self.path(STATE).parent)
        atomic(self.path(UNIT),new_unit,0o644); self.phase(transition,dict(phase='configured'))
        self.control('daemon-reload'); self.control('start')
        # Observe bounded Type=simple startup without issuing another start.
        deadline=time.monotonic()+20
        while True:
            try:
                runtime=self.runtime(); state=self.state_for(self.path(STATE),key)
                check(runtime['active'] and runtime['binary_path'] == p['binary_path'] and runtime['binary_sha256'] == p['binary_sha256'])
                check(state['run_id'] == p['new_run_id'] and state['sequence'] == 0)
                break
            except (RuntimeError,FileNotFoundError):
                if time.monotonic()>=deadline:raise
                time.sleep(.2)
        check(self.state_for(transition/'old-state',old_key) == baseline['state'])
        check(digest(read_file(self.path(UNIT),16384,0)) == p['new_unit_sha256'])
        self.phase(transition,dict(phase='active',runtime=runtime,state=state))
        return transition


def main():
    import argparse
    import fcntl
    import sys
    from network_endpoint_transition import executing_driver_matches
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('inspect','apply'))
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--plan-sha256',required=True)
    parser.add_argument('--baseline',type=Path,required=True)
    args=parser.parse_args()
    check(os.geteuid()==0 and sys.platform=='linux')
    protected_package_path(args.package,0)
    raw=read_file(args.package/'plan.json',65536,0); check(digest(raw)==args.plan_sha256)
    p=validate_plan(strict(raw))
    for name,pin in p['implementation_sha256'].items():
        check(name in ('network_endpoint_rotation.py','network_endpoint_transition.py','checkpoint_network_terminal.py'))
        check(digest(read_file(args.package/name,65536,0))==pin)
    check(set(p['implementation_sha256'])=={'network_endpoint_rotation.py','network_endpoint_transition.py','checkpoint_network_terminal.py'})
    source=read_file(args.package/'network_endpoint_rotation.py',65536,0)
    check(Path(__file__).resolve()==args.package/'network_endpoint_rotation.py')
    check(executing_driver_matches(source,sys._getframe().f_back.f_code))
    lock=os.open('/run/lock/ac-net-fixture-transition.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    info=os.fstat(lock);check(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    check(args.baseline.is_absolute())
    host=RotationHost()
    if args.action=='inspect':
        terminal=validate_evidence(p,read_file(args.package/'lab-result.json',32<<20,0),read_file(args.package/'acceptance.json',1<<20,0),read_file(args.package/'terminal-client.json',65536,0))
        write_new(args.baseline,json_bytes(host.inspect_rotation(p,terminal)))
        print(json.dumps(dict(inspected=True,old_run_id=p['old_run_id'],new_run_id=p['new_run_id'])))
    else:
        result=host.rotate(args.package,p,strict(read_file(args.baseline,65536,0)))
        print(json.dumps(dict(completed=True,active_run_id=p['new_run_id'],sequence=0,transition=str(result))))

if __name__=='__main__':
    try:main()
    except Exception as error:
        print(json.dumps(dict(completed=False,error_type=type(error).__name__,automatic_retry=False)))
        raise SystemExit(1)

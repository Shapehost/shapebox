"""Opt-in same-boot lab binary handoff; never reconciles installer journals.

Only an existing isolated owned node/helper pair is touched. No reboot, package installation, resource-policy change or disk cleanup.
Only executable paths and the preflight node-agent artifact pin may change.
"""
import argparse
import hashlib
import fcntl
import re
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import time

from persistent_user_workflow import binary, process, protected, read_json, require, save

UNITS = ('agents-cloud-node.service', 'agents-cloud-helper.service')
LIMIT = 256 << 10


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def protected_chain(directory):
    """No writable ancestor may substitute a pinned input or receipt directory."""
    directory=Path(directory)
    require(directory.is_absolute(), 'Absolute protected directory required')
    for parent in (directory,*directory.parents):
        st=parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o022,
                'Unsafe handoff directory ancestor')


def pin_file(pin, executable=False):
    require(type(pin) is dict and set(pin) == {'path', 'sha256'}, 'Invalid handoff pin')
    p = Path(pin['path'])
    require(p.is_absolute() and p.resolve() == p, 'Handoff path has symlink components')
    protected_chain(p.parent)
    st = p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid() and not st.st_mode & 0o022, 'Unsafe handoff input')
    if executable:
        require(st.st_size <= 512 << 20, 'Executable exceeds bound')
        binary(str(p), pin['sha256'])
    else:
        require(st.st_size <= LIMIT, 'Configuration/unit exceeds bound')
    require(digest(p) == pin['sha256'], 'Handoff input changed')
    return p


def load_config(path):
    protected_chain(Path(path).parent)
    c = read_json(path)
    require(type(c) is dict and set(c) == {'version', 'scope', 'boot_id', 'installed_binary', 'target_binary', 'units', 'target_units', 'target_preflight', 'configs', 'installer_journal', 'deadline_seconds'}, 'Unexpected handoff configuration')
    require(c['version'] == 1 and c['scope'] == 'isolated_m5_same_boot_binary_handoff', 'Wrong handoff scope')
    require(type(c['deadline_seconds']) is int and 30 <= c['deadline_seconds'] <= 180, 'Unbounded handoff deadline')
    require(set(c['units']) == set(UNITS) and type(c['configs']) is list and 5 <= len(c['configs']) <= 8, 'Exact owned units/configs required')
    source = pin_file(c['installed_binary'], True)
    target = pin_file(c['target_binary'], True)
    require(source != target and c['installed_binary']['sha256'] != c['target_binary']['sha256'], 'Distinct pinned helper revisions required')
    for unit, pin in c['units'].items():
        require(pin['path'] == '/etc/systemd/system/' + unit, 'Foreign service unit')
        pin_file(pin)
    config_paths = {pin['path']: pin for pin in c['configs']}
    required = {'/etc/agents-cloud-services/' + name for name in ('helper.json','node.json','preflight.json','smoke-profile.json','runtime-trust.json')}
    require(required <= set(config_paths) and len(config_paths)==len(c['configs']), 'Complete installed runtime configuration pins required')
    for pin in c['configs']:
        require(Path(pin['path']).parent == Path('/etc/agents-cloud-services'), 'Foreign configuration pin')
        pin_file(pin)
    helper = json.loads(pin_file(config_paths['/etc/agents-cloud-services/helper.json']).read_text())
    profile = json.loads(pin_file(config_paths['/etc/agents-cloud-services/smoke-profile.json']).read_text())
    require(helper.get('smoke_profile_file') == '/etc/agents-cloud-services/smoke-profile.json' and helper.get('runtime_trust_file') == '/etc/agents-cloud-services/runtime-trust.json' and helper.get('resource_policy') and helper.get('runtime_capacity'), 'Installed resource-bound helper configuration required')
    require(profile.get('cgroup_root') == '/sys/fs/cgroup/system.slice/agents-cloud-helper.service', 'All workload cgroups must use exact delegated helper subtree')
    pin_file(c['installer_journal'])
    release = '/opt/agents-cloud-services/releases/' + c['target_binary']['sha256'] + '/node-agent'
    require(str(source) == '/opt/agents-cloud-services/releases/' + c['installed_binary']['sha256'] + '/node-agent', 'Source is not the exact content-addressed installed release')
    require(set(c['target_units']) == set(UNITS), 'Exact target unit pins required')
    for unit in UNITS:
        old = pin_file(c['units'][unit]).read_bytes()
        new = pin_file(c['target_units'][unit]).read_bytes()
        require(old.count(str(source).encode()) == 1 and new == old.replace(str(source).encode(), release.encode()), 'Target unit changes more than the pinned executable')
    preflight = [v for v in c['configs'] if v['path'] == '/etc/agents-cloud-services/preflight.json']
    require(len(preflight) == 1, 'Pinned installed preflight required')
    original = json.loads(pin_file(preflight[0]).read_text())
    changed = json.loads(pin_file(c['target_preflight']).read_text())
    expected = json.loads(json.dumps(original))
    artifacts = [a for a in expected.get('artifacts', []) if a.get('kind') == 'node-agent']
    require(len(artifacts) == 1 and artifacts[0].get('path') == str(source) and artifacts[0].get('sha256') == c['installed_binary']['sha256'], 'Preflight source executable differs')
    artifacts[0].update(path=release, sha256=c['target_binary']['sha256'])
    require(changed == expected, 'Target preflight changes unrelated policy or artifacts')
    return c


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def write_new(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    sync_dir(path.parent)


def replace_bytes(path, raw, mode):
    pending = path.with_name('.' + path.name + '.handoff-pending')
    # A leftover pending file is retained for explicit recovery, never adopted.
    write_new(pending, raw, mode)
    os.replace(pending, path)
    sync_dir(path.parent)


def suppressed(raw):
    require(raw.count(b'\nRestart=on-failure\n') == 1, 'Exact restart policy required')
    return raw.replace(b'\nRestart=on-failure\n', b'\nRestart=no\n')


class Handoff:
    """Same-boot state machine. Intents are not proof that a mutation completed."""
    def __init__(self, work):
        protected_chain(work)
        self.work = protected(str(work), True)
        self.path = self.work / 'handoff.json'
        self.r = None
        self.end = time.monotonic() + 180

    def record(self, stage, **fields):
        self.r.update(stage=stage, **fields)
        save(self.path, self.r)

    def command(self, *args):
        remaining = self.end - time.monotonic()
        require(remaining > 0, 'Handoff deadline exceeded')
        code, out, err = process(list(args), None, min(remaining, 30))
        require(code == 0 and len(out) <= LIMIT and len(err) <= 8192, 'Owned service command failed')
        return out.decode()

    def service(self, name):
        keys = ('ActiveState','SubState','MainPID','FragmentPath','DropInPaths','ControlGroup',
                'Restart','RestartForceExitStatus','InvocationID','ExecMainStartTimestampMonotonic',
                'ExecStop','ExecStopPost','OnFailure','OnSuccess','TriggeredBy','Job')
        raw = self.command('/usr/bin/systemctl', 'show', '--all', name, *('--property='+k for k in keys))
        row = dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
        # systemctl omits empty Exec* arrays even with --all. Read these
        # typed properties explicitly; an unknown property is not absence.
        unit_path = '/org/freedesktop/systemd1/unit/' + ''.join(
            ch if ch.isalnum() else '_%02x' % ord(ch) for ch in name)
        for key in ('ExecStop', 'ExecStopPost'):
            value = self.command('/usr/bin/busctl', 'get-property',
                'org.freedesktop.systemd1', unit_path,
                'org.freedesktop.systemd1.Service', key).strip()
            require(value == 'a(sasbttttuii) 0', 'Unit has stop commands')
            row[key] = ''
        require(set(row) == set(keys), 'Incomplete service observation')
        return row

    def boot(self):
        require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == self.r['config']['boot_id'], 'Host boot changed')

    def identity(self, row):
        pid = row['MainPID']
        require(pid.isdigit() and int(pid)>1, 'Live helper identity required')
        # starttime is field22; the command name can contain spaces/parentheses.
        raw = Path('/proc/'+pid+'/stat').read_text()
        fields = raw[raw.rfind(')')+2:].split()
        return dict(pid=int(pid), start_ticks=int(fields[19]), invocation=row['InvocationID'],
                    start_monotonic=row['ExecMainStartTimestampMonotonic'], binary_sha256=digest('/proc/'+pid+'/exe'))

    def check_unit(self, name, row, restart=None):
        require(row['FragmentPath'] == '/etc/systemd/system/'+name and not row['DropInPaths'], 'Foreign unit or drop-in')
        require(row['Job'] in ('','0') and all(not row[k] for k in ('RestartForceExitStatus','ExecStop','ExecStopPost','OnFailure','OnSuccess','TriggeredBy')), 'Unit has extra activation or stop behavior')
        if restart is not None: require(row['Restart'] == restart, 'Effective restart policy differs')

    def helper_running(self, expected):
        row = self.service(UNITS[1]); self.check_unit(UNITS[1],row)
        require(row['ActiveState']=='active' and row['SubState']=='running' and row['ControlGroup']=='/system.slice/agents-cloud-helper.service', 'Helper ownership/state differs')
        require(self.identity(row)['binary_sha256']==expected, 'Helper executable differs')
        return row

    def node_closed(self):
        row = self.service(UNITS[0]); self.check_unit(UNITS[0],row)
        require(row['ActiveState'] in ('inactive','failed') and row['MainPID']=='0', 'Node admission reopened')
        path=Path('/sys/fs/cgroup/system.slice/agents-cloud-node.service')
        if path.exists(): require(self.events(path)['populated']=='0', 'Node descendants remain')

    @staticmethod
    def events(path):
        return dict(line.split() for line in (path/'cgroup.events').read_text().splitlines())

    def wait(self, predicate, message):
        while not predicate():
            require(time.monotonic()<self.end,message)
            time.sleep(.01)

    def original(self, destination):
        item=self.r['backups'][destination]
        require(item['path']==str(self.work/('source-'+str(list(self.r['backups']).index(destination)))), 'Backup path changed')
        protected_chain(Path(item['path']).parent)
        path=protected(item['path']);require(digest(path)==item['sha256'], 'Backup changed')
        return path.read_bytes()

    def allowed(self, destination):
        original=self.original(destination)
        target=pin_file(self.r['changes'][destination]).read_bytes()
        values=[original,target]
        if destination.endswith('/'+UNITS[1]): values += [suppressed(original),suppressed(target)]
        return values

    def validate_retained(self):
        c=self.r['config'];self.boot()
        require(set(self.r['backups'])==set(self.r['changes'])=={'/etc/systemd/system/'+n for n in UNITS}|{'/etc/agents-cloud-services/preflight.json'}, 'Foreign replacement destination')
        pin_file(c['installed_binary'],True);pin_file(c['target_binary'],True);pin_file(c['installer_journal'])
        for pin in c['configs']:
            if pin['path'] not in self.r['changes']:pin_file(pin)
        for destination in self.r['changes']:
            p=Path(destination);protected_chain(p.parent);st=p.lstat()
            require(p.resolve()==p and stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022, 'Installed file ownership changed')
            require(p.read_bytes() in self.allowed(destination), 'Unrecognized installed file')
            pending=p.with_name('.'+p.name+'.handoff-pending')
            if pending.exists():
                st=pending.lstat();require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022 and pending.read_bytes() in self.allowed(destination), 'Unrecognized pending file')

    def replace(self, destination, raw):
        p=Path(destination)
        protected_chain(p.parent)
        require(raw in self.allowed(destination), 'Replacement is not a recognized unit/config form')
        require(p.read_bytes() in self.allowed(destination), 'Concurrent file change')
        pending=p.with_name('.'+p.name+'.handoff-pending')
        if pending.exists():
            # Only explicit recovery reaches recognized pending-file cleanup.
            require(self.r.get('recovering') is True and pending.read_bytes() in self.allowed(destination), 'Pending file needs explicit recovery')
            pending.unlink();sync_dir(p.parent)
        replace_bytes(p,raw,self.r['backups'][destination]['mode'])

    def suppress_restart(self, expected):
        self.node_closed()
        row=self.helper_running(expected);before=self.identity(row)
        destination='/etc/systemd/system/'+UNITS[1]
        current=Path(destination).read_bytes()
        require(current in (self.original(destination),pin_file(self.r['changes'][destination]).read_bytes()), 'Unexpected policy before suppression')
        self.check_unit(UNITS[1],row,'on-failure')
        raw=suppressed(current)
        self.record('restart_suppression_intent', helper_identity=before)
        self.replace(destination,raw)
        self.command('/usr/bin/systemctl','daemon-reload')
        row=self.helper_running(expected);self.check_unit(UNITS[1],row,'no')
        require(self.identity(row)==before,'Helper restarted during policy reload')
        self.record('restart_suppressed')

    def freeze_helper(self, expected):
        self.node_closed();row=self.helper_running(expected);self.check_unit(UNITS[1],row,'no')
        base=Path('/sys/fs/cgroup/system.slice/agents-cloud-helper.service')
        st=base.stat()
        require(base.resolve()==base and st.st_uid==0 and (base/'cgroup.freeze').read_text().strip()=='0','Cannot adopt existing freezer')
        pin=dict(path=str(base),device=st.st_dev,inode=st.st_ino,identity=self.identity(row))
        self.record('freeze_intent',freeze=pin)
        (base/'cgroup.freeze').write_text('1')
        self.wait(lambda:self.events(base).get('frozen')=='1','Freeze deadline exceeded')
        self.check_frozen()
        self.record('frozen')
        return base

    def check_frozen(self):
        pin=self.r['freeze'];base=Path(pin['path'])
        require(str(base)=='/sys/fs/cgroup/system.slice/agents-cloud-helper.service','Foreign frozen path')
        st=base.stat();require((st.st_dev,st.st_ino)==(pin['device'],pin['inode']),'Frozen cgroup replaced')
        require(self.events(base).get('frozen')=='1','Helper is not frozen')
        row=self.helper_running(pin['identity']['binary_sha256']);self.check_unit(UNITS[1],row,'no')
        require(self.identity(row)==pin['identity'],'Frozen helper identity changed')
        return base

    def no_kvm(self):
        base=self.check_frozen()
        groups=[base]
        def walk_error(error): raise error
        for root,dirs,files in os.walk(base,followlinks=False,onerror=walk_error):
            require(len(groups)+len(dirs)<=2048,'Cgroup inventory exceeds bound')
            for name in dirs:
                p=Path(root)/name;require(not p.is_symlink(),'Foreign cgroup link');groups.append(p)
        pids=set()
        for group in groups:
            require((group/'cgroup.type').read_text().strip()=='domain','Threaded cgroup domains are unsupported')
            require(self.events(group).get('frozen')=='1','Unfrozen descendant')
            for pid in (group/'cgroup.procs').read_text().split():
                require(pid.isdigit(),'Invalid cgroup PID');pids.add(int(pid))
                require(len(pids)<=128,'Process bound exceeded')
        require(self.r['freeze']['identity']['pid'] in pids,'Main helper is outside frozen subtree')
        memberships={str(group.relative_to('/sys/fs/cgroup')) for group in groups}
        reference=Path('/dev/kvm').stat()
        require(stat.S_ISCHR(reference.st_mode),'KVM device identity unavailable')
        threads,descriptors=0,0
        for pid in pids:
            # CLONE_FILES can be unshared by a non-leader thread. The leader's
            # descriptor table cannot prove absence for the rest of its tasks.
            with os.scandir('/proc/'+str(pid)+'/task') as tasks:
                for task in tasks:
                    threads+=1
                    require(threads<=512 and task.name.isdigit(),'Thread inventory exceeds bound')
                    membership=Path(task.path+'/cgroup').read_text().strip()
                    require(membership.startswith('0::/') and membership[4:] in memberships,'Task is outside observed frozen domains')
                    with os.scandir(task.path+'/fd') as fds:
                        for entry in fds:
                            descriptors+=1
                            require(descriptors<=16384 and entry.name.isdigit(),'Descriptor inventory exceeds bound')
                            target=os.readlink(entry.path)
                            obj=os.stat(entry.path)
                            require(not(stat.S_ISCHR(obj.st_mode) and obj.st_rdev==reference.st_rdev),'Active KVM device prevents handoff')
                            require('kvm-vm' not in target and 'kvm-vcpu' not in target,'Active KVM workload prevents handoff')
            # No disappearing-process/permission exception is accepted as
            # absence. An uncertain frozen inventory requires explicit recovery.
        self.check_frozen()
        return len(pids)

    def kill_frozen_empty_workload(self):
        count=self.no_kvm();base=self.check_frozen()
        self.record('kill_intent', no_kvm_process_count=count)
        (base/'cgroup.kill').write_text('1')
        self.wait(lambda:not base.exists() or self.events(base).get('populated')=='0','Owned exit deadline exceeded')
        # Restart is disabled. Only now may systemd's stop job thaw the subtree.
        self.command('/usr/bin/systemctl','stop',UNITS[1])
        row=self.service(UNITS[1]);self.check_unit(UNITS[1],row,'no')
        require(row['ActiveState'] in ('inactive','failed') and row['MainPID']=='0','Helper remains active')
        if base.exists():require(self.events(base).get('populated')=='0','Helper repopulated')
        self.record('helper_empty',freeze=None, helper_killed=True)

    def restore_files(self):
        self.record('restore_files_intent')
        for destination in self.r['changes']:self.replace(destination,self.original(destination))
        self.command('/usr/bin/systemctl','daemon-reload')
        self.record('source_files_restored')

    def reopen_source(self):
        self.validate_retained()
        self.record('source_reopen_intent',admission_reopened=True)
        for unit in reversed(UNITS):self.command('/usr/bin/systemctl','start',unit)
        self.helper_running(self.r['config']['installed_binary']['sha256'])
        row=self.service(UNITS[0]);require(row['ActiveState']=='active' and row['SubState']=='running','Source node did not start')
        self.record('recovered',rollback_completed=True,completed=False)

    def recover(self):
        self.r=read_json(str(self.path));self.end=time.monotonic()+180
        require(self.r.get('version')==1 and self.r.get('scope')=='isolated_m5_same_boot_binary_handoff','Wrong recovery scope')
        require(not self.r.get('admission_reopened'),'Admission may have reopened; retain for separately reviewed recovery')
        self.r['recovering']=True
        self.validate_retained()
        c=self.r['config']
        node=self.service(UNITS[0]);self.check_unit(UNITS[0],node)
        if node['ActiveState']=='active':
            require(self.identity(node)==self.r.get('original_node') and all(Path(p).read_bytes()==self.original(p) for p in self.r['changes']), 'Live node with changed units requires separate recovery')
            helper=self.helper_running(c['installed_binary']['sha256'])
            require(self.identity(helper)==self.r.get('original_helper') and not self.r.get('freeze'),'Live source identity changed')
            self.record('recovered_before_stop',rollback_completed=True,completed=False)
            return self.r
        self.node_closed()
        helper=self.service(UNITS[1]);self.check_unit(UNITS[1],helper)
        pin=self.r.get('freeze')
        if helper['ActiveState']=='active':
            identity=self.identity(helper)
            if identity['binary_sha256']==c['target_binary']['sha256']:
                # The node remains closed. Reuse the same suppression/freeze
                # admission barrier rather than stopping a live target blindly.
                if pin:
                    require(identity==pin['identity'],'Retained target identity changed')
                    self.check_frozen()
                else:
                    self.suppress_restart(c['target_binary']['sha256'])
                    self.freeze_helper(c['target_binary']['sha256'])
                try:self.kill_frozen_empty_workload()
                except Exception:
                    pin=self.r.get('freeze')
                    if pin:
                        base=self.check_frozen()
                        (base/'cgroup.freeze').write_text('0')
                        self.wait(lambda:self.events(base).get('frozen')=='0','Thaw deadline exceeded')
                        self.record('target_recovery_requires_review',freeze=None)
                    raise
                self.restore_files();self.reopen_source();return self.r
            require(identity['binary_sha256']==c['installed_binary']['sha256'],'Foreign helper requires separate recovery')
            if pin:
                base=Path(pin['path']);st=base.stat()
                require((st.st_dev,st.st_ino)==(pin['device'],pin['inode']) and identity==pin['identity'],'Original freeze identity changed')
                # No kill in recovery: even a kill intent may precede KVM scan or
                # the write. Restore policy, then resume this original process.
                self.restore_files()
                (base/'cgroup.freeze').write_text('0')
                self.wait(lambda:self.events(base).get('frozen')=='0','Thaw deadline exceeded')
                self.record('source_thawed',freeze=None)
            else:
                require(self.r.get('helper_identity') in (None,identity),'Source process changed during interruption')
                self.restore_files()
            self.reopen_source();return self.r
        require(helper['MainPID']=='0' and helper['ActiveState'] in ('inactive','failed'),'Unknown helper state')
        base=Path('/sys/fs/cgroup/system.slice/agents-cloud-helper.service')
        if base.exists():
            if pin:
                st=base.stat();require((st.st_dev,st.st_ino)==(pin['device'],pin['inode']),'Retained cgroup replaced')
            require(self.events(base).get('populated')=='0','Retained helper descendants remain')
        self.record('recovery_empty',freeze=None)
        self.restore_files();self.reopen_source();return self.r

    def run(self,c):
        require(not self.path.exists(),'Existing transaction requires --recover')
        self.end=time.monotonic()+c['deadline_seconds']
        changes={**{c['units'][n]['path']:c['target_units'][n] for n in UNITS},'/etc/agents-cloud-services/preflight.json':c['target_preflight']}
        backups={}
        for i,destination in enumerate(changes):
            original=Path(destination);backup=self.work/('source-'+str(i));raw=original.read_bytes();write_new(backup,raw)
            backups[destination]=dict(path=str(backup),sha256=digest(backup),mode=stat.S_IMODE(original.stat().st_mode))
        self.r=dict(version=1,scope=c['scope'],config=c,changes=changes,backups=backups,completed=False,rollback_completed=False,production_upgrade=False,installer_journal_rewritten=False,admission_reopened=False,freeze=None,helper_killed=False)
        self.record('prepared');self.validate_retained()
        original_helper=self.identity(self.helper_running(c['installed_binary']['sha256']))
        node=self.service(UNITS[0]);self.check_unit(UNITS[0],node,'on-failure')
        require(node['ActiveState']=='active' and self.identity(node)['binary_sha256']==c['installed_binary']['sha256'],'Source node differs')
        self.record('source_verified',original_node=self.identity(node),original_helper=original_helper)
        release=Path('/opt/agents-cloud-services/releases')/c['target_binary']['sha256']/'node-agent'
        require(not release.parent.exists(),'Existing target release requires explicit review')
        parent=release.parent.parent;protected_chain(parent);require(parent.resolve()==parent and parent.stat().st_uid==0 and not parent.stat().st_mode&0o022,'Unsafe release parent')
        self.record('release_stage_intent');release.parent.mkdir(mode=0o755);sync_dir(parent)
        target_bytes=pin_file(c['target_binary'],True).read_bytes()
        require(hashlib.sha256(target_bytes).hexdigest()==c['target_binary']['sha256'], 'Target bytes changed before staging')
        write_new(release,target_bytes,0o555)
        pin_file({'path':str(release),'sha256':c['target_binary']['sha256']},True)
        os.chmod(release.parent,0o555);sync_dir(parent)
        self.record('release_staged',target_release=str(release))
        try:
            self.record('node_stop_intent');self.command('/usr/bin/systemctl','stop',UNITS[0]);self.node_closed()
            self.suppress_restart(c['installed_binary']['sha256'])
            self.freeze_helper(c['installed_binary']['sha256']);self.kill_frozen_empty_workload()
            self.validate_retained();self.record('target_files_intent')
            for destination,pin in changes.items():self.replace(destination,pin_file(pin).read_bytes())
            self.command('/usr/bin/systemctl','daemon-reload');self.validate_retained()
            self.record('target_helper_start_intent')
            pin_file({'path':str(release),'sha256':c['target_binary']['sha256']},True)
            self.command('/usr/bin/systemctl','start',UNITS[1]);self.helper_running(c['target_binary']['sha256'])
            self.record('target_admission_reopen_intent',admission_reopened=True)
            self.command('/usr/bin/systemctl','start',UNITS[0])
            node=self.service(UNITS[0]);require(node['ActiveState']=='active' and self.identity(node)['binary_sha256']==c['target_binary']['sha256'],'Target node differs')
            self.validate_retained();self.record('completed',completed=True,fresh_target_qualification_required=True,runtime_acceptance=False)
            return self.r
        except Exception:
            self.record('failed_retained')
            # Recovery preserves a live source; a live target must pass the
            # same frozen no-KVM barrier. Target startup is never retried.
            if not self.r['admission_reopened']:
                try:self.recover()
                except Exception:self.record('recovery_required')
            raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config');parser.add_argument('--work-dir',required=True)
    parser.add_argument('--execute-isolated-lab-handoff',action='store_true');parser.add_argument('--recover',action='store_true')
    args=parser.parse_args()
    require(sys.platform=='linux' and os.geteuid()==0 and args.execute_isolated_lab_handoff,'Explicit Linux-root isolated handoff required')
    require(bool(args.config)!=args.recover,'Use --config for new handoff or --recover for retained state')
    # Shared host lock serializes only this wrapper. Existing node drop-ins/jobs
    # are separately refused; no claim is made about arbitrary root operators.
    fd=os.open('/run/agents-cloud-handoff.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'Unsafe handoff lock')
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        work=Path(args.work_dir)
        if args.recover:Handoff(work).recover()
        else:
            c=load_config(args.config)
            require(work.is_absolute() and not work.exists() and work.parent.resolve()==work.parent,'New work directory required')
            protected_chain(work.parent)
            work.mkdir(mode=0o700);sync_dir(work.parent);Handoff(work).run(c)
    finally:os.close(fd)

if __name__=='__main__':main()

"""Receipt-bound stable-owner accounting; does not change execution/probe policy."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

from checkpoint_exec_budget import LIMIT, count_intents

MAX_COUNT=1<<53
COMMAND_FIELDS=('retired_before','version','retirement_id','owner_operation_id','node_id','node_generation_sha256','sequence','reject_through_unix','entries')
ENTRY_FIELDS=('exec_id','command_sha256','start_operation_id','request_window_unix','expires_at','result_sha256','status')
RECEIPT_FIELDS=('retired_count','version','retirement_id','command_sha256','owner_operation_id','sequence','reject_through_unix','completed_at')

def integer(value,low,high):return type(value) is int and low<=value<=high

def hex_value(value,size):return isinstance(value,str) and re.fullmatch('[0-9a-f]{%d}'%size,value) is not None

def timestamp(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z',value):raise RuntimeError('Invalid retirement timestamp')
    text=value[:-1];base,_,fraction=text.partition('.')
    try:seconds=int(datetime.datetime.strptime(base,'%Y-%m-%dT%H:%M:%S').replace(tzinfo=datetime.timezone.utc).timestamp())
    except ValueError:raise RuntimeError('Invalid retirement timestamp')
    return seconds,int(fraction.ljust(9,'0') or '0')

def object_unique(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise RuntimeError('Duplicate retirement metadata field')
        value[key]=item
    return value

def protected_directory(path,uid):
    meta=path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid!=uid or meta.st_mode&0o022:
        raise RuntimeError('Unsafe retirement evidence directory')

def read_state(owner,uid):
    directory=owner/'exec-retirement'
    try:protected_directory(directory,uid)
    except FileNotFoundError:return None
    with os.scandir(directory) as entries:
        names=[]
        for entry in entries:
            names.append(entry.name)
            if len(names)>2 or entry.is_symlink():raise RuntimeError('Unsafe retirement state inventory')
    if set(names)-{'state.json','state.pending.json'}:
        raise RuntimeError('Foreign retirement state')
    # The first publication creates and syncs the directory before writing
    # state.pending.json. An empty directory still requires a completed proof.
    if not names or 'state.pending.json' in names:return 'pending'
    fd=os.open(directory/'state.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        meta=os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=uid or stat.S_IMODE(meta.st_mode)!=0o600 or meta.st_nlink!=1 or not 0<meta.st_size<=65536:
            raise RuntimeError('Unsafe retirement state file')
        raw=os.read(fd,65537)
        after=os.fstat(fd)
        if len(raw)!=meta.st_size or (meta.st_size,meta.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise RuntimeError('Retirement state changed while reading')
    finally:os.close(fd)
    value=json.loads(raw,object_pairs_hook=object_unique)
    if not isinstance(value,dict) or set(value)-{'version','command','receipt'} or not integer(value.get('version'),1,1):
        raise RuntimeError('Invalid retirement state envelope')
    if value.get('receipt') is None:return 'pending'
    return value

def validate_state(value,owner):
    if value is None:return dict(retired_count=0,sequence=0,command_sha256=None,receipt_sha256=None)
    c,r=value.get('command'),value.get('receipt')
    if not isinstance(c,dict) or set(c)!=set(COMMAND_FIELDS) or not isinstance(r,dict) or set(r)!=set(RECEIPT_FIELDS):raise RuntimeError('Unknown retirement proof shape')
    before=c['retired_before'];sequence=c['sequence'];floor=c['reject_through_unix'];entries=c['entries']
    if not integer(c['version'],1,1) or not hex_value(c['retirement_id'],32) or c['owner_operation_id']!=owner or not hex_value(owner,32) or not isinstance(c['node_id'],str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,127}',c['node_id']) or not hex_value(c['node_generation_sha256'],64) or not integer(before,0,MAX_COUNT) or not integer(sequence,1,MAX_COUNT) or not integer(floor,1577836800,4102444799) or not isinstance(entries,list) or not 1<=len(entries)<=64 or before+len(entries)>MAX_COUNT or (sequence==1 and before!=0) or before<sequence-1:
        raise RuntimeError('Invalid retirement command binding')
    previous='';canonical=[]
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!=set(ENTRY_FIELDS) or not hex_value(entry['exec_id'],32) or entry['exec_id']<=previous or not hex_value(entry['command_sha256'],64) or not hex_value(entry['start_operation_id'],32) or not integer(entry['request_window_unix'],1577836800,floor) or not hex_value(entry['result_sha256'],64) or entry['status']!='completed' or not isinstance(entry['expires_at'],str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z',entry['expires_at']):
            raise RuntimeError('Invalid retired execution identity')
        expiry,nanos=timestamp(entry['expires_at'])
        if expiry<entry['request_window_unix'] or expiry>entry['request_window_unix']+600 or (expiry==entry['request_window_unix']+600 and nanos):raise RuntimeError('Retired command expiry outside window')
        previous=entry['exec_id'];canonical.append({key:entry[key] for key in ENTRY_FIELDS})
    ordered={key:c[key] for key in COMMAND_FIELDS};ordered['entries']=canonical
    digest=hashlib.sha256(json.dumps(ordered,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    if not integer(r['version'],1,1) or not integer(r['sequence'],1,MAX_COUNT) or not integer(r['reject_through_unix'],1577836800,4102444799) or r['retirement_id']!=c['retirement_id'] or r['command_sha256']!=digest or r['owner_operation_id']!=owner or r['sequence']!=sequence or r['reject_through_unix']!=floor or not integer(r['retired_count'],1,MAX_COUNT) or r['retired_count']!=before+len(entries) or not isinstance(r['completed_at'],str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z',r['completed_at']):raise RuntimeError('Unbound retirement receipt')
    timestamp(r['completed_at'])
    return dict(retired_count=r['retired_count'],sequence=sequence,command_sha256=digest,receipt_sha256=hashlib.sha256(json.dumps(r,sort_keys=True,separators=(',',':')).encode()).hexdigest())

def owner_snapshot(owner,*,uid=0,deadline=None):
    owner=Path(owner)
    for path in (owner.parent,owner):protected_directory(path,uid)
    deadline=time.monotonic()+5 if deadline is None else deadline
    seen_directory = False
    while True:
        first=read_state(owner,uid)
        if first is None and seen_directory:
            raise RuntimeError('Missing retirement state after publication began')
        seen_directory = first is not None
        if first!='pending':
            failure=None
            try:live=count_intents(owner/'guest-exec',uid=uid)
            except (RuntimeError,OSError) as error:
                failure=error # Retry only with a changed/pending retirement proof.
            second=read_state(owner,uid)
            if second is None and seen_directory:
                raise RuntimeError('Missing retirement state during inventory')
            seen_directory = second is not None
            if first==second and second!='pending':
                if failure is not None:raise failure
                evidence=validate_state(second,owner.name)
                if live+evidence['retired_count']>MAX_COUNT:raise RuntimeError('Cumulative owner counter exceeds bound')
                evidence.update(live_intents=live,cumulative_intents=live+evidence['retired_count'])
                return evidence
        remaining = deadline - time.monotonic()
        if remaining <= 0:raise RuntimeError('Retirement evidence did not stabilize before deadline')
        time.sleep(min(0.02, remaining))
        if time.monotonic() >= deadline:raise RuntimeError('Retirement evidence did not stabilize before deadline')

class RetiringHelperExecBudget:
    """One sequential fixture executor per owner; every successful call adds one.

    Admission waits for typed reclamation before the unchanged live cap is full.
    It never restarts a command, changes its identity, or removes proof probes.
    """
    def __init__(self,roots,primary,peer,progress,*,deadline,uid=0,capacity_probe=None):
        self.uid,self.progress,self.deadline=uid,progress,deadline;self.capacity_probe=capacity_probe;self.owners={}
        for machine in (primary,peer):
            identifier,owner=machine['id'],machine['operation_id']
            if not hex_value(identifier,32) or not hex_value(owner,32) or identifier in self.owners:raise RuntimeError('Invalid stable owner mapping')
            path=Path(roots)/owner;sample=owner_snapshot(path,uid=uid,deadline=min(deadline,time.monotonic()+5))
            self.owners[identifier]=dict(owner=owner,path=path,initial=sample['cumulative_intents'],initial_live=sample['live_intents'],last=sample,issued=0,wait_seconds=0)
        if len({row['owner'] for row in self.owners.values()})!=2:raise RuntimeError('Distinct helper owners required')
        progress.update(scope='receipt_bound_stable_owner',limit_per_owner=LIMIT,owner_identity='original_fleet_operation_id',owners={});self.publish()
    def publish(self):
        self.progress['owners']={mid:dict(owner=row['owner'],initial_cumulative=row['initial'],issued_requests=row['issued'],capacity_wait_seconds=row['wait_seconds'],**row['last']) for mid,row in self.owners.items()}
    def observe(self,machine):
        if machine not in self.owners:raise RuntimeError('Unbudgeted helper owner')
        row=self.owners[machine];sample=owner_snapshot(row['path'],uid=self.uid,deadline=min(self.deadline,time.monotonic()+5));old=row['last']
        if sample['retired_count'] < old['retired_count'] or sample['sequence'] < old['sequence']:
            raise RuntimeError('Retirement proof regressed')
        if sample['sequence'] == old['sequence'] and any(
                sample[key] != old[key] for key in ('command_sha256', 'receipt_sha256')):
            raise RuntimeError('Retirement proof changed at the same sequence')
        delta=sample['sequence']-old['sequence'];retired=sample['retired_count']-old['retired_count']
        if not delta<=retired<=64*delta:raise RuntimeError('Impossible retirement count progression')
        row['last']=sample;return row,sample
    def before(self,machine):
        began=time.monotonic()
        while True:
            row,sample=self.observe(machine)
            if sample['cumulative_intents']!=row['initial']+row['issued']:raise RuntimeError('Unexpected owner execution growth or unproven deletion')
            capacity=self.capacity_probe() if self.capacity_probe is not None else dict(ready=True)
            if type(capacity) is not dict or type(capacity.get('ready')) is not bool:raise RuntimeError('Invalid execution capacity proof')
            if 'counts' in capacity:self.progress['capacity']=capacity['counts']
            if sample['live_intents']<LIMIT and capacity['ready']:
                row['wait_seconds']+=time.monotonic()-began;self.publish();return sample['cumulative_intents']
            if time.monotonic()>=self.deadline:raise RuntimeError('Owner capacity unavailable before run deadline')
            time.sleep(min(1,max(0,self.deadline-time.monotonic())))
    def after(self,machine,before):
        row,sample=self.observe(machine)
        if before!=row['initial']+row['issued'] or sample['cumulative_intents']!=before+1:raise RuntimeError('Exec did not add exactly one cumulative owner intent')
        row['issued']+=1;self.publish()


class DiskHelperExecBudget(RetiringHelperExecBudget):
    """Reserve every disk probe up front. Retirement frees live slots only."""

    def __init__(self, roots, primary, peer, cycles, progress, *, deadline, uid=0):
        if type(cycles) is not int or not 2 <= cycles <= 100:
            raise RuntimeError('Invalid disk reliability cycle budget')
        self.cycles = cycles
        self.reserved = {primary['id']: 8 * cycles + 32, peer['id']: 4 * cycles + 32}
        super().__init__(roots, primary, peer, progress, deadline=deadline, uid=uid)

    def publish(self):
        for machine, row in self.owners.items():
            if row['initial_live'] + self.reserved[machine] > LIMIT:
                raise RuntimeError('Insufficient helper exec owner capacity for all requested cycles')
        super().publish()
        self.progress.update(scope='disk_reliability_receipt_v2', cycles=self.cycles)
        for machine, sample in self.progress['owners'].items():
            reserved = self.reserved[machine]
            sample.update(initial_live=self.owners[machine]['initial_live'],
                          reserved_additional=reserved,
                          remaining_reserved=reserved - sample['issued_requests'],
                          remaining_helper=LIMIT - sample['live_intents'])

    def check_reservation(self, machine):
        if machine not in self.owners:
            raise RuntimeError('Unbudgeted helper owner')
        if self.owners[machine]['issued'] >= self.reserved[machine]:
            raise RuntimeError('Reserved helper exec owner budget exhausted')

    def before(self, machine):
        self.check_reservation(machine)
        return super().before(machine)

    def after(self, machine, before):
        self.check_reservation(machine)
        super().after(machine, before)

"""Disk-reliability-only accounting for permanent helper exec owner journals."""
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

LIMIT=1024

def request_name():
    return 'exec-v2-%010d-%s' % (int(time.time()),secrets.token_hex(16))


def count_intents(directory, *, uid=0):
    directory=Path(directory)
    for path in (directory.parent.parent,directory.parent,directory):
        metadata=path.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid!=uid or metadata.st_mode&0o022:
            raise RuntimeError('Unsafe helper exec owner directory')
    count=0
    with os.scandir(directory) as entries:
        for index,entry in enumerate(entries):
            if index>=LIMIT*4:raise RuntimeError('Helper exec inventory exceeds bound')
            match=re.fullmatch(r'([0-9a-f]{32})\.(intent|result|expired|terminal)\.json',entry.name)
            if not match or entry.is_symlink():raise RuntimeError('Unexpected helper exec journal entry')
            if match[2]!='intent':continue
            fd=os.open(entry.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            try:
                metadata=os.fstat(fd)
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid!=uid or stat.S_IMODE(metadata.st_mode)!=0o600 or metadata.st_nlink!=1 or not 0<metadata.st_size<=4096:
                    raise RuntimeError('Unsafe helper exec intent')
                raw=os.read(fd,4097)
                if len(raw)!=metadata.st_size:raise RuntimeError('Helper exec intent changed')
                value=json.loads(raw)
                if value.get('version') not in (1,2) or value.get('exec_id')!=match[1] or not re.fullmatch('[0-9a-f]{64}',value.get('command_sha256','')):
                    raise RuntimeError('Unbound helper exec intent')
                count+=1
            finally:os.close(fd)
    if count>LIMIT:raise RuntimeError('Helper exec identity capacity exceeded')
    return count


class HelperExecBudget:
    def __init__(self,roots,primary,peer,cycles,progress,*,uid=0):
        if type(cycles) is not int or not 2<=cycles<=100:raise RuntimeError('Invalid disk reliability cycle budget')
        self.uid,self.progress=uid,progress
        self.owners={}
        for machine,rate in ((primary,8),(peer,4)):
            identifier,owner=machine['id'],machine['operation_id']
            if not all(re.fullmatch('[0-9a-f]{32}',value) for value in (identifier,owner)) or identifier in self.owners:
                raise RuntimeError('Invalid stable helper owner mapping')
            directory=Path(roots)/owner/'guest-exec'
            initial=count_intents(directory,uid=uid)
            reserved=rate*cycles+32
            if initial+reserved>LIMIT:raise RuntimeError('Insufficient permanent helper exec owner capacity for all requested cycles')
            self.owners[identifier]=dict(owner=owner,directory=directory,initial=initial,last=initial,ceiling=initial+reserved,reserved=reserved)
        if len({v['owner'] for v in self.owners.values()})!=2:raise RuntimeError('Distinct fleet owners required')
        progress.update(scope='disk_reliability_only',limit_per_owner=LIMIT,cycles=cycles,owner_identity='original_fleet_operation_id',owners={})
        self.publish()

    def publish(self):
        self.progress['owners']={machine:dict(owner=row['owner'],initial_intents=row['initial'],reserved_additional=row['reserved'],observed_intents=row['last'],remaining_reserved=row['ceiling']-row['last'],remaining_helper=LIMIT-row['last']) for machine,row in self.owners.items()}

    def before(self,machine):
        if machine not in self.owners:raise RuntimeError('Unbudgeted helper exec owner')
        row=self.owners[machine];observed=count_intents(row['directory'],uid=self.uid)
        if observed!=row['last']:raise RuntimeError('Unexpected helper owner journal growth or deletion')
        if observed>=row['ceiling'] or observed>=LIMIT:raise RuntimeError('Reserved helper exec owner budget exhausted')
        return observed

    def after(self,machine,before):
        row=self.owners[machine];observed=count_intents(row['directory'],uid=self.uid)
        if observed!=before+1 or observed>row['ceiling']:raise RuntimeError('Exec did not consume exactly one stable owner intent')
        row['last']=observed;self.publish()

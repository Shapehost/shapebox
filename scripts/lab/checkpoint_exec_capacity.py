"""Read-only checks of the existing CLI, CP and node execution bounds."""
import json
import os
from pathlib import Path
import re
import stat
import time
from checkpoint_exec_retirement_budget import protected_directory,object_unique,integer,hex_value

LIMIT=1024

def private_json(path,uid):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=uid or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or not 0<st.st_size<=65536:raise RuntimeError('Unsafe exec capacity metadata')
        raw=os.read(fd,65537)
        if len(raw)!=st.st_size:raise RuntimeError('Exec capacity metadata changed')
        return json.loads(raw,object_pairs_hook=object_unique)
    finally:os.close(fd)

def cli_counts(directory,project,machines,*,uid=0):
    directory=Path(directory);protected_directory(directory,uid);floor=int(time.time())-1800
    try:mark=private_json(directory/'exec-retention.json',uid)
    except FileNotFoundError:mark=None
    if mark is not None:
        if mark.get('version')!=1 or not integer(mark.get('reject_through_unix'),0,1<<53):raise RuntimeError('Invalid CLI rejection floor')
        floor=max(floor,mark['reject_through_unix'])
    raw=retained=0
    with os.scandir(directory) as entries:
        for index,entry in enumerate(entries):
            if index>=2050:raise RuntimeError('CLI state inventory exceeds bound')
            name=entry.name
            if not name.startswith('request-') or name.endswith('.pending'):continue
            raw+=1;retained+=1
            if not name.startswith('request-exec-exec-v2-'):continue
            value=private_json(Path(entry.path),uid)
            if value.get('version')==1:continue
            match=re.fullmatch(r'request-exec-exec-v2-([0-9]{10})-([0-9a-f]{32}|[0-9a-f]{64})\.json',name)
            key=re.fullmatch(r'exec-v2-([0-9]{10})-[0-9a-f]{64}',value.get('key',''))
            if not match or not key or value.get('version')!=2 or value.get('kind')!='guest_exec' or value.get('request_window_unix')!=int(match[1]) or int(key[1])!=int(match[1]) or value.get('project')!=project or value.get('machine') not in machines:raise RuntimeError('Foreign or invalid CLI exec identity')
            if int(match[1])<=floor and value.get('terminal') is True:retained-=1
    if raw>LIMIT:raise RuntimeError('CLI request budget exceeded')
    return dict(cli_request_files=raw,cli_retained_after_compaction=retained)

def node_ids(directory,*,uid=61002):
    deadline=time.monotonic()+5
    while True:
        result=_node_ids(directory,uid=uid)
        if result is not None:return result
        if time.monotonic()>=deadline:raise RuntimeError('Node exec journal write did not settle')
        time.sleep(.02)

def _node_ids(directory,*,uid):
    directory=Path(directory);protected_directory(directory.parent,uid)
    try:protected_directory(directory,uid)
    except FileNotFoundError:return set()
    result=set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if re.fullmatch(r'\.pending-[0-9]+',entry.name):return None
            if len(result)>=LIMIT or not re.fullmatch('[0-9a-f]{32}\.json',entry.name):raise RuntimeError('Node exec inventory exceeds contract')
            try:st=entry.stat(follow_symlinks=False)
            except FileNotFoundError:continue
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=uid or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:raise RuntimeError('Unsafe node exec journal')
            result.add(entry.name[:-5])
    return result

def make_capacity_probe(*,sql,project,node,machines,cli_directory,node_directory,progress,cli_uid=0,node_uid=61002):
    if not hex_value(project,32) or len(machines)!=2 or not all(hex_value(x,32) for x in machines) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,127}',node):raise RuntimeError('Invalid capacity scope')
    scope=','.join("'"+mid+"'" for mid in sorted(machines))
    statement="SELECT json_build_object('project_count',(SELECT count(*) FROM machine_execs WHERE project_id='"+project+"'),'node_count',count(*),'foreign_count',count(*) FILTER(WHERE project_id<>'"+project+"' OR machine_id NOT IN ("+scope+")),'node_ids',COALESCE(json_agg(id),'[]'::json)) FROM machine_execs WHERE node_id='"+node+"'"
    baseline=True
    def probe():
        nonlocal baseline
        raw=sql(statement)
        if not isinstance(raw,str) or len(raw)>65536:raise RuntimeError('Capacity query exceeds bound')
        db=json.loads(raw,object_pairs_hook=object_unique)
        if any(not integer(db.get(k),0,LIMIT) for k in ('project_count','node_count','foreign_count')) or db['foreign_count'] or not isinstance(db.get('node_ids'),list) or len(db['node_ids'])!=db['node_count'] or not all(hex_value(x,32) for x in db['node_ids']):raise RuntimeError('Foreign or unbounded execution history')
        ids=node_ids(node_directory,uid=node_uid)
        if baseline and not ids.issubset(set(db['node_ids'])):raise RuntimeError('Node baseline contains execution history outside fixture')
        counts=cli_counts(cli_directory,project,machines,uid=cli_uid)
        counts.update(cp_project_execs=db['project_count'],cp_node_execs=db['node_count'],node_inbox_execs=len(ids),cli_lifecycle_headroom=32)
        progress.update(counts);baseline=False
        return dict(ready=counts['cli_retained_after_compaction']<LIMIT-32 and db['project_count']<LIMIT and len(ids)<LIMIT,counts=counts)
    probe()
    return probe

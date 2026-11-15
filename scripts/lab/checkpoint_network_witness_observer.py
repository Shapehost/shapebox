"""Controller-side read-only witness sampling; SSH credentials stay on controller."""
from checkpoint_network_cycle_count import MAX_NETWORK_REQUESTS,MAX_SAMPLER_SECONDS
import argparse
import base64
import datetime
import json
import math
import os
from pathlib import Path
import re
import subprocess
import time

REMOTE = r'''
import datetime,json,os,pathlib,pwd,stat,sys,time
run=sys.argv[1]; duration=float(sys.argv[2]); assert 0<duration<=40320; expected=pwd.getpwnam('ac-net-fixture').pw_uid
root=pathlib.Path('/var/lib/ac-net-fixture/state')
for path in (root.parent,root):
 st=path.lstat()
 assert stat.S_ISDIR(st.st_mode) and st.st_uid in (0,expected) and not st.st_mode&0o022
lock=root/'owner.lock'; st=lock.lstat()
assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==expected
identity=(st.st_dev,st.st_ino)
end=time.monotonic()+duration
while time.monotonic()<end:
 fd=os.open(root/'state.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  st=os.fstat(fd)
  assert stat.S_ISREG(st.st_mode) and st.st_uid==expected and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and 0<st.st_size<=4096
  raw=os.read(fd,4097); value=json.loads(raw)
 finally: os.close(fd)
 st=lock.lstat()
 assert identity==(st.st_dev,st.st_ino) and value['version']==1 and value['run_id']==run
 assert (value['lock_device'],value['lock_inode'])==identity
 assert type(value['max_sequence']) is int and value['max_sequence']==200000
 assert type(value['sequence']) is int and 0<=value['sequence']<=200000
 assert isinstance(value['committed_at'],str) and len(value['committed_at'])<=40
 line=json.dumps(dict(version=1,run_id=run,max_sequence=value['max_sequence'],sequence=value['sequence'],committed_at=value['committed_at'],observed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),monotonic_ns=time.monotonic_ns()))
 assert len(line.encode())+1<=256
 print(line,flush=True)
 time.sleep(.1)
'''


def utc(value):
    result = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.utcoffset() != datetime.timedelta(0):
        raise ValueError('UTC observation required')
    return result.timestamp()



def measure_clock(call, attempts=3):
    """Bracket a trusted remote UTC reading with controller wall/monotonic time."""
    bounds=[]
    for _ in range(attempts):
        before=time.time(); mono=time.monotonic()
        remote=call()
        elapsed=time.monotonic()-mono; after=time.time()
        if not isinstance(remote,(int,float)) or not math.isfinite(remote) or elapsed<0 or abs((after-before)-elapsed)>.05:
            raise ValueError('Invalid clock probe or controller clock jump')
        bounds.append((remote-after,remote-before))
    if not bounds:
        raise ValueError('Clock probe missing')
    result=min(bounds,key=lambda v:v[1]-v[0])
    if result[1]-result[0]>.5:
        raise ValueError('Clock probe uncertainty exceeds gate budget')
    return result


def stable_clock_bounds(before, after):
    for bounds in (before, after):
        if len(bounds)!=2 or not all(isinstance(x,(int,float)) and math.isfinite(x) for x in bounds) or not 0<=bounds[1]-bounds[0]<=.5:
            raise ValueError('Invalid before/after clock bounds')
    if max(before[0],after[0])>min(before[1],after[1]):
        raise ValueError('Clock bounds do not overlap')
    result=min(before[0],after[0]),max(before[1],after[1])
    if result[1]-result[0]>.5:
        raise ValueError('Clock uncertainty grew beyond gate budget')
    return result


def validate_gate(samples, gate, *, run_id, operation_id, witness_offset, lab_offset):
    """Offsets bound each remote clock minus controller clock, from RTT probes.

    Only samples whose entire uncertainty interval lies inside the held interval
    count. The hold and post-release coverage must be present; no samples means
    failure, never an inferred closed gate.
    """
    def require(ok, message):
        if not ok:
            raise ValueError(message)
    require(re.fullmatch('[0-9a-f]{32}', run_id) is not None, 'Invalid witness run')
    require(re.fullmatch('[0-9a-f]{32}', operation_id) is not None and gate.get('operation_id') == operation_id and
            gate.get('run_id') == run_id and gate.get('helper_detached') is True and
            gate.get('local_gate_verified') is True, 'Missing exact local gate proof')
    for bounds in (witness_offset, lab_offset):
        require(len(bounds) == 2 and bounds[0] <= bounds[1] and bounds[1]-bounds[0] <= .5,
                'Clock uncertainty exceeds gate budget')
    start, end, released = (utc(gate[k]) for k in ('held_start_utc','held_end_utc','released_utc'))
    require(1 <= end-start <= 5 and end <= released <= end+5, 'Invalid gate interval')
    inner_start, inner_end = start-lab_offset[0], end-lab_offset[1]
    inside, after = [], []
    previous = None
    first = None
    for sample in samples:
        require(sample.get('version') == 1 and sample.get('run_id') == run_id and type(sample.get('max_sequence')) is int and sample['max_sequence']==MAX_NETWORK_REQUESTS, 'Foreign witness sample or endpoint sequence cap')
        stamp = utc(sample['observed_utc'])
        seq, mono = sample['sequence'], sample['monotonic_ns']
        require(type(seq) is int and 0 <= seq <= MAX_NETWORK_REQUESTS and type(mono) is int and mono > 0,
                'Invalid witness counters')
        if previous:
            require(mono > previous[0] and stamp >= previous[1] and seq >= previous[2], 'Witness observation regressed')
            require(abs((stamp-previous[1])-(mono-previous[0])/1e9) <= .05, 'Witness clock jumped')
        if first is None:
            first = mono, stamp
        require(abs((stamp-first[1])-(mono-first[0])/1e9) <= .05, 'Witness clock drift exceeded budget')
        previous = mono, stamp, seq
        low, high = stamp-witness_offset[1], stamp-witness_offset[0]
        if low >= inner_start and high <= inner_end:
            inside.append((stamp, seq))
        if low > released-lab_offset[0]:
            after.append((stamp, seq))
    require(len(inside) >= 5 and inside[-1][0]-inside[0][0] >= .8, 'Insufficient held witness coverage')
    require(inside[0][0]-witness_offset[1] <= inner_start+.3 and
            inside[-1][0]-witness_offset[0] >= inner_end-.3, 'Witness samples miss hold boundaries')
    require(all(b[0]-a[0] <= .3 for a,b in zip(inside,inside[1:])), 'Witness sampling gap during hold')
    require(len({seq for _,seq in inside}) == 1, 'Witness advanced while host gate held')
    sequence = inside[0][1]
    require(any(seq > sequence for _,seq in after), 'No witness progress after release')
    return dict(run_id=run_id, held_sequence=sequence, held_samples=len(inside),
                external_witness_verified=True, post_release_progress=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--ssh-alias', default='agents-cloud-network-test')
    p.add_argument('--run-id', required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--duration', type=float, default=900)
    a = p.parse_args()
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',a.ssh_alias) or not re.fullmatch('[0-9a-f]{32}',a.run_id) or not 1<=a.duration<=MAX_SAMPLER_SECONDS:
        p.error('Invalid bounded observer configuration')
    path=Path(a.output)
    if not path.is_absolute(): p.error('Absolute new output path required')
    payload=base64.b64encode(REMOTE.encode()).decode()
    remote="python3 -u -c \"import base64;exec(base64.b64decode('"+payload+"'))\" "+a.run_id+' '+str(a.duration)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out:
        done=subprocess.run(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10',a.ssh_alias,remote],stdout=out,timeout=a.duration+30)
        out.flush();os.fsync(out.fileno())
    if done.returncode: raise SystemExit('Witness observer failed; retained output is incomplete')


if __name__ == '__main__':
    main()

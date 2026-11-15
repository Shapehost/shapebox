"""Read exact lab reports and time through the parent's existing libvirt QGA."""
import re
import subprocess

QGA_REMOTE = r'''
import base64,json,subprocess,sys,time
vm,uuid,operation=sys.argv[1:4]
identity=subprocess.run(['virsh','domuuid',vm],capture_output=True,timeout=10)
assert identity.returncode==0 and identity.stdout.decode().strip()==uuid
def qga(value):
 p=subprocess.run(['virsh','qemu-agent-command',uuid,json.dumps(value,separators=(',',':'))],capture_output=True,timeout=15)
 assert p.returncode==0 and len(p.stdout)<=131072
 value=json.loads(p.stdout);assert 'return' in value and 'error' not in value
 return value['return']
if operation=='clock':
 value=qga({'execute':'guest-get-time'});assert type(value) is int and value>0
 print(value/1e9);sys.exit(0)
assert operation=='report'
report,name,bound=sys.argv[4:7];bound=int(bound)
program=r"""
import base64,hashlib,json,os,stat,sys
report,name,bound,offset,identity=sys.argv[1:];bound=int(bound);offset=int(offset)
for prefix in ('/var','/var/lib','/var/lib/agents-cloud','/var/lib/agents-cloud/reports'):
 s=os.lstat(prefix);assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022
directory='/var/lib/agents-cloud/reports/'+report
s=os.lstat(directory);assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700
fd=os.open(directory+'/'+name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
s=os.fstat(fd);assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and s.st_nlink==1 and 0<s.st_size<=bound
key=[s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
if offset<0:
 h=hashlib.sha256();total=0
 while True:
  b=os.read(fd,1048576)
  if not b:break
  total+=len(b);assert total<=bound;h.update(b)
 after=os.fstat(fd);assert [after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns]==key and total==s.st_size
 print(json.dumps({'identity':key,'size':s.st_size,'sha256':h.hexdigest()}))
else:
 assert key==json.loads(identity) and 0<=offset<s.st_size
 os.lseek(fd,offset,os.SEEK_SET);b=os.read(fd,min(12288,s.st_size-offset))
 print(base64.b64encode(b).decode())
os.close(fd)
"""
def guest(args):
 result=qga({'execute':'guest-exec','arguments':{'path':'/usr/bin/python3','arg':['-c',program]+args,'capture-output':True}})
 pid=result['pid'];assert type(pid) is int and pid>0
 end=time.monotonic()+30
 while time.monotonic()<end:
  result=qga({'execute':'guest-exec-status','arguments':{'pid':pid}})
  if result.get('exited'):
   assert result.get('exitcode')==0 and not result.get('out-truncated') and not result.get('err-truncated')
   raw=base64.b64decode(result.get('out-data',''),validate=True);assert len(raw)<=48000
   return raw
  time.sleep(.05)
 raise RuntimeError('QGA report read timed out')
metadata=json.loads(guest([report,name,str(bound),'-1','']))
import hashlib
h=hashlib.sha256();total=0
while total<metadata['size']:
 raw=base64.b64decode(guest([report,name,str(bound),str(total),json.dumps(metadata['identity'])]).strip(),validate=True)
 assert 0<len(raw)<=12288;total+=len(raw);assert total<=metadata['size'];h.update(raw);sys.stdout.buffer.write(raw)
assert total==metadata['size'] and h.hexdigest()==metadata['sha256']
'''


class QGALabReader:
    def __init__(self, parent, vm, uuid):
        if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', vm):
            raise ValueError('Invalid exact lab VM name')
        if not re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',uuid):
            raise ValueError('Invalid pinned lab VM UUID')
        self.parent, self.vm, self.uuid = parent, vm, uuid

    def clock(self):
        raw = subprocess.check_output(self.parent.command(QGA_REMOTE, (self.vm, self.uuid, 'clock')), timeout=20)
        if not 0 < len(raw) < 64: raise ValueError('Invalid QGA clock response')
        return float(raw)

    def report_file(self, report_id, name, bound):
        if not re.fullmatch(r'service-split-[0-9a-f]{12}', report_id) or name not in ('result.json', 'checkpoint-gate-released.json') or not 0 < bound <= 32 << 20:
            raise ValueError('Invalid exact QGA report selection')
        return subprocess.check_output(self.parent.command(QGA_REMOTE, (self.vm, self.uuid, 'report', report_id, name, bound)), timeout=300)

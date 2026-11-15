python3 - <<'PY'
from pathlib import Path
import os,subprocess,secrets,json,time,hashlib,shutil,socket
assert os.geteuid()==0 and socket.gethostname()=='agents-cloud-m0-01'
name='ac-disposal-ns-preflight-'+secrets.token_hex(6)
work=Path('/opt/agents-cloud-lab')/name;work.mkdir(mode=0o700)
target=Path('/var/lib/agents-cloud')/name;target.mkdir(mode=0o700)
source=target/'source';fault=work/'fault';source.write_bytes(b'original-owned-preflight');fault.write_bytes(b'private-owned-preflight')
source.chmod(0o600);fault.chmod(0o600)
def call(*args):return subprocess.check_output(args,text=True).strip()
ns=None;mounted=False;started=False
try:
 assert call('systemctl','show',name+'.service','--property=LoadState','--value')=='not-found'
 subprocess.run(['systemd-run','--quiet','--collect','--unit',name,'--property=PrivateMounts=yes','--property=MemoryMax=64M','--property=CPUQuota=10%','--property=TasksMax=16','/bin/sleep','120'],check=True,capture_output=True);started=True
 pid=int(call('systemctl','show',name+'.service','--property=MainPID','--value'));assert pid>1
 ns=os.open('/proc/'+str(pid)+'/ns/mnt',os.O_RDONLY)
 inode=os.fstat(ns).st_ino;assert inode!=os.stat('/proc/1/ns/mnt').st_ino and inode!=os.stat('/proc/self/ns/mnt').st_ino
 rows=[x.split() for x in Path('/proc',str(pid),'mountinfo').read_text().splitlines()]
 cover=[r for r in rows if Path(r[4])==source or Path(r[4]) in source.parents];r=max(cover,key=lambda v:len(v[4]))
 def inside(*args):subprocess.run(['nsenter','--mount=/proc/self/fd/'+str(ns),'--',*map(str,args)],pass_fds=(ns,),check=True,capture_output=True)
 inside('mount','--make-private',r[4])
 rows=[x.split() for x in Path('/proc',str(pid),'mountinfo').read_text().splitlines()];matches=[v for v in rows if v[0]==r[0]];assert len(matches)==1 and not any(x.startswith('shared:') for x in matches[0][6:matches[0].index('-')])
 inside('mount','--bind',fault,source);mounted=True
 rows=[x.split() for x in Path('/proc',str(pid),'mountinfo').read_text().splitlines()];leaf=[r for r in rows if r[4]==str(source)];assert len(leaf)==1
 inherited=any(x.startswith('shared:') for x in leaf[0][6:leaf[0].index('-')]);mid=leaf[0][0]
 inside('mount','--make-private',source)
 rows=[x.split() for x in Path('/proc',str(pid),'mountinfo').read_text().splitlines()];leaf=[r for r in rows if r[4]==str(source)];assert len(leaf)==1 and leaf[0][0]==mid and not any(x.startswith('shared:') for x in leaf[0][6:leaf[0].index('-')])
 print(json.dumps({'bind_inherited_source_shared':inherited,'exact_leaf_id_preserved_after_private':True}))
 view=Path('/proc',str(pid),'root')/source.relative_to('/')
 assert view.read_bytes()==b'private-owned-preflight' and source.read_bytes()==b'original-owned-preflight'
 probe="import ctypes,errno,os,re,sys; assert os.uname().machine=='x86_64'; nr=int(re.search(r'#define __NR_openat2 ([0-9]+)',open('/usr/include/x86_64-linux-gnu/asm/unistd_64.h').read()).group(1)); H=type('H',(ctypes.Structure,),{'_fields_':[('flags',ctypes.c_uint64),('mode',ctypes.c_uint64),('resolve',ctypes.c_uint64)]}); h=H(os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0,1|4|8); lib=ctypes.CDLL(None,use_errno=True); d=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECTORY); r=lib.syscall(nr,d,sys.argv[2].encode(),ctypes.byref(h),ctypes.sizeof(h)); assert r==-1 and ctypes.get_errno()==errno.EXDEV; os.close(d)"
 inside('python3','-c',probe,target,source.name)

 inside('umount',source);mounted=False
 assert view.read_bytes()==b'original-owned-preflight' and source.read_bytes()==b'original-owned-preflight'
 print(json.dumps({'private_namespace_distinct':True,'target_propagation_nonshared':True,'fd_pinned_nsenter':True,'helper_view_only_mount':True,'exact_unmount_restored_source':True,'openat2_mount_boundary_refusal':True,'unit':name,'namespace_inode':inode}))
finally:
 if mounted and ns is not None:
  subprocess.run(['nsenter','--mount=/proc/self/fd/'+str(ns),'--','umount',str(source)],pass_fds=(ns,),check=True,capture_output=True)
 if ns is not None:os.close(ns)
 if started:subprocess.run(['systemctl','stop',name+'.service'],check=True,capture_output=True)
 assert source.read_bytes()==b'original-owned-preflight'
 shutil.rmtree(work);shutil.rmtree(target)
print(json.dumps({'owned_preflight_removed':not work.exists(),'unit_inactive':call('systemctl','show',name+'.service','--property=MainPID','--value')=='0'}))
PY

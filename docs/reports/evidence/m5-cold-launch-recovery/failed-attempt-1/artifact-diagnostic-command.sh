python3 - <<'PY'
from pathlib import Path
import os,stat,json,hashlib,subprocess,datetime
root=Path('/var/lib/agents-cloud/runs/managed-service-split-b31f7d0b49b4/runtime/fleet/5b9d2b318f618771df398023cb48711d')
work=root/'persistent-disks/5b9d2b318f618771df398023cb48711d'
rows=[]
for p in [work,*sorted(work.rglob('*'))]:
 s=p.lstat();row={'path':str(p.relative_to(work)),'mode':oct(stat.S_IMODE(s.st_mode)),'uid':s.st_uid,'gid':s.st_gid,'device':s.st_dev,'inode':s.st_ino,'kind':stat.S_IFMT(s.st_mode)}
 if p.parent==work and p.name in ('firecracker','jailer'):
  row['sha256']=hashlib.sha256(p.read_bytes()).hexdigest()
 rows.append(row)
pid=int(subprocess.check_output(['systemctl','show','agents-cloud-helper.service','--property=MainPID','--value'],text=True))
gids=None
if pid>1:
 fields=dict(line.split(':',1) for line in Path('/proc',str(pid),'status').read_text().splitlines() if ':' in line);gids=fields['Gid'].split()
print(json.dumps({'observed_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'helper_pid':pid,'helper_gids':gids,'target_tree':rows,'recovery_journal_exists':(root/'checkpoint-cold-launch-recovery').exists(),'read_only':True}))
PY

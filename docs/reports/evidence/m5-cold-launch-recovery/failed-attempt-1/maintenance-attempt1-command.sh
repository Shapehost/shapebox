python3 - <<'PY'
from pathlib import Path
import subprocess,json,time,urllib.request,ssl,hashlib
work=Path('/opt/agents-cloud-lab/service-split-b31f7d0b49b4');base=Path('/opt/agents-cloud-lab/cold-uncertain-e51e65dbb438');report=Path('/var/lib/agents-cloud/reports/service-split-b31f7d0b49b4')
original=(report/'result.json').read_bytes();saved=json.loads(original)
assert hashlib.sha256(original).hexdigest()=='33d663a41739089dc45d4bf256505e32cd9641b6a58c74f7b000c6b5d574e814'
assert saved['passed'] is False and saved['cleanup_verified'] is False
p=saved['linux_product_candidate']['prelaunch_refusal'];mid=p['machine_id'];project=p['refused_machine']['project_id'];cid=p['refusal']['probe']['resume']['manifest']['checkpoint_id']
proof=saved['linux_product_candidate']['cold_launch_recovery']['fault'];assert proof['helper_exit_verified'] and proof['microvm_exit_verified'] and proof['cgroup_empty']
assert Path('/proc/sys/kernel/random/boot_id').read_text().strip()==proof['prepared']['boot_id']
plan=json.loads((work/'apply-plan.json').read_text())
for unit,key in [('agents-cloud-helper.service','helper_unit'),('agents-cloud-node.service','node_unit')]:assert Path('/etc/systemd/system',unit).read_text()==plan[key]
assert not Path('/etc/systemd/system/agents-cloud-helper.service.d').exists()
assert hashlib.sha256((base/'bin/control-plane').read_bytes()).hexdigest()=='a666d0627f85af9c9f5616c366ef15147abcba085c48c23702376145d174b572'
origin=json.loads((work/'server.json').read_text())['external_origin'];context=ssl.create_default_context(cafile=str(work/'tls.pem'))
log=(report/'maintenance-control-plane.log').open('ab');process=subprocess.Popen([str(base/'bin/control-plane'),'--config',str(work/'server.json')],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
try:
 for _ in range(100):
  assert process.poll() is None,'Owned CP exited'
  try:
   with urllib.request.urlopen(origin+'/healthz',context=context,timeout=1) as r:
    if r.status==200:break
  except OSError:time.sleep(.1)
 else:raise RuntimeError('Owned CP startup timeout')
 common=['--origin',origin,'--ca-file',str(work/'tls.pem'),'--state-dir',str(work/'candidate-user-state'),'--project',project,'--timeout','60s']
 def cli(action,extra):
  r=subprocess.run([str(base/'bin/vmctl'),'user',action,*common,*extra],capture_output=True,timeout=65)
  assert r.returncode==0,'Maintenance CLI failed: '+action
  return json.loads(r.stdout)
 pending=cli('checkpoint-cold-status',['--machine',mid])['cold_recovery'];assert pending['launch_recovery_command'] and not pending.get('receipt')
 (report/'maintenance-recovery-admission.json').write_text(json.dumps(pending,indent=2)+'\n')
 subprocess.run(['systemctl','start','agents-cloud-helper.service','agents-cloud-node.service'],check=True,capture_output=True,timeout=60)
 for _ in range(240):
  recovered=cli('checkpoint-cold-status',['--machine',mid])['cold_recovery']
  if recovered.get('launch_recovery_receipt'):break
  time.sleep(1)
 else:raise RuntimeError('Typed launch recovery did not finish')
 receipt=recovered['launch_recovery_receipt'];assert receipt['executors_exited'] and receipt['resources_removed'] and receipt['artifacts_removed'] and receipt['process']==proof['launched']['process'] and receipt['helper']==proof['prepared']['helper']
 (report/'maintenance-recovery-completed.json').write_text(json.dumps(recovered,indent=2)+'\n')
 admission=cli('checkpoint-delete',['--machine',mid,'--request','maintenance-launch-source-b31f7d0b49b4'])
 (report/'maintenance-cleanup-admission.json').write_text(json.dumps(admission,indent=2)+'\n')
 for _ in range(240):
  current=cli('checkpoint',['--checkpoint',cid])
  if current['state']=='retired':break
  time.sleep(1)
 else:raise RuntimeError('Typed source cleanup did not finish')
 cleanup=current['cleanup_receipt'];assert cleanup['artifacts_removed'] and cleanup['command']['launch_recovery']==receipt
 out={'typed_cleanup_completed':True,'launch_recovery_receipt':receipt,'cleanup_receipt':cleanup,'original_result_sha256':hashlib.sha256(original).hexdigest(),'original_passed':False,'separate_maintenance':True}
 (report/'maintenance-product-cleanup.json').write_text(json.dumps(out,indent=2)+'\n');assert (report/'result.json').read_bytes()==original
 print(json.dumps({'typed_cleanup_completed':True,'operation_id':cleanup['command']['operation_id'],'original_result_unchanged':True}))
finally:
 subprocess.run(['systemctl','stop','agents-cloud-node.service','agents-cloud-helper.service'],capture_output=True,timeout=40)
 process.terminate()
 try:process.wait(timeout=10)
 except subprocess.TimeoutExpired:process.kill();process.wait()
 log.close()
PY

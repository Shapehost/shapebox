python3 - <<'PY'
from pathlib import Path
import subprocess,json,time,urllib.request,ssl,hashlib,secrets,sys
work=Path('/opt/agents-cloud-lab/service-split-312e13ac35b0');base=Path('/opt/agents-cloud-lab/cold-disposal-0aa3335b6ddd');report=Path('/var/lib/agents-cloud/reports/service-split-312e13ac35b0')
original=(report/'result.json').read_bytes();saved=json.loads(original);p=saved['linux_product_candidate']['prelaunch_refusal'];mid=p['machine_id'];project=p['refused_machine']['project_id'];cid=p['refusal']['probe']['resume']['manifest']['checkpoint_id']
assert saved['passed'] is False and saved['error']=='Cold call unresolved; retain private fault for inspection'
assert hashlib.sha256(original).hexdigest()=='03dda56074faa00dacd99b0bcd629f70671dee1d08a9341fd543e0ab73defd20'
plan=json.loads((work/'apply-plan.json').read_text())
for unit,key in [('agents-cloud-helper.service','helper_unit'),('agents-cloud-node.service','node_unit')]:assert Path('/etc/systemd/system',unit).read_text()==plan[key]
directory=Path('/etc/systemd/system/agents-cloud-helper.service.d');drop=directory/'90-owned-cold-disposal-namespace.conf'
assert subprocess.check_output(['systemctl','show','agents-cloud-helper.service','-p','MainPID','--value'],text=True).strip()=='0'
assert not Path('/proc/49698').exists()
assert list(directory.iterdir())==[drop] and drop.is_file() and not drop.is_symlink() and drop.stat().st_uid==0 and drop.read_bytes()==b'[Service]\nPrivateMounts=yes\n'
fault=work/'cold-disposal-fault-data'
assert fault.is_file() and not fault.is_symlink() and fault.stat().st_uid==0 and fault.read_bytes()==b'owned cold preparation mount-boundary fault\n'
sys.path.insert(0,str(base/'scripts/lab'))
from cold_disposal_fault import file_pin
root=Path('/var/lib/agents-cloud/runs/managed-service-split-312e13ac35b0')
expected=saved['linux_product_candidate']['cold_disposal']['fault']['original_source_pin']
candidates=[q for q in root.rglob('data.ext4') if q.stat().st_ino==expected[1] and q.stat().st_dev==expected[0]]
assert len(candidates)==1 and list(file_pin(candidates[0]))==expected
assert not any(str(candidates[0]) in line.split()[4:5] for line in Path('/proc/self/mountinfo').read_text().splitlines())
drop.unlink();directory.rmdir();fault.unlink()
subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)
assert hashlib.sha256((base/'bin/control-plane').read_bytes()).hexdigest()=='dd96f6360a0097c045e24dab6a4f59c0a8c16c05984581c4245753b543b56ccb'
origin=json.loads((work/'server.json').read_text())['external_origin'];context=ssl.create_default_context(cafile=str(work/'tls.pem'))
log=(report/'maintenance-control-plane.log').open('ab')
process=subprocess.Popen([str(base/'bin/control-plane'),'--config',str(work/'server.json')],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
try:
 for _ in range(100):
  assert process.poll() is None,'Owned control plane exited'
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
 disposal=cli('checkpoint-cold-dispose',['--machine',mid,'--request','maintenance-dispose-312e13ac35b0'])['cold_recovery']
 assert disposal['disposal_command'] and not disposal.get('receipt')
 (report/'maintenance-disposal-admission.json').write_text(json.dumps(disposal,indent=2)+'\n')
 subprocess.run(['systemctl','start','agents-cloud-helper.service'],check=True,capture_output=True,timeout=40)
 # Retire the interrupted qualification through its existing typed recovery.
 unit=Path('/etc/systemd/system/agents-cloud-node.service');unit_bytes=unit.read_text()
 recovery=unit_bytes.replace('Type=simple','Type=oneshot').replace(' run --ensure-enrolled ',' qualification-recover ').replace('Restart=on-failure','Restart=no')
 assert recovery!=unit_bytes and ' qualification-recover ' in recovery
 subprocess.run(['systemctl','stop','agents-cloud-node.service'],check=True,capture_output=True,timeout=40)
 try:
  unit.write_text(recovery);subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True,timeout=40)
  subprocess.run(['systemctl','reset-failed','agents-cloud-node.service'],capture_output=True,timeout=40)
  done=subprocess.run(['systemctl','start','agents-cloud-node.service'],capture_output=True,timeout=150)
  assert done.returncode==0,'Typed qualification recovery failed'
 finally:
  subprocess.run(['systemctl','stop','agents-cloud-node.service'],capture_output=True,timeout=40)
  unit.write_text(unit_bytes);subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True,timeout=40)
 assert not json.loads(Path('/var/lib/agents-cloud/service-agent/identity.json').read_text()).get('qualification')
 (report/'maintenance-qualification-recovery.json').write_text(json.dumps({'typed_qualification_recovery':True,'unit_restored':unit.read_text()==unit_bytes})+'\n')
 subprocess.run(['systemctl','start','agents-cloud-node.service'],check=True,capture_output=True,timeout=40)
 for _ in range(240):
  disposal=cli('checkpoint-cold-status',['--machine',mid])['cold_recovery']
  if disposal.get('disposal_receipt'):break
  time.sleep(1)
 else:raise RuntimeError('Typed disposal did not finish')
 assert disposal['disposal_receipt']['no_launch_verified'] and disposal['disposal_receipt']['artifacts_removed']
 (report/'maintenance-disposal-completed.json').write_text(json.dumps(disposal,indent=2)+'\n')
 # Stable maintenance key permits exact admission replay after interruption.
 admission=cli('checkpoint-delete',['--machine',mid,'--request','maintenance-disposed-source-312e13ac35b0'])
 (report/'maintenance-cleanup-admission.json').write_text(json.dumps(admission,indent=2)+'\n')
 for _ in range(240):
  current=cli('checkpoint',['--checkpoint',cid])
  if current['state']=='retired':break
  time.sleep(1)
 else:raise RuntimeError('Typed cleanup did not finish')
 receipt=current['cleanup_receipt'];assert receipt['artifacts_removed'] and receipt['command']['abort']==current['abort_receipt']
 out={'typed_cleanup_completed':True,'cleanup_receipt':receipt,'abort_receipt':current['abort_receipt'],'original_result_sha256':hashlib.sha256(original).hexdigest(),'original_passed':False,'separate_maintenance':True}
 (report/'maintenance-product-cleanup.json').write_text(json.dumps(out,indent=2)+'\n')
 assert (report/'result.json').read_bytes()==original
 print(json.dumps({'typed_cleanup_completed':True,'operation_id':receipt['command']['operation_id'],'original_result_unchanged':True}))
finally:
 subprocess.run(['systemctl','stop','agents-cloud-node.service','agents-cloud-helper.service'],capture_output=True,timeout=40)
 process.terminate()
 try:process.wait(timeout=10)
 except subprocess.TimeoutExpired:process.kill();process.wait()
 log.close()
PY

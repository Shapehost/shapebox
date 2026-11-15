python3 - <<'PY'
from pathlib import Path
import sys,json,subprocess,os,urllib.parse,re,shutil,hashlib,pwd,datetime
base=Path('/opt/agents-cloud-lab/cold-disposal-0aa3335b6ddd');work=Path('/opt/agents-cloud-lab/service-split-312e13ac35b0');report=Path('/var/lib/agents-cloud/reports/service-split-312e13ac35b0');original=(report/'result.json').read_bytes()
proof=json.loads((report/'maintenance-product-cleanup.json').read_text());assert proof['typed_cleanup_completed'] and hashlib.sha256(original).hexdigest()==proof['original_result_sha256']
plan=json.loads((work/'apply-plan.json').read_text());u=urllib.parse.urlsplit((work/'database.url').read_text().strip());o=urllib.parse.parse_qs(u.query);schema=o['search_path'][0];assert re.fullmatch('node_smoke_[0-9a-f]{12}',schema)
env=dict(os.environ,PGHOST=u.hostname,PGPORT=str(u.port or 5432),PGUSER=urllib.parse.unquote(u.username or ''),PGPASSWORD=urllib.parse.unquote(u.password or ''),PGDATABASE=u.path.lstrip('/'),PGOPTIONS='-c search_path='+schema,PGSSLMODE=o.get('sslmode',['prefer'])[0])
def sql(q):
 r=subprocess.run(['psql','-X','-A','-t','-q','-v','ON_ERROR_STOP=1','-c',q],env=env,capture_output=True,text=True,timeout=15);assert r.returncode==0,'Owned schema command failed';return r.stdout.strip()
assert sql('SELECT count(*) FROM machine_reservations WHERE released_at IS NULL')=='0'
assert sql('SELECT count(*) FROM machine_checkpoint_reservations WHERE released_at IS NULL')=='0'
assert sql('SELECT count(*) FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL OR disposal_receipt IS NULL')=='0'
sys.path.insert(0,str(base/'scripts/lab'))
from managed_forwarding_reboot import before_cleanup
before_cleanup({'work':work,'plan':plan,'BIN':base/'bin','report':report})
for name,key in [('agents-cloud-node.service','node_unit'),('agents-cloud-helper.service','helper_unit')]:
 unit=Path('/etc/systemd/system')/name
 assert unit.is_file() and not unit.is_symlink() and unit.stat().st_uid==0 and unit.read_text()==plan[key]
 unit.unlink()
for name in ['/opt/agents-cloud-services','/etc/agents-cloud-services']:
 path=Path(name);assert path.is_dir() and not path.is_symlink() and path.stat().st_uid==0;shutil.rmtree(path)
assert Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='0'
assert not subprocess.check_output(['ip','netns','list'],text=True).strip()
root=Path('/var/lib/agents-cloud/runs/managed-service-split-312e13ac35b0')
for name,uid in [('/var/lib/agents-cloud/service-agent',61002),('/var/lib/agents-cloud/service-install',0),('/var/lib/agents-cloud-node',0)]:
 p=Path(name);assert p.is_dir() and not p.is_symlink() and p.stat().st_uid==uid;shutil.rmtree(p)
subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)
subprocess.run(['systemctl','reset-failed','agents-cloud-node.service','agents-cloud-helper.service'],capture_output=True)
assert root.is_dir() and not root.is_symlink();shutil.rmtree(root)
assert pwd.getpwnam('agents-cloud').pw_uid==61002;subprocess.run(['userdel','agents-cloud'],check=True,capture_output=True)
subprocess.run(['groupdel','agents-cloud'],capture_output=True)
sql('DROP SCHEMA '+schema+' CASCADE')
shutil.rmtree(work)
assert (report/'result.json').read_bytes()==original
out={'completed_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'typed_product_cleanup_before_teardown':True,'all_cp_reservations_released_before_schema_disposal':True,'owned_fixture_removed':True,'original_result_unchanged':True,'original_result_sha256':hashlib.sha256(original).hexdigest(),'separate_maintenance':True,'forwarding':Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()}
(report/'maintenance-teardown.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out))
PY

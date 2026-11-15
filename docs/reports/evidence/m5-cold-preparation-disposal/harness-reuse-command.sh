set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/cold-disposal-8d547552b3b5
tar -xzf source.tar.gz
python3 - <<'VERIFY'
from pathlib import Path
import hashlib,json,shutil
old=Path('/opt/agents-cloud-lab/cold-disposal-0aa3335b6ddd')
root=Path.cwd()
a=json.loads((old/'source-sha256.json').read_text());b=json.loads((root/'source-sha256.json').read_text())
assert all(hashlib.sha256((old/p).read_bytes()).hexdigest()==h for p,h in a.items())
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in b.items())
changed=sorted(p for p in set(a)|set(b) if a.get(p)!=b.get(p))
assert changed==['scripts/lab/cold_disposal_fault.py','scripts/lab/test_cold_disposal_fixture.py']
pins={"control-plane": "dd96f6360a0097c045e24dab6a4f59c0a8c16c05984581c4245753b543b56ccb", "node-agent": "09b0f26ec0ed4acc7effacf10754a2205c1678c3f8ecc5a59bac6f4b21d2a5a4", "vmctl": "6d0a8205c89190c93fab99df6b6eff34a543b5f542644910a5222df701d7c516", "guest-agent": "0b4f16b0aa7f83f89d6ff130e5d70b2b6a7886f2ff1ca260c043fbc11d3d53ce"}
(root/'bin').mkdir(mode=0o700)
for name,sha in pins.items():
 assert hashlib.sha256((old/'bin'/name).read_bytes()).hexdigest()==sha
 shutil.copy2(old/'bin'/name,root/'bin'/name)
 assert hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha
print(json.dumps({'verified_source_files':len(b),'changed_files':changed,'verified_reused_binaries':pins}))
VERIFY
python3 -m unittest discover -s scripts/lab -p 'test_cold_disposal_fixture.py'
python3 -m py_compile scripts/lab/cold_disposal_fault.py scripts/lab/test_cold_disposal_fixture.py

set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/cold-recovery-83cf08d4b1ff
tar -xzf source.tar.gz
python3 - <<'VERIFY'
from pathlib import Path
import hashlib,json,shutil
old=Path('/opt/agents-cloud-lab/cold-recovery-9a191e7b8ed7')
root=Path.cwd()
a=json.loads((old/'source-sha256.json').read_text());b=json.loads((root/'source-sha256.json').read_text())
assert all(hashlib.sha256((old/p).read_bytes()).hexdigest()==h for p,h in a.items())
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in b.items())
changed=sorted(p for p in set(a)|set(b) if a.get(p)!=b.get(p))
assert changed==['scripts/lab/cold_recovery_fixture.py','scripts/lab/linux_product_fixture.py','scripts/lab/prelaunch_refusal_fixture.py']
pins={
  "control-plane": "e00909823203a07ff0ef8628c76809e0d2372153bba68f616fd5ea9c0bcea8f3",
  "node-agent": "714931f685b0e0274305bd92078d563eef9e17ae60d4c9fe4de6c942d130e912",
  "vmctl": "d2ccb17e63d8a9ed4e29254e4abd5d826c180fd5e0f75f2da85d7fcb2dadf26f",
  "guest-agent": "0b4f16b0aa7f83f89d6ff130e5d70b2b6a7886f2ff1ca260c043fbc11d3d53ce"
}

(root/'bin').mkdir(mode=0o700)
for name,sha in pins.items():
 assert hashlib.sha256((old/'bin'/name).read_bytes()).hexdigest()==sha
 shutil.copy2(old/'bin'/name,root/'bin'/name)
 assert hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha
print(json.dumps({'verified_source_files':len(b),'changed_files':changed,'verified_reused_binaries':pins}))
VERIFY
python3 -m unittest discover -s scripts/lab -p 'test_prelaunch_refusal_fixture.py'
python3 -m py_compile scripts/lab/cold_recovery_fixture.py scripts/lab/linux_product_fixture.py scripts/lab/prelaunch_refusal_fixture.py

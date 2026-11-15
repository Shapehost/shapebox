set -euo pipefail
cd /opt/agents-cloud-lab/prelaunch-refusal-3ced0389a51c
tar -xzf source.tar.gz
python3 - <<'CHECK'
from pathlib import Path
import json,hashlib,shutil
new=Path.cwd();old=Path('/opt/agents-cloud-lab/prelaunch-refusal-7dc11b066d47');pins={'control-plane': 'aad54c23445f1c640a78f333b6e68fac82f90a1bc10e2c8e7daf7c6489e4547e', 'node-agent': '69564c1d986f5f59d72c2a5b601f97d421c5a6dc6cb0afd600c3aa9c382c55f5', 'vmctl': '6b897c181c4418add852141fae1e022bea487ba2f24bf527f14af3e8f9e28fad', 'guest-agent': '0b4f16b0aa7f83f89d6ff130e5d70b2b6a7886f2ff1ca260c043fbc11d3d53ce'}
m=json.loads((new/'source-sha256.json').read_text());prior=json.loads((old/'source-sha256.json').read_text())
assert all(hashlib.sha256((new/p).read_bytes()).hexdigest()==h for p,h in m.items())
assert all(hashlib.sha256((old/p).read_bytes()).hexdigest()==h for p,h in prior.items())
assert {p for p in m if m[p]!=prior.get(p)}=={'scripts/lab/prelaunch_refusal_fixture.py','scripts/lab/service_split_smoke.py','scripts/lab/test_prelaunch_refusal_fixture.py'}
(new/'bin').mkdir(mode=0o700)
for name,h in pins.items():
 assert hashlib.sha256((old/'bin'/name).read_bytes()).hexdigest()==h
 shutil.copy2(old/'bin'/name,new/'bin'/name)
 assert hashlib.sha256((new/'bin'/name).read_bytes()).hexdigest()==h
print('verified_unchanged_product_and_four_reused_binary_pins',len(m))
CHECK
python3 -m unittest discover -s scripts/lab -p test_prelaunch_refusal_fixture.py

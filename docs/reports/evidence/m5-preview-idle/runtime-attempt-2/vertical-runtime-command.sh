set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/idle-preview-3552310f6359
set -a
. /opt/agents-cloud-lab/secrets/postgres-test.env
set +a
python3 - <<'RUN'
import sys,pathlib,hashlib,json
root=pathlib.Path.cwd()
pins={"control-plane": "4adaf650486f21729eb7c0327b03e4957be57614e85985deb05b76df8b0a4cfc", "guest-agent": "a8132a916c786c39c95e791da1b72b2a4d29827e6385bb6b2fffcfa1ec02f9d1", "node-agent": "66b5ec2348d2b2e39157f27bd22c4df68ba3840fd63cee2f81801a12acd047c9", "preview-http-fixture": "70365ca0cb871d6296893f09817ba3597e0dfb039fc1c987d37c3e179e1d1064", "vmctl": "779b3b0a03ca550e943f3f506c9c570d54c4e43b9b8a9041221e82ee97796c0a"}

assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
m=json.loads((root/'source-sha256.json').read_text())
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_before_runtime',len(m),flush=True)
sys.path.insert(0,str(root/'scripts/lab'))
import service_split_smoke as lab
lab.BIN=root/'bin'
sys.argv=['service_split_smoke.py','--runtime-install-policy','--linux-product-candidate','/var/lib/agents-cloud/linux-images/candidate-MKTfI9xs','--managed-checkpoint','--preview-idle','--snapshot-initrd','/opt/agents-cloud-lab/snapshot-bin/guest-initramfs-v2.cpio']
lab.main()
assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
print('verified_binary_pins_after_runtime',len(pins),flush=True)
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_after_runtime',len(m),flush=True)
RUN

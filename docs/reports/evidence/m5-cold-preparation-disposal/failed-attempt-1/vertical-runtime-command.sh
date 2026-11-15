set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/cold-disposal-0aa3335b6ddd
set -a
. /opt/agents-cloud-lab/secrets/postgres-test.env
set +a
python3 - <<'RUN'
import sys,pathlib,hashlib,json
root=pathlib.Path.cwd()
pins={"control-plane": "dd96f6360a0097c045e24dab6a4f59c0a8c16c05984581c4245753b543b56ccb", "node-agent": "09b0f26ec0ed4acc7effacf10754a2205c1678c3f8ecc5a59bac6f4b21d2a5a4", "vmctl": "6d0a8205c89190c93fab99df6b6eff34a543b5f542644910a5222df701d7c516", "guest-agent": "0b4f16b0aa7f83f89d6ff130e5d70b2b6a7886f2ff1ca260c043fbc11d3d53ce"}
assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
m=json.loads((root/'source-sha256.json').read_text())
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_before_runtime',len(m),flush=True)
sys.path.insert(0,str(root/'scripts/lab'))
import service_split_smoke as lab
lab.BIN=root/'bin'
sys.argv=['service_split_smoke.py','--runtime-install-policy','--linux-product-candidate','/var/lib/agents-cloud/linux-images/candidate-HFaai4vp','--managed-checkpoint','--checkpoint-prelaunch-refusal','--checkpoint-cold-recovery','--checkpoint-cold-disposal','--snapshot-initrd','/opt/agents-cloud-lab/snapshot-bin/guest-initramfs-v2.cpio']
lab.main()
assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
print('verified_binary_pins_after_runtime',len(pins),flush=True)
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_after_runtime',len(m),flush=True)
RUN

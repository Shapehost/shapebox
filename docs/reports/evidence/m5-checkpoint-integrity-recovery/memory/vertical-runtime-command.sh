set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/checkpoint-integrity-cef1bf727c62
set -a
. /opt/agents-cloud-lab/secrets/postgres-test.env
set +a
python3 - <<'RUN'
import sys,pathlib,hashlib,json
root=pathlib.Path.cwd()
pins={
  "control-plane": "ed74aa9f92e8d7d0bb4be806cd4431286f5181f80ee0df4cf1bb36e85f706b43",
  "node-agent": "75a099b29a7ebbe10d9013a847f59100745c3136e16c5c86adc741d21de16578",
  "vmctl": "f3c890ee326b9b8d85f8f1486a348e320672bbc7d74e5f6c487a960a289b7ed6",
  "guest-agent": "0b4f16b0aa7f83f89d6ff130e5d70b2b6a7886f2ff1ca260c043fbc11d3d53ce"
}

assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
m=json.loads((root/'source-sha256.json').read_text())
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_before_runtime',len(m),flush=True)
sys.path.insert(0,str(root/'scripts/lab'))
import service_split_smoke as lab
lab.BIN=root/'bin'
sys.argv=['service_split_smoke.py','--runtime-install-policy','--linux-product-candidate','/var/lib/agents-cloud/linux-images/candidate-HFaai4vp','--managed-checkpoint','--checkpoint-prelaunch-refusal','--checkpoint-cold-recovery','--checkpoint-integrity-recovery','memory','--snapshot-initrd','/opt/agents-cloud-lab/snapshot-bin/guest-initramfs-v2.cpio']
lab.main()
assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
print('verified_binary_pins_after_runtime',len(pins),flush=True)
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_after_runtime',len(m),flush=True)
RUN

set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/prelaunch-refusal-2b3bf65c5748
set -a
. /opt/agents-cloud-lab/secrets/postgres-test.env
set +a
python3 - <<'RUN'
import sys,pathlib,hashlib,json
root=pathlib.Path.cwd()
pins={
  "control-plane": "aad54c23445f1c640a78f333b6e68fac82f90a1bc10e2c8e7daf7c6489e4547e",
  "node-agent": "69564c1d986f5f59d72c2a5b601f97d421c5a6dc6cb0afd600c3aa9c382c55f5",
  "vmctl": "6b897c181c4418add852141fae1e022bea487ba2f24bf527f14af3e8f9e28fad",
  "guest-agent": "0b4f16b0aa7f83f89d6ff130e5d70b2b6a7886f2ff1ca260c043fbc11d3d53ce"
}
assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
m=json.loads((root/'source-sha256.json').read_text())
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_before_runtime',len(m),flush=True)
sys.path.insert(0,str(root/'scripts/lab'))
import service_split_smoke as lab
lab.BIN=root/'bin'
sys.argv=['service_split_smoke.py','--runtime-install-policy','--linux-product-candidate','/var/lib/agents-cloud/linux-images/candidate-HFaai4vp','--managed-checkpoint','--checkpoint-prelaunch-refusal','--snapshot-initrd','/opt/agents-cloud-lab/snapshot-bin/guest-initramfs-v2.cpio']
lab.main()
assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
print('verified_binary_pins_after_runtime',len(pins),flush=True)
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_after_runtime',len(m),flush=True)
RUN

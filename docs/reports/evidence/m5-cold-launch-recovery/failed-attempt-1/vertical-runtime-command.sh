set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/cold-uncertain-e51e65dbb438
set -a
. /opt/agents-cloud-lab/secrets/postgres-test.env
set +a
python3 - <<'RUN'
import sys,pathlib,hashlib,json
root=pathlib.Path.cwd()
pins={
  "control-plane": "a666d0627f85af9c9f5616c366ef15147abcba085c48c23702376145d174b572",
  "node-agent": "f2cb1941afba0663c1734727b511a220d7badb1059f92552ce5abd395ce31755",
  "vmctl": "c32d9bf6dd3d5835319f7123f8fede15d86655f6afb2756638c6310f9da27505",
  "guest-agent": "0b4f16b0aa7f83f89d6ff130e5d70b2b6a7886f2ff1ca260c043fbc11d3d53ce"
}

assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
m=json.loads((root/'source-sha256.json').read_text())
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_before_runtime',len(m),flush=True)
sys.path.insert(0,str(root/'scripts/lab'))
import service_split_smoke as lab
lab.BIN=root/'bin'
sys.argv=['service_split_smoke.py','--runtime-install-policy','--linux-product-candidate','/var/lib/agents-cloud/linux-images/candidate-HFaai4vp','--managed-checkpoint','--checkpoint-prelaunch-refusal','--checkpoint-cold-recovery','--checkpoint-cold-launch-recovery','--snapshot-initrd','/opt/agents-cloud-lab/snapshot-bin/guest-initramfs-v2.cpio']
lab.main()
assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
print('verified_binary_pins_after_runtime',len(pins),flush=True)
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_after_runtime',len(m),flush=True)
RUN

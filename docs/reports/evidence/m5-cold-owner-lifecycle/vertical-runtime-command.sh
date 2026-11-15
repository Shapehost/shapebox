set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/cold-lifecycle-6148a2032aac
set -a
. /opt/agents-cloud-lab/secrets/postgres-test.env
set +a
python3 - <<'RUN'
import sys,pathlib,hashlib,json
root=pathlib.Path.cwd()
pins={
  "control-plane": "c3f1004ceef6d9226fb0e7aced29d0fdd5dcba5723d65e44522cf3ca2b1a0131",
  "node-agent": "8518c97834fc31aa197d51000befe9ef2a649e50d0a1b57089a08fa0c5237089",
  "vmctl": "18963deb0cd48ef2effbe3295dceb0e0d0c6f34e9cbc85eb62f4573f91b078e0",
  "guest-agent": "0b4f16b0aa7f83f89d6ff130e5d70b2b6a7886f2ff1ca260c043fbc11d3d53ce"
}

assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
m=json.loads((root/'source-sha256.json').read_text())
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_before_runtime',len(m),flush=True)
sys.path.insert(0,str(root/'scripts/lab'))
import service_split_smoke as lab
lab.BIN=root/'bin'
sys.argv=['service_split_smoke.py','--runtime-install-policy','--linux-product-candidate','/var/lib/agents-cloud/linux-images/candidate-HFaai4vp','--managed-checkpoint','--checkpoint-prelaunch-refusal','--checkpoint-cold-recovery','--checkpoint-cold-lifecycle','--snapshot-initrd','/opt/agents-cloud-lab/snapshot-bin/guest-initramfs-v2.cpio']
lab.main()
assert all(hashlib.sha256((root/'bin'/name).read_bytes()).hexdigest()==sha for name,sha in pins.items())
print('verified_binary_pins_after_runtime',len(pins),flush=True)
assert all(hashlib.sha256((root/p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files_after_runtime',len(m),flush=True)
RUN

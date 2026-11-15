set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/idle-preview-21481528ee7b
tar -xzf source.tar.gz
python3 - <<'VERIFY'
import json,hashlib,pathlib
m=json.loads(pathlib.Path('source-sha256.json').read_text())
assert all(hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files',len(m))
VERIFY
export PATH=/opt/agents-cloud-lab/toolchains/go1.27.3/bin:$PATH
export GOPATH=/opt/agents-cloud-lab/idle-preview-21481528ee7b/go-work
export GOMODCACHE=/opt/agents-cloud-lab/checkpoint-ownership-4873b3ae6f23/go-mod-cache
export GOCACHE=/opt/agents-cloud-lab/checkpoint-ownership-4873b3ae6f23/go-build-cache
export GOMAXPROCS=2 GOENV=off GOWORK=off GOTOOLCHAIN=local
export AGENTS_CHECKPOINT_TEST_PARENT=/var/lib/agents-cloud/checkpoint-collection-c44ff124
install -d -m 0700 bin
for name in control-plane node-agent vmctl; do
 CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/$name ./cmd/$name
done
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/guest-agent ./cmd/guest-agent
python3 - <<'FLAGS'
import subprocess,pathlib
r=subprocess.run(['bin/guest-agent','-help'],capture_output=True,text=True)
help_text=r.stdout+r.stderr
assert r.returncode==0 and all(flag in help_text for flag in ('-preview','-preview-ports','-firecracker-shutdown','-file-stream','-desktop'))
pathlib.Path('bin/guest-agent.flags.txt').write_text(help_text)
print('current_full_guest_roles_verified')
FLAGS
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/preview-http-fixture ./scripts/lab/preview-http-fixture
sha256sum bin/control-plane bin/node-agent bin/vmctl bin/guest-agent bin/preview-http-fixture
python3 - <<'CANDIDATE'
import pathlib,hashlib,json
candidate=pathlib.Path('/var/lib/agents-cloud/linux-images/candidate-MKTfI9xs')
for name in ('guest-agent','preview-http-fixture'):
 assert hashlib.sha256((candidate/name).read_bytes()).hexdigest()==hashlib.sha256((pathlib.Path('bin')/name).read_bytes()).hexdigest()
rows={line.split()[1].lstrip('*'):line.split()[0] for line in (candidate/'SHA256SUMS').read_text().splitlines()}
for name in ('root.ext4','data.ext4'):
 with (candidate/name).open('rb') as stream:assert hashlib.file_digest(stream,'sha256').hexdigest()==rows[name]
print('existing_full_guest_candidate_pins_unchanged; fresh workspace remains required by runtime')
CANDIDATE

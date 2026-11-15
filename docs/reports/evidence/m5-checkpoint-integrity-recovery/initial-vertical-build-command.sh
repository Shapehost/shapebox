set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/checkpoint-integrity-40888a01736c
tar -xzf source.tar.gz
python3 - <<'VERIFY'
import json,hashlib,pathlib
m=json.loads(pathlib.Path('source-sha256.json').read_text())
assert all(hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files',len(m))
VERIFY
export PATH=/opt/agents-cloud-lab/toolchains/go1.27.3/bin:$PATH
export GOPATH=/opt/agents-cloud-lab/checkpoint-integrity-40888a01736c/go-work
export GOMODCACHE=/opt/agents-cloud-lab/checkpoint-ownership-4873b3ae6f23/go-mod-cache
export GOCACHE=/opt/agents-cloud-lab/checkpoint-ownership-4873b3ae6f23/go-build-cache
export GOMAXPROCS=2 GOENV=off GOWORK=off GOTOOLCHAIN=local
export AGENTS_CHECKPOINT_TEST_PARENT=/var/lib/agents-cloud/checkpoint-collection-c44ff124
python3 -m unittest discover -s scripts/lab -p 'test_checkpoint_integrity_fixture.py'
python3 -m unittest discover -s scripts/lab -p 'test_cold_lifecycle_fixture.py'
python3 -m unittest discover -s scripts/lab -p 'test_cold_disposal_fixture.py'
python3 -m unittest discover -s scripts/lab -p 'test_prelaunch_refusal_fixture.py'
python3 -m unittest discover -s scripts/lab -p 'test_managed_checkpoint*.py'
go test -race ./internal/checkpoint -count=1 -v
go test -race ./internal/hostruntime ./internal/localhelper ./internal/executiongrant ./internal/nodeclient ./internal/serviceinstall -run 'Integrity|Forwarding|Shutdown|Checkpoint|Cold|Restart|Suspend|Prelaunch|Preclaim|Abort|Refusal|Collected.*Drain|DeadResume|RecoveryNeverConfusesReusedProcessIdentity|Lifecycle' -count=1 -v
go vet ./internal/checkpoint ./internal/hostruntime ./internal/localhelper ./internal/executiongrant ./internal/nodeclient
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
sha256sum bin/control-plane bin/node-agent bin/vmctl bin/guest-agent
python3 - <<'CANDIDATE'
from pathlib import Path
import hashlib
p=Path('/var/lib/agents-cloud/linux-images/candidate-HFaai4vp')
assert hashlib.sha256((p/'guest-agent').read_bytes()).hexdigest()==hashlib.sha256(Path('bin/guest-agent').read_bytes()).hexdigest()
rows={x.split()[1].lstrip('*'):x.split()[0] for x in (p/'SHA256SUMS').read_text().splitlines()}
for name in ('root.ext4','data.ext4'):
 with (p/name).open('rb') as f: assert hashlib.file_digest(f,'sha256').hexdigest()==rows[name]
print('verified_unchanged_full_guest_candidate')
CANDIDATE

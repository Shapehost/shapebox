set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/idle-preview-3552310f6359
tar -xzf source.tar.gz
python3 - <<'VERIFY'
import json,hashlib,pathlib
m=json.loads(pathlib.Path('source-sha256.json').read_text())
assert all(hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()==h for p,h in m.items())
print('verified_source_files',len(m))
VERIFY
export PATH=/opt/agents-cloud-lab/toolchains/go1.27.3/bin:$PATH
export GOPATH=/opt/agents-cloud-lab/idle-preview-3552310f6359/go-work
export GOMODCACHE=/opt/agents-cloud-lab/checkpoint-ownership-4873b3ae6f23/go-mod-cache
export GOCACHE=/opt/agents-cloud-lab/checkpoint-ownership-4873b3ae6f23/go-build-cache
export GOMAXPROCS=2 GOENV=off GOWORK=off GOTOOLCHAIN=local
export AGENTS_CHECKPOINT_TEST_PARENT=/var/lib/agents-cloud/checkpoint-collection-c44ff124
# Go socket race and vet passed at4635249; only Python test changed.
python3 -m unittest discover -s scripts/lab -p 'test_preview_*.py'
install -d -m 0700 bin
for name in control-plane node-agent vmctl; do
 CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/$name ./cmd/$name
done
go test -race ./internal/guestprotocol -run 'TestClock|TestShutdownReadyCapability' -count=1 -v
go test -race ./internal/hostruntime -run 'TestCheckpointClock' -count=1 -v
go test -race ./internal/guestpreviewbridge -count=1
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
bash scripts/lab/build-linux-rootfs.sh bin/guest-agent --preview --preview-fixture bin/preview-http-fixture

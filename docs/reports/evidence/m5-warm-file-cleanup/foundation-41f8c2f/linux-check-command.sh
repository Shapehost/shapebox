set -euo pipefail
test "$(hostname)" = agents-cloud-m0-01
cd /opt/agents-cloud-lab/warm-file-cleanup-41f8c2f1dead
tar -xzf source.tar.gz
python3 - <<'VERIFY'
from pathlib import Path
import json,hashlib
m=json.loads(Path('source-sha256.json').read_text());assert all(hashlib.sha256(Path(p).read_bytes()).hexdigest()==h for p,h in m.items());print('verified_source_files_before',len(m))
VERIFY
export PATH=/opt/agents-cloud-lab/toolchains/go1.27.3/bin:$PATH
export GOPATH=/opt/agents-cloud-lab/warm-file-cleanup-41f8c2f1dead/go-work
export GOMODCACHE=/opt/agents-cloud-lab/checkpoint-ownership-4873b3ae6f23/go-mod-cache
export GOCACHE=/opt/agents-cloud-lab/checkpoint-ownership-4873b3ae6f23/go-build-cache
export GOMAXPROCS=2 GOENV=off GOWORK=off GOTOOLCHAIN=local
export AGENTS_CHECKPOINT_TEST_PARENT=/var/lib/agents-cloud/checkpoint-collection-c44ff124
go test -race ./internal/guestfilestream ./internal/executiongrant ./internal/hostruntime ./internal/localhelper ./internal/filestreamrelay ./internal/nodeclient -run 'Warm|FileStream|Engine' -count=1 -v
go vet ./internal/guestfilestream ./internal/executiongrant ./internal/hostruntime ./internal/localhelper ./internal/filestreamrelay ./internal/nodeclient
python3 - <<'VERIFY'
from pathlib import Path
import json,hashlib
m=json.loads(Path('source-sha256.json').read_text());assert all(hashlib.sha256(Path(p).read_bytes()).hexdigest()==h for p,h in m.items());print('verified_source_files_after',len(m))
VERIFY

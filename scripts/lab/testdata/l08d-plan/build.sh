#!/bin/bash
# Reproduce the private guest diagnostic from its original clean dependency tree.
set -euo pipefail
umask 077
if [[ $# != 1 ]]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
rev=ee32dee60912ed2422a58d27bf6ab55bca4196c1
export GOWORK=off GOENV=off GOTOOLCHAIN=local GOFLAGS= GOPROXY=off CGO_ENABLED=0 GOMAXPROCS=2
test "$(go env GOVERSION)" = go1.27.3
(cd "$here" && echo '440ba20688556290d8935c83beef53f28a94826bf9834790798580a51e287899  main.go' | shasum -a 256 -c -)
mkdir -- "$1"
out=$(cd "$1" && pwd)
git -C "$repo" worktree add --detach "$out/src" "$rev"
trap 'git -C "$repo" worktree remove "$out/src"' EXIT
cd "$out/src"
test "$(git rev-parse HEAD)" = "$rev"
test -z "$(git status --porcelain --ignored)"
python3 - "$here" "$out" <<'PY'
import json
from pathlib import Path
import sys

here, out = map(Path, sys.argv[1:])
target = out / "src/cmd/private-teardown-plan"
overlay = {str(target / "main.go"): str(here / "main.go")}
(out / "build.json").write_text(json.dumps({"Replace": overlay}))
overlay[str(target / "main_test.go")] = str(here / "main_test.go")
(out / "test.json").write_text(json.dumps({"Replace": overlay}))
PY
# vet needs a physical directory even when all files come from the overlay.
mkdir cmd/private-teardown-plan
go test -count=1 -mod=readonly -overlay "$out/test.json" ./cmd/private-teardown-plan
export GOOS=linux GOARCH=amd64 GOAMD64=v1
go vet -mod=readonly -overlay "$out/build.json" ./cmd/private-teardown-plan
for name in plan-a plan-b; do
    go build -mod=readonly -trimpath -buildvcs=true -overlay "$out/build.json" -o "$out/$name" ./cmd/private-teardown-plan
done
test -z "$(git status --porcelain --ignored)"
cd "$out"
cmp plan-a plan-b
echo 'fe2060f4ae4a79c1cf7966642ce35ff3dcb6dcf9a3b64a7da8cf2b875b7f4370  plan-a' | shasum -a 256 -c -
go version -m plan-a > buildinfo.txt
grep -F "vcs.revision=$rev" buildinfo.txt
grep -F 'vcs.modified=false' buildinfo.txt
go tool nm plan-a > symbols.txt
grep -Fq 'nodeteardown.Build' symbols.txt
if grep -E 'nodeteardown\.(Apply|Verify|WritePlanFile)|serviceinstall\.Apply' symbols.txt; then
    exit 2
fi

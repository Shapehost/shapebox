#!/usr/bin/env bash
# Exercise real Linux mount aliases with a disposable Docker volume.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
context=${1:?pass the name of a local Docker context}
[[ $# == 1 && $context =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]]
# Resolve once, then use an empty client configuration on that local socket.
endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
[[ $endpoint == unix:///* && -S ${endpoint#unix://} ]]
for name in $(compgen -e); do
  case "$name" in PG*|DOCKER_*|SHAPEBOX_TEST_*) unset "$name";; esac
done
image=alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
tmp=$(mktemp -d /tmp/sb-alias.XXXXXXXX)
engine() { docker --config "$tmp/docker" --host "$endpoint" "$@"; }
volume=""
cleanup() {
  local failed=0
  if [[ -n $volume ]]; then
    engine volume rm "$volume" >/dev/null || failed=1
  fi
  rm -rf "$tmp"
  return "$failed"
}
trap cleanup EXIT
mkdir "$tmp/docker"
arch=$(engine image inspect "$image" --format '{{.Architecture}}')
[[ $arch == amd64 || $arch == arm64 ]]
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$tmp/review" ./internal/nodeteardown

volume=$(engine volume create)
[[ $volume =~ ^[0-9a-f]{64}$ ]]
run() {
  engine run --rm --pull=never --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --memory 512m --cpus 1 \
    --mount "type=volume,source=$volume,target=/fixture,volume-nocopy" "$@"
}
# A literal nonbreaking space in the mount root must not shift field five.
source_dir=$(printf 'outside\302\240/sub')
run -e SOURCE_DIR="$source_dir" "$image" sh -ec 'cd /fixture; mkdir -p original/child data optional/child opt workspace outside extra/nested "$SOURCE_DIR"'
run -i --tmpfs /tmp:exec,size=128m \
  --mount "type=volume,source=$volume,target=/fixture/data,volume-subpath=original,volume-nocopy" \
  --mount "type=volume,source=$volume,target=/fixture/opt,volume-subpath=optional,volume-nocopy" \
  --mount "type=volume,source=$volume,target=/fixture/extra/nested,volume-subpath=$source_dir,volume-nocopy" \
  -e SHAPEBOX_TEST_INVENTORY_ALIASES=1 "$image" sh -ec '
    cat >/tmp/review
    chmod 700 /tmp/review
    find /fixture -print | sort >/tmp/before
    /tmp/review -test.run "^TestInventoryOutputBindAliases$" -test.v -test.count=3 >/tmp/report || { cat /tmp/report; exit 1; }
    cat /tmp/report
    test "$(grep -c "^--- PASS: TestInventoryOutputBindAliases " /tmp/report)" = 3
    ! grep -q "SKIP" /tmp/report || exit 1
    find /fixture -print | sort >/tmp/after
    cmp /tmp/before /tmp/after
    find /fixture ! -type d >/tmp/entries
    test ! -s /tmp/entries
  ' <"$tmp/review"

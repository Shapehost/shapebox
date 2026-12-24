#!/usr/bin/env bash
# The rollback diagnostic must refuse without a running service manager.
# Use a fresh container with no host bind mounts or network for each run.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
context=${1:?pass the name of a local Docker context}
[[ $# == 1 && $context =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]]
endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
[[ $endpoint == unix:///* && -S ${endpoint#unix://} ]]
for name in $(compgen -e); do
  case "$name" in DOCKER_*|SHAPEBOX_TEST_*) unset "$name";; esac
done
image=alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
tmp=$(mktemp -d "${SHAPEBOX_SCRATCH:-/tmp}/sb-rollback.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/docker"
engine() { docker --config "$tmp/docker" --host "$endpoint" "$@"; }
arch=$(engine image inspect "$image" --format '{{.Architecture}}')
[[ $arch == amd64 || $arch == arm64 ]]
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -tags integration -c -o "$tmp/review.test" ./internal/serviceinstall
COPYFILE_DISABLE=1 tar -C "$tmp" -cf - review.test |
  engine run --rm --init --pull=never --network none --read-only --memory 512m --pids-limit 128 \
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges \
    --tmpfs /tmp:exec,nosuid,nodev,size=160m,mode=0700 --tmpfs /root:nosuid,nodev,size=64m,mode=0700 \
    --tmpfs /opt:nosuid,nodev,size=8m,mode=0700 --tmpfs /etc:nosuid,nodev,size=8m,mode=0700 \
    -e TMPDIR=/root -e HOME=/root -e SHAPEBOX_TEST_ISOLATED_ROLLBACK=1 -i "$image" sh -ec '
      cd /tmp
      tar xf -
      chmod 0700 review.test
      head -c 16 /dev/urandom | od -An -tx1 | tr -d " " > /etc/machine-id
      exec ./review.test -test.run="^TestRollbackEntryUnavailable$" -test.v -test.timeout=30s
    ' | tee "$tmp/result"
grep -q '^--- PASS: TestRollbackEntryUnavailable (' "$tmp/result"
for name in forwarding_directory forwarding_completion units config available; do
  grep -Eq "^[[:space:]]+--- PASS: TestRollbackEntryUnavailable/$name [(]" "$tmp/result"
done

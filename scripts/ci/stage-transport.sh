#!/usr/bin/env bash
# Keep the real process namespace and /proc checks, with disposable roots.
set -euo pipefail
image=mirror.gcr.io/library/golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
docker run --rm --tmpfs /tmp:exec,size=4g \
  -v "$GITHUB_WORKSPACE:/src:ro" -w /src -v "$out:/out" \
  -e GOTOOLCHAIN=local -e GOFLAGS=-mod=readonly "$image" \
  bash -euo pipefail -c '
    sh scripts/ci/check-cpu-only.sh
    go test -buildvcs=false -c -o /out/probe ./internal/serviceinstall
    chmod 0555 /out/probe'

# No checkout, Docker socket, service manager, database or credentials.
# The init process ensures the launcher is not PID 1.
# Require the parent lifecycle here as well as in the unit container.
# Restrict the opt-in node probe to the supervised tests below.
docker run --pull=never --rm --init --read-only --network none \
  --tmpfs /tmp:exec,size=4g,mode=0700 \
  --tmpfs /opt:size=4m,mode=0755 \
  --tmpfs /etc/systemd/system:size=4m,mode=0755 \
  --tmpfs /etc/shapebox-services:size=4m,mode=0700 \
  -v "$out/probe:/probe:ro" \
  -v "$GITHUB_WORKSPACE/scripts/ci/check-cpu-only.sh:/check:ro" \
  -e SHAPEBOX_TEST_STAGE_TRANSPORT=1 -e SHAPEBOX_TEST_NODE_PROBE=1 -w / "$image" \
  bash -euo pipefail -c '
    sh /check
    exec /probe -test.v -test.timeout=3m -test.run="^TestInstalled(StageTransport|Parent|PipeProbe)$"' \
  2>&1 | tee "$out/results"
for name in TestInstalledPipeProbe{,/success,/wrong_reply} TestInstalledParent{,/success,/blocked,/after_wait,/wrong_reply,/lease_downgrade,/lease_unlock} TestInstalledStageTransport{,/success,/source_mismatch,/node_restarted,/overlap}; do
  grep -Eq "^[[:space:]]*--- PASS: $name [(]" "$out/results"
done

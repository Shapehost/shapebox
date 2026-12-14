#!/usr/bin/env bash
# Offline TST-005 check. Run from the repository root against a trusted
# local commit. See docs/testing/hostruntime-test-environment.md.
set -euo pipefail
rev=$(git rev-parse --verify "${1:-HEAD}^{commit}")
image=golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
echo "Source $rev, image $image"

# Only send committed source and the pinned module artifacts. The Go command
# checks the modules against go.sum. Nothing in the host cache is writable.
cache=${GOMODCACHE:-$HOME/go/pkg/mod}/cache/download
{
    git archive "$rev" go.mod go.sum internal migrations cmd scripts/ci/check-cpu-only.sh
    git show "$rev:go.mod" | awk '$2 ~ /^v[0-9]/ {
        for (i=1;i<=3;i++) print $1 "/@v/" $2 "." (i==1?"info":i==2?"mod":"zip")
    }' | COPYFILE_DISABLE=1 tar --no-xattrs -C "$cache" -cf - -T -
} | docker run --pull=never --rm --init -i --network none --user 0:0 \
    --cpus=2 --memory=3g --pids-limit=256 --security-opt=no-new-privileges \
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add DAC_READ_SEARCH \
    --tmpfs /root:rw,exec,nosuid,nodev,size=1g,mode=0700 \
    --tmpfs /run:rw,noexec,nosuid,nodev,size=32m,mode=0755 \
    "$image" bash -euo pipefail -c '
    mkdir /src
    cd /src
    tar --no-same-owner --ignore-zeros -xf -
    bash scripts/ci/check-cpu-only.sh
    head -c16 /dev/urandom | od -An -tx1 | tr -d " \n" > /etc/machine-id
    mkdir -m 700 /root/tmp
    unset GOTMPDIR
    export HOME=/root TMPDIR=/root/tmp GOCACHE=/build-cache GOMAXPROCS=2
    export GOTOOLCHAIN=local GOPROXY=file:///src GOFLAGS=-mod=readonly
    go version
    uname -srmo
    grep -E "^(CapEff|NoNewPrivs):" /proc/self/status

    check_fixtures() {
        local package=$1
        shift
        local pattern
        pattern=$(IFS="|"; echo "$*")
        go test -p 1 -v -count=1 -timeout 10m -run "^($pattern)$" "./internal/$package" 2>&1 | tee /results
        if grep -F "hostruntime tests: warning" /results; then
            exit 1
        fi
        for name in "$@"; do
            grep -q "^--- PASS: $name " /results || { echo "Missing pass for $name" >&2; exit 1; }
        done
    }
    check_fixtures localhelper TestTransition{Resume,Terminal,Disposal,AmbiguousDisposal,PredecessorDisposal,Ambiguous,Cleanup,Collect,Observation}UnixTransport
    # Discover every Linux cold case. The real kernel test needs a separately
    # delegated cgroup and cannot run in this offline container.
    go test -p 1 -list "^Test(CheckpointCold|ColdContained)" ./internal/hostruntime > /cold-tests
    grep -E "^Test(CheckpointCold|ColdContained)" /cold-tests |
        grep -vx TestColdContainedKernelLeafKillAndReplay > /cold-selected
    mapfile -t cold < /cold-selected
    check_fixtures hostruntime \
        TestHostruntimeTestEnvironment{NamesProblems,SelectedRunsWarn} \
        TestFixturePIDsCannotBeLive TestRebootJournalPublicationIsExclusiveAndCanonical \
        TestPublicationAllocationLinkCapability{Expectations,EffectiveProbe} \
        TestObserveHostGenerationStable TestDelegatedCgroupIncarnationChangesGeneration \
        TestCandidateGenerationCaptureIncludesConfiguredShape \
        TestCheckpointColdFixtureFallbackBranches TestCheckpointColdProductCloneRequiresReflink \
        Test{CheckpointCold,SnapshotRestore}DiskCloneSeamIsReflinkInProduct \
        TestCheckpointColdLaunchRecoveryRootArtifactsWithServiceGroup "${cold[@]}"
    grep -q -- "--- PASS: TestCheckpointColdProductCloneRequiresReflink/without_reflink " /results
    cat /sys/fs/cgroup/memory.events
    grep -qx "oom_kill 0" /sys/fs/cgroup/memory.events
'

# Ordinary teardown inventory review, 16 December 2026

At `05a855ed0`, the [Linux fixture](../../internal/hostruntime/teardown_ordinary_fixture_linux_test.go) passed three times on Linux ARM64. Each run covered two deleted owners in separate projects. In the first history both owners ended at their original operation. In the second, one owner had a single stopped-disk restart before deletion. The other owner remained at its original operation. All 18 [composed cases](../../internal/nodeteardown/teardown_ordinary_comparator_linux_test.go) passed.

## What the test checks

The parent uses the production stop and delete writers on synthetic histories. It checks for absence of paired history and hashes the workspace paths, modes and regular-file contents before and after the child. The child creates a complete synthetic installation and enrollment, binds a canonical lab decision and verifies that the ordinary plan already attributes the workspace for retention. That baseline build precedes the measured review.

The [private preview](../../internal/nodeteardown/inventory_ordinary_linux.go) takes one exclusive DATA lock across the initial [planner build and rebuild](../../internal/nodeteardown/planner_linux.go). Both builds run the installer drain verifier. The child checks lock exclusion during host observations, drains, authority reads, checkpoint reads and witness challenges, then checks that the lock is free after review.

| Case in each history | Expected result |
| --- | --- |
| Stable | Three distinct witness challenges, three local comparisons and four checkpoint reads. The signed export, owners and digests of the checkpoint, request and graph match the fixture. |
| Unit state changes at the third authority read | The rebuilt plan digest changes. Review refuses after two local comparisons and three checkpoint reads, returning zero evidence. |
| Final checkpoint changes | The fourth checkpoint read changes after all three local comparisons. Review refuses and returns zero evidence. |

## Reproduce

Run the Bash block from the repository root at `05a855ed0`. Use Go 1.27.3 with dependencies already cached and a Docker context pointing to a disposable Linux ARM64 engine with `alpine:3` already available. The command streams only the test binaries into the container. It uses no host mounts, disables container networking and discards the container and temporary files on exit.

The inventory reader reopens pinned files through `/proc/self/fd`. The planner also checks the configuration directory against its parent's filesystem. Keep Docker's procfs and mount the temporary filesystem at `/etc` so the child can create its configuration directory on the same filesystem. The child checks the read-only root, separate root-owned 0700 tmpfs mounts and absence of the installation paths before writing.

```bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOPROXY=off \
  go test -c -o "$tmp/" ./internal/hostruntime ./internal/nodeteardown
tar -C "$tmp" -cf - hostruntime.test nodeteardown.test |
  docker run --rm --pull=never -i --network none --read-only \
    --memory 1g --cpus 2 --security-opt no-new-privileges \
    --tmpfs /root:exec,mode=0700,size=512m \
    --tmpfs /tmp:exec,mode=1777,size=768m \
    --tmpfs /etc:mode=0700,size=16m \
    --tmpfs /opt:mode=0700,size=8m \
    --tmpfs /var/lib:mode=0700,size=8m \
    -e SHAPEBOX_CHECKPOINT_TEST_PARENT=/root \
    -e SHAPEBOX_TEST_ISOLATED_TEARDOWN=1 alpine:3 sh -ec '
      cd /tmp
      tar -xf -
      ./hostruntime.test -test.run="^TestTeardownOrdinaryComposedFixture$" -test.v -test.count=3
    '
```

Expect three passes of `TestTeardownOrdinaryComposedFixture`, with `stable`, `unit_drift` and `final_checkpoint` passing under both `initial` and `restarted` each time. Check the verbose output for skips.

## Limits

Host facts, filesystem UUID, service states, qualification evidence, authority, assignment checkpoint and witness are synthetic. The test uses the real mount table, installer lock, drain verifier, descriptor-based inventory reader and planner rebuild. It does not boot a guest, query a live control plane, exercise systemd, establish independent production custody or run teardown, apply or purge. The review grants no deletion authority. Paired and warm histories remain outside this result.

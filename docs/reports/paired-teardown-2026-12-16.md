# Paired teardown inventory under the planner lock, 16 December 2026

At `cfdcd82af`, three isolated Linux ARM64 runs passed all 24 cases. **The teardown plan remained blocked** by `paired-snapshots` and `snapshot-restores` in both histories. A successful comparison confers no authority to remove either blocker.

The [runtime fixture](../../internal/hostruntime/teardown_comparator_linux_test.go) builds a deleted snapshot and a deleted local fork from an ordinary stopped source. The second history adds another deleted snapshot and fork from a source stopped after one warm resume. All four terminal owners in that history share one qualification generation. The parent compares workspace paths, modes and regular-file contents before and after the child. It passes no writable record descriptors to this child.

The [composed test](../../internal/nodeteardown/teardown_composed_linux_test.go) uses the [ordinary fixture’s installation setup](ordinary-teardown-2026-12-16.md), with synthetic enrollment and a canonical lab decision. The [planner](../../internal/nodeteardown/planner_linux.go) takes one exclusive DATA lock during review. Under that lock, the child reconstructs owner evidence from the local journal before invoking the [paired comparator](../../internal/nodeteardown/inventory_paired_linux.go). The test checks lock exclusion during host observations, drain checks, authority reads and revalidation. It reacquires the lock after each case and compares a fresh plan to the original blocked baseline after restoring the service observation.

| Case per history | Evidence |
| --- | --- |
| Stable | Three comparisons, three authority reads and one successful planner rebuild. The signed bytes, owners and export, request and graph digests match. The returned plan equals the blocked baseline. |
| Signed fork omitted | The test removes the final fork binding and signs the modified export. Comparison fails on the first walk before the rebuild. The mixed case preserves the ordinary fork. |
| Unit state changed | The third authority observation changes the simulated node unit file state from disabled to enabled. The actual planner rebuild rejects the changed digest after two walks. |
| Stable after restoration | With the original service observation restored, the complete comparison succeeds again. |

Both refusal cases return an empty plan and empty review evidence. The two inventory blockers remain present inside the planner callback.

## Reproduce

Run the Bash block from the repository root at `cfdcd82af`. Use Go 1.27.3 with dependencies already cached and a Docker context pointing to a disposable Linux ARM64 engine with `alpine:3` already available. The command streams only the test binaries into the container. It uses no host mounts, disables container networking and discards the container and temporary files on exit.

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
      ./hostruntime.test -test.run="^TestTeardownPairedComposedFixture$" -test.v -test.count=3
    '
```

Expect three passes of `TestTeardownPairedComposedFixture`, with four child cases each under `ordinary` and `ordinary_and_warm`. Check the verbose output for skips.

## Limits

Host facts, filesystem UUID, service states, execution, qualification and signing authority are synthetic. The test uses real filesystem journals, installed fixture files, mount observations, the installer lock and drain verifier. Disk clones used byte copies. Every owner is identified by the snapshot journal or a warm manifest. No independent ordinary assignment witness participates.

The signed claims come from the fixture. The test does not combine PostgreSQL export with local filesystem evidence or establish production custody. It exercises no installed service, guest boot, apply, receipt verification or reinstall. [INS-46](../security/findings-register.md#ins-46) and [L14](../plans/completion/delegation.md#l14) remain open.

## Additional ordering and linkage checks

At `0f187b3ea`, the same isolated runner passed 30 cases across three
runs. Each run covered four ordinary cases and six cases with an ordinary
and a warm source. Reversing the signed restore order succeeded. Exchanging
the two forks' snapshot IDs and manifest digests preserved the four-owner
index but failed comparison with the local graph. Neither test granted
teardown permission. The [joint test](joint-inventory-2026-12-16.md) covers
the SQL handoff separately.

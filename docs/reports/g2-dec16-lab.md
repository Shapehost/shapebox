# G2 lab and test evidence delta, 16 December 2026

**LAB-09 remains open.** Comparing the anchored LAB and TST rows in the
[findings register](../security/findings-register.md) at `fbaa0087b` and
`3e5872737` gives ten edits. No ID, severity or status changed in this
subset. Nine remain fixed in source. The [ledger](../plans/completion/findings.csv)
preserves baseline statuses, including the earlier open status of LAB-57.
This review covers the changed rows only.

## Evidence by finding

| ID | Evidence at `3e5872737` and remaining limits |
|---|---|
| [LAB-09](../security/findings-register.md#lab-09) | The [sixth R8 drill, step 8](r8-fresh-install-drill-2026-12-15-sixth.md#installed-observations) records forwarding 0 → 1 → 1, the network unit completing before helper startup, a new boot and generation on the same node, and a heartbeat sequence increase of one on `9545c0926`. The [offline tests](../../scripts/lab/test_r8_heartbeat_review.py#L130) passed for paired records and refusal of ambiguous samples. They cannot reconstruct the state of `/run/netns` before automatic qualification. Capture that state on a future authorized boot. |
| [LAB-57](../security/findings-register.md#lab-57) | The [M3](../../internal/m3purge/fs_linux.go#L344) and [M5](../../internal/m5purge/fs_linux.go#L349) wrappers still delegate open-holder checks to the [shared scanner](../../internal/purgeholders/scan_linux.go). The mount parser change moved the wrappers. The [14 December tests](lab-transport-2026-12-13.md#lab-57-recheck-on-14-december) supplied the read-error and refusal-before-unlink evidence. This review cross-compiled the tests only. |
| [TST-002](../security/findings-register.md#tst-002) | [TestCancelledRunFails](../../internal/androidacceptance/driver_test.go#L1462) passed between steps and inside the last step. `TestTeardownOutlivesCancelledStep` also passed. The [driver](../../internal/androidacceptance/driver.go#L485) records incomplete execution and the [report](../../internal/androidacceptance/report.go#L141) rejects failures even after successful cleanup. |
| [TST-004](../security/findings-register.md#tst-004) | [TestFailedOrientationActionDoesNotPanic](../../internal/androidacceptance/driver_test.go#L1431) passed for failed landscape and portrait actions. Each case asserted the failed action and deletion of every simulated machine. Neither Android test used a device. |
| [TST-007](../security/findings-register.md#tst-007) | [TestExecTimeoutFitsGuestExecBound](../../internal/soak/soak_test.go#L720) passed for the 30-second default and upper bound, plus rejection of negative, sub-millisecond and excessive durations. This exercises [configuration validation](../../internal/soak/config.go#L276) without guest execution. |
| [TST-008](../security/findings-register.md#tst-008) | [TestExecAdmissionEnvelopeDecoded](../../internal/soak/soak_test.go#L748) passed with both replay flag values and refused a bare record, null exec, missing ID and invalid JSON. The [decoder](../../internal/soak/api.go#L416) extracts the exec record without validating the replay flag. |
| [TST-010](../security/findings-register.md#tst-010) | [TestLeakAfterIdleBaselineFails](../../internal/soak/soak_test.go#L770) and `TestMissingLeakEvidenceFails` passed. The [comparison](../../internal/soak/report.go#L663) catches active operations and sessions after an idle baseline, accepts a drained operation count and skips series absent at both ends. A missing final sample fails the check. |
| [TST-144](../security/findings-register.md#tst-144) | [TestCleanRunPassesAndDrains](../../internal/soak/soak_test.go#L460) counts creates minus steady deletes, allowing an empty drain. [TestCleanRunDrainsLeftMachines](../../internal/soak/soak_test.go#L502) now omits snapshots as well as steady deletes and requires one drain deletion per create. Both passed the targeted run and ten further repetitions each. The fake cluster and local HTTP fixtures do not establish installed soak performance or reproduce historical CI load. |
| [TST-146](../security/findings-register.md#tst-146) | The [M5 stat record](../../internal/m5purge/fs_linux.go#L392) still includes ctime and mtime. [awaitCtimeTick](../../internal/m5purge/purge_linux_test.go#L1168) waits on a probe before the ctime-only changes in `TestRetainedAnchorsAreDiscovered` and `TestChangeAfterVerifyRefuses`. The register updates a line reference. No new coarse-clock Linux run. |
| [TST-147](../security/findings-register.md#tst-147) | The [M3](../../internal/m3purge/fixture_linux_test.go#L334) and [M5](../../internal/m5purge/fixture_linux_test.go#L666) crash fixtures keep a hard link to the planned inode across unlink so a parallel test cannot reuse that inode number. The production holder checks remain in place. No new parallel Linux crash-resume run. |

At the endpoint the TST-002 register citation to line 1442 of the Android driver test
lands in the orientation test. TST-004 cites line 1411 in the hundred-cycle
test. The links above point to the respective cancellation and orientation
test declarations.

## Local checks

On Darwin arm64, Python 3.9.6 passed all seven heartbeat tests. Go 1.27.3
passed nine top-level tests with the race detector. The three Linux test
binaries compiled for amd64. No Linux binary was run. No lab, external
service, private receipt or installed release was accessed.

```sh
export GOPROXY=off GOTELEMETRY=off GOTOOLCHAIN=local
python3 -IB -W error scripts/lab/test_r8_heartbeat_review.py
go test -race -count=1 -v -run '^Test(CancelledRunFails|TeardownOutlivesCancelledStep|FailedOrientationActionDoesNotPanic|ExecTimeoutFitsGuestExecBound|ExecAdmissionEnvelopeDecoded|LeakAfterIdleBaselineFails|MissingLeakEvidenceFails|CleanRunPassesAndDrains|CleanRunDrainsLeftMachines)$' ./internal/androidacceptance ./internal/soak
GOMAXPROCS=2 go test -race -count=10 -run '^TestCleanRun(PassesAndDrains|DrainsLeftMachines)$' ./internal/soak
for p in m3purge m5purge purgeholders; do
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o /dev/null "./internal/$p" || exit 1
done
```

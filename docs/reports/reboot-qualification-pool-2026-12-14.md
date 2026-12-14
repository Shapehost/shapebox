# Reboot qualification pool evidence, 14 December 2026

At `a0b472df0` the portable graph decoder accepted an incomplete network
history from an otherwise valid Linux reboot fixture. The
[regression](../../internal/hostruntime/reboot_inventory_qualification_pool_linux_test.go)
uses a temporary root with a qualification receipt and a released pool
claim. It first decodes the intact inventory, then removes the release
node and its edges and re-encodes the graph. The original files stay
untouched. No dangling edge or stale graph digest explains the refusal
after `6ac8682b4`.

The [portable checks](../../internal/hostruntime/reboot_qualification_pool_context_test.go)
also reproduced 12 incorrect acceptances before the fix. The
[graph verifier](../../internal/hostruntime/reboot_retirement.go) now
checks the following evidence during registration.

| Observed records | Required evidence |
| --- | --- |
| Qualification intent or pool entry | A receipt for that operation |
| Any remaining qualification pool entry | The released claim for the same operation |
| Both qualification intent and receipt, with pool history | Pool intent, active claim and release |
| Active claim and release | Equal size and content digest |
| Qualification or pool record | Root ownership, mode 0600 and 1 through 65,536 bytes. Pool records also match the pool directory group. |

A history prune may remove the qualification intent first. A lone receipt
can therefore coexist with only the release, a partial pool retaining the
release, or no remaining pool records. A receipt without pool history
does not by itself establish network success. The Linux reader still
checks the actual claim bytes, helper evidence and operation timing.
The portable graph carries hashes and file metadata only.

## Verification

Go 1.27.3 ran the selected suites three times. On macOS ARM64, 56 portable
tests passed under the race detector. The root-only smoke dispatch test
skipped there and passed on Linux. Native and Linux AMD64 vet passed.

The first Linux container lacked the capability needed to link unnamed
temporary files, so the retired-route fixture failed with
`no such file or directory`. The retry used the
[documented container configuration](reboot-fence-completeness-2026-11-18.md)
with `DAC_READ_SEARCH`, a private tmpfs, no host mounts and networking
disabled. All 20 selected Linux ARM64 tests passed without skips. The
container lacked `/etc/machine-id`. These selected fixtures use synthetic
generations and did not need that host file.

```sh
go test -p 1 -race -v -count=3 -run '^Test(Reboot|Recovery)' ./internal/hostruntime
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o review.test ./internal/hostruntime
# In the disposable container, beside the package testdata directory
tests='^Test(RebootInventoryQualification|RebootRetirementBindsLossToOneBoot|RecoveryQualificationPool|RebootInventoryRefusesUnsafeRetiredRoutes|RebootNetworkRecordRequiresOwnerRoute|RebootSmokeDispatchFailsClosedBeforeCallbacks|RebootInventoryRefusesColdRecoveryAndFenceUnderQ6|RebootInventoryAcceptsCheckpointDeletedOwner|RebootInventoryRefusesCheckpointDeletedOwnerShapes|RebootInventoryAcceptsOrdinaryTerminalRecovery|RebootInventoryRefusesLaunchedOrdinaryResumeWithoutTerminal|RebootRetirementCrashReplayAtJournalBoundaries)'
./review.test -test.v -test.count=3 -test.run "$tests" -test.timeout=4m
```

This narrows the CKP-06 evidence gap. CKP-05 and CKP-07 still require
separate decisions and installed evidence under the
[boot-by-boot matrix](reboot-readiness-2026-12-13.md). The journal replay
fixture interrupts a test subprocess on one running kernel. No real
boot transition, guest operation, reservation release or installed
retirement was attempted.

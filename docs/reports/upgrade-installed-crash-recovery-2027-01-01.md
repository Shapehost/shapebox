# Installed recovery after an interrupted swap

On 1 January 2027, two disposable Ubuntu guests completed the INS-01
interrupted-swap recovery rehearsal at `a1c5406efab7296f2be4764d5718e709e3cfd556`.
The installer exited at the synced `swapped` boundary. The supervisor
recovered that occupied attempt, restored the original services, obtained
an independently confirmed heartbeat and accepted qualification, and
published a durable **`rolled_back`** receipt. Both guests exited with
success. A separate reader verified the receipt against the stopped disks
and the operator's retained archive.

This completes the recovery step left open by the
[31 December interruption rehearsal](upgrade-installed-interruption-2026-12-31.md).
It uses the same signed ci.4 and ci.5 test releases and separate test-only
control-plane and observer executables. No deployment signing identity
was used.

## Installed observations

| Check | Result |
| --- | --- |
| Source installation | Ready with accepted Linux qualification before the upgrade grant. |
| Grant | Eight issuer checks passed in 11,798 ms. The launch, recovery and heartbeat decisions were independently matched by both guests. |
| Interruption | The direct installer terminated after seven synced stages through `swapped`. The supervisor retained the occupied attempt and original evidence. |
| Recovery journal | The original seven links followed by one `rollback_intent`; eight exact links in total. |
| Restored services | Two fresh service invocations, original source generation contents, zero automatic service restarts. |
| Heartbeat | The independently confirmed restored heartbeat had sequence 7. Its invocation, generation and registration remained bound to the recovery. |
| Qualification | The restored generation obtained a fresh accepted qualification before completion. |
| Receipt | One canonical 2,093-byte `rolled_back` receipt matched the plan, authorization, eight stages and four file records. |
| Independent custody | Original owner and intent bytes, occupied inode, ctime and size reproduced the separate operator's Version 3 intent commitment. |
| Shutdown | Operator logout and revocation completed; services stopped, media unmounted and both guests exited successfully. |

The independent reader also verified the public authorization signature,
the signed test executable, the four actual restored filesystem entries,
the separately archived heartbeat confirmation, the decision ordering and
unchanged disk identities around its reads.

## Corrections and checks

The earlier run ended with the generic `crash-node-qualification` label,
with a challenge present and no accepted qualification. That label did
not identify the cause. The new revision retries interrupted zero-timeout
poll syscalls within the existing bounded retry limit, preserves all
readiness events, records the first supervision failure, and distinguishes
cancellation, expiry and inactive qualification waits. Regression tests
cover those poll outcomes. The restart-progression tests now run in both
the ordinary rollback and crash builds.

The first offline readback exposed a separate verifier error. It compared
the plain intent-byte hash with a custody commitment that also includes
file identity and the occupied owner slot. The corrected verifier retains
both original byte-hash checks and independently reconstructs the complete
commitment from the stopped guest's original metadata. It reads through
anonymous memory descriptors without mounting or modifying the images.
The corrected readback passed against the same installed run and receipt.

Linux amd64 validation at the tested revision produced **619 test and
subtest passes**, with no skips or race reports. The installed executable
separately passed **112 focused checks** before staging. The selected
commands were:

```sh
tags='integration ins01vm ins01cycle ins01eligible ins01launch ins01interrupt ins01crash'
go vet -buildvcs=false -tags "$tags" ./cmd/shapebox ./internal/serviceinstall
go test -buildvcs=false -race -v -count=1 -tags "$tags" \
  -run '^Test(UpgradeUnit.*|UpgradeSystemBus.*|UpgradeHealthJournal.*|ModernJournal.*|ModernRestartObserver.*|ModernRollbackHold.*|UpgradeSwappedRollbackHistory|OccupiedSwapped.*|INS01(Interrupt.*|Crash.*|Launch.*|Recovery.*|Exchange.*|Session.*))$' \
  ./internal/serviceinstall
go test -buildvcs=false -race -v -count=1 -tags "$tags" \
  -run '^TestINS01(Peer.*|Fixture.*|VM(DispatchRefusals|EligiblePermission|SourcePermission|StopPermission|ThawedPermission))$' \
  ./cmd/shapebox
go test -buildvcs=false -race -v -count=1 -tags "$tags" \
  -run '^Test(INS01Crash.*|RollbackReceiptSwappedHistory)$' \
  ./internal/upgradegrant ./internal/machines
go test -buildvcs=false -race -v -count=1 \
  -run '^Test(RollbackRejectsCrashTarget|HeldRollbackHeartbeat)$' \
  ./internal/machines ./internal/nodeclient
go test -buildvcs=false -race -v -count=1 \
  -tags 'integration ins01vm ins01cycle ins01eligible ins01launch ins01rollback' \
  -run '^TestAssembleL10$' ./cmd/lab-resilience-drill
```

Linux-targeted local vet also passed for both crash and ordinary rollback
build constraints. Static review found no blocking issue in the default
production changes, crash-tag isolation or corrected independent reader.

## Evidence pins

| Record | SHA-256 |
| --- | --- |
| Installed test executable | `3b85b5d1f4258131ba80d6cff7bbf7832dc06028c40f25ffaf71a6b015a0bc32` |
| Test control plane | `d8be30751a007ae29297cddaa54df49a4a866cc62b6c1adcbd82ed24a1c8c3b2` |
| Upgrade plan | `01d0eb13a785f83ec626538640f911145eaf9cfd77ae0125361bfbca899fb3e4` |
| Authorization | `0c7708a9dc9e856473a3ef8db6f9e413ee35d53bd349449e60a589dc8c9206c6` |
| Rolled-back receipt | `eca3c0a8092e424543da6fd469fae3a10bcabd24e05e8a54510d6ca0aa658721` |
| Independent heartbeat confirmation | `228e76f46da0b148a015dcf31cd529df0f0e63da78507257b725f50bb39c37ff` |
| Independent intent commitment | `dc9ea42f28265f16e2227771578d754fe5240a0994e951734720a2100fcac69d` |
| Verification summary | `7ede84cdf8c4002f1957660a0eceb0d56ae828acff0a2978c5612e47d2a07e70` |
| Selected original records and metadata | `43c8629d1425bf9d92e1d64b318193ae50af2601fcfa4989635cf0009b94b0f3` |

Only the selected records, verification results and required operator
archive are retained after disposable-disk retirement. The private
operational evidence contains no exported private signing keys.

## Remaining INS-01 scope

This establishes one controlled, same-boot recovery after a witnessed
installer exit at `swapped`. A [later controlled reboot](upgrade-installed-reboot-recovery-2027-01-02.md)
verified the same boundary across boots with autostart disabled.
An [abrupt guest reset](upgrade-installed-abrupt-reset-2027-01-02.md)
also passed with a persisted checkpoint. Host power loss remains untested.
The early interruption preceded the pending heartbeat, so the rollback
receipt stayed local. Ordinary receipt validation continues to accept
its existing seven- and nine-stage forms. This eight-stage crash
rehearsal requires its explicit test build tags.

[INS-01](../security/findings-register.md#ins-01) therefore remains partial
for supported operator commands, general recovery, final report delivery
and the separately tracked control-plane upgrade and uninstall work.

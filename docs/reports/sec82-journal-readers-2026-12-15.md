# SEC-82 journal reader coverage, 2026-12-15

[SEC-82](../security/findings-register.md#sec-82) remains open. Test commit
`8132ac64b` adds successful replay cases with disposable local files.
No production behavior changed.

## Reader coverage

At `d11f934e6`, six production calls in four functions use
[`readJournalFile`](../../internal/hostruntime/journal.go) directly, excluding
its shared wrapper `readJournalMode`. This count excludes indirect callers.

| Reader | Evidence from this run |
| --- | --- |
| `readSnapshots` | Two reads of a 65,536-byte snapshot intent returned the exact record and preserved its bytes and inode. |
| `readExports` | Two scans recovered a cancellation before Begin alongside a different prepared publication. Together these exercised the seal, terminal and ordinary status reads. |
| `readRestartLineage` | Replayed intent, preparation, successor, retirement and launch in order. The successor stayed bound and the launch flag appeared only at the final step. |
| `VerifySettledSuspendHistory` | Outside this run. |

See the [snapshot and export tests](../../internal/hostruntime/sec82_journal_readers_test.go)
and [restart test](../../internal/hostruntime/persistent_boot_test.go).
On macOS arm64, six tests passed three times with the Go race detector.
`TestArtifactGenerationEqualityUsesContent` skipped on all three attempts
because the smoke journal requires a root-owned workspace.

```sh
go test -p 1 -race -v -count=3 -run '^Test(SEC82SnapshotIntentAtJournalLimit|SEC82MixedExportJournalReplay|ArtifactGenerationEqualityUsesContent|RestartInodesFromDurableLineage|SnapshotLedgerRetainsUncertainChargeAndReplaysExactly|SnapshotExportClosingRetainsFenceUntilLeaseDrains|SnapshotExportAbsentCancellationIsAtomicTerminalAcrossRestart)$' ./internal/hostruntime
```

## Linux repeat

At `fcb84e0c4` all seven tests in the selection above passed once,
including the root-only case. A static Linux ARM64 test binary ran
without race instrumentation in a network-disabled Alpine container
with an init process, UID 0, no capabilities, two CPUs, a 1 GiB memory
limit and private writable scratch. No fixture warning or skip occurred.

## Remaining evidence

The [Linux artifact tests](../../internal/hostruntime/generation_policy_artifacts_linux_test.go)
exercise `RunWithPolicy` through the final Firecracker and jailer release
pin check with synthetic artifacts. See the [earlier qualification results](profile-disk-verification-2026-12-15.md#qualification-and-final-source-checks).
The [exported call](../../internal/hostruntime/policy.go) still needs
coverage past that check. A separate call to the internal runner cannot
establish that result. The ordinary fixtures above do not establish the
remaining hostile-path cases or change the [source analysis limits](../security/host-path-inventory.md#limits-of-the-analysis).

# CKP-105 S6 eligibility, 2026-12-13

**Source evidence only. Keep both R2 and R3 held.** The
[owner decision Q4 and S6 acceptance criteria](../design/checkpoint-post-pause-recovery.md)
allow recovery of the original R3 receipt. Current v1 records cannot determine
its exact bytes. This check grants no authority to alter a journal or release
reservations.

## Operator handling

Record the suspend operation, checkpoint, node generation and observed class
from the read-only diagnosis. Preserve the journal, staging files, store and
resource holds. Treat an absent, conflicting or stale observation as unresolved.

- **R2, publication traced.** Refer the case to the platform operator for
  [CKP-10 disposal](../design/checkpoint-damaged-recovery.md). Keep it held
  pending support for this class. No typed collection, R4 disposal, abort,
  resume or second capture is authorized by the trace.
- **R3, source exited.** Preserve any existing receipt, even a partial one.
  Do not synthesize a replacement from the exit time, file timestamps or the
  current time. Escalate for reconciliation of the original suspend and any
  preceding resume. A missing receipt alone cannot establish which write failed.

## Why v1 cannot recover an exact receipt

[PersistentManager.Suspend](../../internal/hostruntime/persistent_checkpoint_manager.go)
commits the manifest digest, runtime identity and exit time to the exit proof.
[RecordSourceExit](../../internal/checkpoint/ownership.go) records that proof
in ownership. For a resumed source the manager must still record the previous
checkpoint's resume or transition exit and write the resume-exited journal
record. A failure there can leave R3 before a suspend result even exists.

Only after these steps does the manager sample a separate completion time and
attempt the [exclusive JSON write](../../internal/hostruntime/journal_beneath_linux.go).
[The regression test](../../internal/hostruntime/checkpoint_suspend_rollforward_test.go)
uses the same command, manifest, runtime and exit commitment for two candidates
one millisecond apart. Both pass v1 validation against the same ownership.
Their encoded receipts differ.

## Offline comparison with a retained digest

The [offline verifier](../../internal/hostruntime/checkpoint_suspend_receipt_proof.go)
requires an independently retained SHA-256 digest of the original journal
bytes, the original command, an independently observed runtime identity and
initial source-exited ownership. It accepts at most 65,536 bytes and checks
the exact JSON encoding used by the exclusive writer, without a newline.
It recomputes the manager's exit commitment and matches it against both the
receipt and ownership.

The [refusal tests](../../internal/hostruntime/checkpoint_suspend_receipt_proof_test.go)
cover a changed completion time, mismatched evidence, malformed or noncanonical
JSON and a forged exit commitment that passes the existing shape checks.
The fixture supplies the digest. Computing one from a recovered candidate
would be circular. There is no production caller, durable pin, live state
observation, predecessor check or journal mutation in this comparison.

```sh
go test -race -count=1 -run 'TestSuspendReceiptProof|TestSuspendV1OwnershipDoesNotDetermineReceipt|TestSuspendResidue' ./internal/hostruntime
```

## Requirements before enabling recovery

1. Bind the exact intended receipt to durable evidence before attempting its
   final write, for example by retaining canonical bytes in a versioned
   ownership record after predecessor settlement. Define crash and inventory
   handling for that record. Legacy cases without sufficient evidence stay held.
2. Under the lifecycle lock recheck the intent, verified publication, initial
   source-exited ownership, exit commitment, runtime identity and all applicable
   predecessor records. Refuse missing or foreign proof, changed ownership,
   conflicting bytes and incomplete predecessor settlement. Test exact replay
   and crash recovery without overwriting an existing receipt.
3. Exercise an actual receipt-write failure on a frozen release. Removing a
   synthetic completed receipt only tests classification. The S0 fault build
   cannot qualify S6. S4 remains independently gated on real Firecracker S0(a).

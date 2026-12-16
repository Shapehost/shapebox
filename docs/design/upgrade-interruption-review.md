# Interrupted class (ii) upgrade review

The [private classifier](../../internal/serviceinstall/upgrade_interruption.go)
identifies the next evidence to inspect for one unfinished attempt in the
[offline journal format](node-service-upgrade.md#linux-journal-scan-for-offline-fixtures).
It returns no executable plan, rollback permission, new receipt or replacement
authorization. Every outcome leaves the installation and its journal untouched.
The grant remains consumed from intent onward.

The caller supplies an independently authenticated installation history up
to the last settled receipt, the complete enumeration of one additional
directory, the reviewed plan digest, the node identity and the verified
historical observation at intent. The prior history's pending status applies
only to that settled prefix. The caller must establish the current reopen
and pending marker states separately. Failure to establish absence is never
proof of absence.

| Last durable stage in [§3.4](node-service-upgrade.md#34-apply-class-ii-the-other-classes-are-subsets) | Evidence to inspect |
|---|---|
| 2, intent | Reconcile staging and preserve the staged release. |
| 3–4, staged or admission closed | Verify admission and the actual node, helper, frozen tasks and drain state. The node stop may have finished before its record was written. |
| 5–10, helper quiescent through helper verified | The helper stop may already have begun. Inspect backups and compare live files with both recorded forms. Retain for operator review if helper startup writes state or the old release falls below the applicable data floor. Count possible target startup from `swapped`, even if `helper_started` is missing. |
| 11–14, reopen intent through completed without a receipt | Retain for operator decision. The node may have admitted work. The reopen record alone is sufficient even before the pending write. |

A torn reopen record, pending evidence before reopen, unknown marker state,
missing stage, unrecognized file or invalid chain returns
`ErrRecoveryRequired` with no suggested inspection path. Preserve any
reopening evidence even when malformed. A terminal receipt belongs to
[settled replay](../../internal/serviceinstall/upgrade_plan_replay.go).
A rollback already in progress needs a separate verifier.

Settled replay reconstructs the target installation for both completed
and rolled-back attempts. Even a rollback immediately after intent must
describe a change that could have passed proposal review. For example, a
retirement policy that pins the old helper can prevent replacement. Replay
keeps the original installation pins after a valid rollback.

For a target with `helper_start_writes_state: true`, settled replay also
refuses a `rolled_back` receipt from `helper_quiescent` onward. The helper
stop may already have completed even if the stop record is missing. A
signed receipt alone cannot establish that the old helper stayed running.
The [history tests](../../internal/serviceinstall/upgrade_plan_archive_test.go)
check both successor proposals and signed histories at the records before,
at and after quiescence. These are offline checks with synthetic evidence.

## Locked Linux review

The [private Linux reader](../../internal/serviceinstall/upgrade_interruption_linux.go)
checks the exclusive installation lock through Linux file descriptor information
before and after review. The caller must protect the DATA path and keep the
same lock continuously. The reader checks the named directory against the
historical installation identity, compares two bounded scans of the installation,
the entire upgrade journal and the pending marker, and rejects changes in
contents or file stamps. A pending marker must identify exactly the interrupted
plan and authorization and contain no terminal fields.

The inventory witness must cover the last settled receipt. The issuer chain
must include the exact signed grant for the interrupted attempt as well as
previous grants. From the first intent record, a valid signature and a retained
grant with the same ID but different bytes are insufficient.
The caller supplies the reviewed digest and independently trusted historical
observation. The reader verifies signed release archives and checks authority
at the original intent time. That historical check conveys no current authority.
Ordinary planning still refuses an unfinished directory, including one with a
completed stage but no receipt.

The [classifier tests](../../internal/serviceinstall/upgrade_interruption_test.go)
and [Linux tests](../../internal/serviceinstall/upgrade_interruption_linux_test.go)
use synthetic evidence. The Linux tests use temporary directories, local
witnesses and signed test releases. They cover lock ownership, interruption
after a rollback, pending marker transitions, cancellation and replacement of
files with identical bytes.

The [locked interruption tests](../../internal/serviceinstall/upgrade_interruption_risk_linux_test.go)
check helper startup writes and the current data floor at quiescence. They
also check the target rollback floor on either side of the swap and confirm
that reopen intent takes precedence. At reopen intent and at completion
without a receipt, the reader accepts a matching pending marker and refuses
a well-formed completion report for the same plan and authorization. Each
case checks that ordinary replay stays closed and the evidence is unchanged.

Neither reader detects evidence removed before
observation or verifies backups, service health or workspace safety. Installed
crash drills and a separate recovery procedure remain outstanding.

# Protected ordinary resume source cleanup

This is the source implementation for terminal cleanup after an ordinary Linux
resume launched without an accepted completion. The cleanup command binds an
accepted ordinary terminal recovery and failed-copy disposal, the original
start/disk owner, every sorted checkpoint manifest pin, and a typed historical
chain digest. It supports generation-one original starts followed by ordinary
version-one resumes. Restart, retry, transition and cold-recovery histories are
outside this contract and are refused.

The helper reconstructs each accepted predecessor from protected suspend and
resume journals. Each successor's exact source-exit runtime must equal its
predecessor's accepted runtime. Already-collected checkpoints require their
original exact collection receipt and independent payload/copy absence; a
boolean or a control-plane retired state is insufficient. New cleanup collection
receipts never modify the historical chain commitment.

The final checkpoint retains its authentic `resume_claimed` owner bytes. A new
checkpoint-store collection intent and receipt bind that owner to the exact
terminal recovery and disposal hashes. They fence ordinary readiness before the
first unlink, retain conservative ownership metadata throughout interruption,
and never manufacture an acknowledged resume, ordinary exit, or retired owner.
Accepted predecessors use their existing genuine exit and ordinary collection
history.

Preparation retains exclusive lifecycle/workspace authority and pins the current
helper executable and process incarnation. It verifies original executor and
runtime-UID process absence, owned resource drain, full lineage, exact disk
objects and checkpoint payload hashes. A sharded immutable plan separates
checkpoint payload/capture trees, accepted source copies and original disks.
Regular files are hashed; device and socket entries are inspected with `O_PATH`
and never opened as endpoints. Deletion uses descriptor-relative inode/type/
ownership checks. Changed or foreign survivors refuse further progress.

The reported amounts are logical allocation extents: each manifest's four
artifacts once, each accepted source copy's root/data extents once, and the
original root/data extents separately. Physical capture duplicates and auxiliary
jail files are removed but not double-counted. Amounts remain the original plan
totals across repair; the control plane independently determines ledger releases.

Every mutation first publishes an append-only execution record, all exact shard
plans, and the aggregate plan. An uncertain attempt requires explicit signed
repair generation and a prior issued execution hash matching the latest durable
helper execution when present. Missing delivery can be handled only with fresh
complete proof; no prior delivery record is invented. A live older preparation
retains exclusive authority. Receipt completion time must precede the effective
mutation deadline. Cancellation after all objects are removed still leaves debt
until an explicitly authorized repair produces a valid receipt.

Lookup and repair validate the immutable original terminal/disposal history and
cleanup plan rather than calling older intact-payload lookup APIs. Those APIs
retain their original contracts. Final lookup verifies every collection receipt
and the absence of all planned payloads. Entire persistent disk, checkpoint capture, checkpoint artifact and disposal quarantine parent families are inventoried; unknown siblings are retained and refuse completion or teardown authorization. Fleet accounting recognizes the typed
completed receipt only after those checks. The read-only
`VerifyOrdinaryCleanedCheckpointHistory` verifier preserves exact original
started timestamps and accepted resume status timestamps. Its `RecoveredLaunched`
classification explicitly distinguishes the failed launched attempt from both
accepted resumes and never-launched retirements.

Commands are bounded at 256 KiB; typed execution/results at 512 KiB; helper and
node transport wrappers at 1 MiB. Shards contain at most 128 objects, aggregate
plans cover at most 1024 checkpoints, and protected journal traversal is capped
at 4096 entries. The maximum lineage uses 3072 shards, at most 17 execution records, one aggregate plan and one receipt. Publication staging is sequential and reused on exact replay; arbitrary duplicated staging inventories remain unsupported and fail closed. Receipt and journal envelopes are checked before deletion.

Validation uses protected synthetic local histories, actual filesystem/process
inspection, isolated Linux containers, fresh helper reconstruction and subprocess
termination. It is not Firecracker/KVM, systemd deployment, remote cleanup or
installed acceptance. The accepted-predecessor fixture explicitly seeds valid
historical terminal/disposal receipts to test cleanup rather than requalifying
those earlier operations. Installed recovery, final accounting and teardown need
the separately reviewed composed delivery and service-inspection paths.

## Publication interruption coverage

Ordinary claimed-owner terminal collection now uses deterministic stage names
bound to the checkpoint, record kind and complete terminal authority. Protected
single-link regular stages are checked against the exact reconstructed typed
record. Incomplete unpublished bytes can be rewritten only within that authority;
a complete staged receipt retains its timestamp. File fsync followed by atomic
no-replace rename and directory fsync publishes history without a two-link window.
Published records are never overwritten. Receipt staging is possible only after
checkpoint-directory removal and parent fsync. Any receipt stage alongside a
surviving checkpoint name is rejected before intent publication or payload
deletion, including empty, malformed, linked and otherwise valid staged receipts.
With the directory absent, exact complete receipt staging still preserves its
original timestamp and partial staging remains constrained to the same authority.
Explicit cleanup repair recognizes only
the current authority's two stages before execution and refuses all stage files
at final completion. Unknown authority stages, malformed typed fields, symlinks,
hardlinks and nonregular objects remain untouched and refuse progress.

Actual child-process exits are tested after stage creation, partial write, full
write, file fsync, rename and directory fsync for both ordinary intent and receipt.
Fresh-store replay preserves claimed ownership and published history. A composed
protected helper fixture exercises explicit repair of an exact stage and refusal
of a foreign stage. These are local filesystem/process tests, not power-loss or
installed KVM qualification.

Existing random `.checkpoint-collection-*` leftovers are not adopted. Generic
accepted-predecessor and transition collection still use their existing publisher;
interruption inside those staging/link windows remains fail-closed and may require
separate typed recovery. No generic temporary-file deletion is added. Arbitrary
storage corruption, hardware power-loss durability and full M7 acceptance remain
open; retain state and accounting holds on any unsupported refusal.

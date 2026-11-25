# Typed disposal of never-launched resume copies

Scope: delete only the quarantined partial copy identified by one completed
claimed-resume retirement. Preserve the original checkpoint artifacts, source
runtime disks, immutable retirement history, other attempts and unrelated files.
This is not checkpoint deletion, source cleanup, process termination, or a reset
of a consumed resume identity.

## Authority and exact identity

An administrator with current project write membership requests disposal of one
exact completed retirement. CP loads its durable result, resume-attempt command,
checkpoint and allocation reservation. The disposal command embeds that exact
retirement result and a fresh operation ID. The command-derived full copy budget
is `manifest.resources.memory_mib + disk_mib + 64`; observed sparse bytes cannot
release an unrelated or larger reservation.

The privileged helper verifies the protected retirement result, immutable
quarantine plan hash (`Retirement.QuarantineSHA256`), ownership retirement entry,
permanent old-attempt fence and exact workspace lineage under lifecycle/activity
locks. It opens the recorded tree through pinned parent descriptors with no
symlinks or cross-filesystem traversal. No filename pattern or current absence
can replace the recorded object identity. Empty original inventory is permitted
only when its authentic retirement plan proves that no copy existed.

Preparation is read-only, bounded and may hash the retained objects before the
short mutation grant. Its session, command, request, remaining inventory digest
and deadline are bound by a separate execution envelope. No mutation authority
comes from the preparation grant. CP retains up to 16 immutable execution grants
per disposal; current administrator/project authorization is checked each time.

## Durable mutation and replay

Before any unlink, publish and fsync an immutable disposal intent binding the
command and original quarantine plan. Delete only recorded objects, leaves before
parents, after exact type/device/inode/ownership/link-count/content checks.
Directory timestamps and sizes naturally change during unlink and must not be
mistaken for identity replacement; new names, foreign inodes, hardlinks or changed
file contents fail closed. Never recursively remove an arbitrary path.

After a crash, a fresh preparation may repair the same command. Missing recorded
objects are accepted only under that exact already-durable disposal intent;
otherwise absence is unproven. The new inventory must describe the remaining
recorded objects and enforce the original complete tree bounds. Receipt lookup
precedes another execution. Once all owned objects and the named quarantine root
are absent and the parent is fsynced, publish an atomic terminal disposal result.
Exact result replay remains available after expiry. Published receipt repair binds
the existing result SHA in a fresh preparation as in retirement; old authorization
history remains available to validate its original preparation.

## Accounting provenance and terminal publication

Migration 49 is reserved for this slice after canonical 47 and current 48.
No CP release occurs at admission, preparation, grant issuance, missing files or
partial deletion. A terminal result must match one recorded execution envelope.
The CP transaction records that result and releases exactly the persisted copy
reservation once. Original retirement commands/results/history are immutable.

Do not infer first-versus-later allocation from ordinal alone. Classify from the
persisted resume command and reservation source:

- Initial copy: legacy resume version 1, exact source generation plus one, no retry
  ownership, additional attempt charge zero, and the existing unreleased checkpoint
  reservation exactly equals three full copy budgets. Completion reduces that
  checkpoint reservation by one budget, retaining both checkpoint/source budgets.
- Retry copy: resume version 2 with valid predecessor history and an independent
  `additional_disk_mib` charge exactly equal to one full copy budget. Completion
  marks that attempt's independent hold released; it does not subtract from the
  original checkpoint reservation.

Persist the verified reservation kind and budget in the disposal row at admission,
then recheck them under quota/node/machine/checkpoint locks at completion. Reject
missing, ambiguous, already released or inconsistent allocation provenance.
Idempotent terminal replay returns the original result without another subtraction.

Host projection validates the corresponding terminal disposal receipt before
omitting that retired copy's disk charge. Retirement history and old-operation
fences remain intact for later warm retry and historical transfer cleanup. Legacy
checkpoint deletion/collection can proceed only after every retired copy has an
exact terminal disposal proof; neither a pending command nor an empty directory
is enough. An explicit version-2 store collection path carries bounded ordered disposal
references for every immutable retired attempt (operation ID, retirement hash,
disposal receipt hash, disposal time). Existing v1 retire/collect methods stay
fail-closed. A checkpoint still in resume_retryable with no current Resume can
become terminal retired only through this complete disposal-proof path, retaining
its real source exit and never inventing a resumed process exit. A checkpoint
with a successful later resume additionally requires its actual exit proof.
The normal checkpoint cleanup path remains responsible for original artifacts,
source disks and their remaining reservations.

## Required evidence

Test exact identity mismatches, symlinks/hardlinks/foreign children, empty original
inventory, absent-without-intent refusal, crashes before/after each unlink and
receipt publication, same-command repair, altered-command refusal, bounded grants
and current authorization. Actual PostgreSQL tests must prove initial and retry
allocation provenance, no release on partial/forged result, exact replay and no
double release. Host tests must show sibling/source/checkpoint preservation and
normal cleanup eligibility only after all retirements are disposed. Actual lab
execution remains separate and root-owned after composed review.


## Implementation evidence

At composed source `ba784dc`, actual PostgreSQL
`TestResumeDisposalProvenanceAndExactlyOnceAccounting` passed in3.69s
(package4.144s). It covers initial and retry allocation sources, no early or
forged/partial release, exact completion replay, queue removal and the retained
two-copy checkpoint/source hold. Log:
`/Users/cristian/.local/share/agents-cloud-tools/checkpoint-disposal-ba784dc-pg.log`.
This is control-plane acceptance only; no quarantined lab copy was deleted.
Host executor, node/helper/API delivery and complete cleanup remain in progress.


## Delivery composition

Browser admission accepts only a durable request key and retirement operation ID;
GET status requires current project authorization. Separate authenticated-node
routes supply next, preparation, execution authorization and completion. The helper
verifies node/scope/hash/session/inventory and distinct signed preparation expiry
before invoking the executor. Preparation receives its signed transport deadline;
mutation authority remains thirty seconds.

A separate node queue shares the checkpoint journal mutex. It preserves the current
machine/checkpoint pointer and unrelated lifecycle records. It persists preparation
and execution intent before helper calls, looks up durable receipts before mutation,
and persists the result before CP delivery. Lost acknowledgement reopens with no
new helper work. The existing journal count/byte limits apply. Startup enables the
worker only with lifecycle reconciliation.

Composed node/helper retirement and disposal race selections passed in6.501s and
2.787s, including lost helper reply, expired-session replacement, scope refusal,
queue restart and unrelated-journal preservation. HTTP denial coverage exercises
anonymous, foreign-origin, CSRF, unknown-field and missing-retirement-ID rejection.
An initial actual PostgreSQL HTTP run failed in shared fixture setup with `invalid
machine request` before route execution; a diagnostic rerun passed without a
production change. The original log remains `checkpoint-disposal-http-pg.log` in
the protected local tools directory; no confirmed root cause is claimed.
Host executor composition, complete cleanup and final source review remain open.
## Control-plane implementation and validation boundary

The separate disposal queue and allocation accounting were implemented at
`a0333ea`. Root's actual PostgreSQL run at composed `ba784dc` passed
`TestResumeDisposalProvenanceAndExactlyOnceAccounting` in 3.69 seconds (package
4.144 seconds); the private log is
`~/.local/share/agents-cloud-tools/checkpoint-disposal-ba784dc-pg.log`.
That run predates the cleanup/collection additions below and does not establish
installed filesystem disposal or final cleanup.

`5781e0c` replaces the blanket cleanup/collection refusal with a complete bounded
chain of validated immutable retirement and terminal disposal receipts. References
are ordered by checkpoint ID, then attempt generation. Missing, pending, partial,
foreign or truncated chains remain refused. For cleanup after a consumed attempt
that was never launched, the command uses the actual suspended source identity;
it never invents a runtime identity for the failed attempt.

`5b2be5b` adds immutable successful-copy release records to the unmerged migration
49. A successful version-2 retry has an independent copy allocation as well.
Only terminal collection or cleanup, bound to its exact persisted successful
resume command/receipt, can release that allocation. Failed attempts still require
the separate terminal disposal receipt. Collection releases the remaining two
checkpoint/source budgets plus the successful retry copy, preserving the current
successor and all unrelated holds. History is not overwritten or deleted.

Native `go test ./internal/machines ./migrations` passed after the migration
checksum update. The expanded accounting/cleanup and historical collection
integration tests compile locally and explicitly skip without disposable
PostgreSQL; root must execute those updated selections. Host executor/projection,
transport, composed review and actual installed acceptance remain separate gates.


## Composed validation updates

- Actual PostgreSQL cleanup/accounting and historical collection passed at
  composed `79a7489` (package2.063s). The expanded historical collection and
  full-cleanup subcases from `749e655` passed9.35s (package10.146s); collection
  preserves successor holds and terminal cleanup releases the successful retry
  allocation exactly once.
- Nonempty canonical48-to49 upgrade preservation passed at test `19a550b`
  (2.86s/package3.417s), including immutable first/retry/retirement rows, unchanged
  reservations and no invented disposal or successful-copy release rows.
- Actual Linux executor checkpoint `61d78f4` passed13 cases: eight exact-copy and
  error-boundary repair cases32.23s, four absent/foreign/hardlink/symlink refusals
  10.54s, and empty original inventory2.71s. The isolated root container used no
  network, read-only root and dedicated protected1GiB tmpfs. Source checkpoint,
  sibling preservation and exact projection charge reduction were checked. These
  are error-injection boundaries; real subprocess-crash and complete terminal
  cleanup tests remain pending.
- The HTTP denial test also passed again after removal of temporary fixture
  diagnostics (0.56s/package0.819s). Its initial fixture failure is retained.
- CLI PR215 was reviewed at exact `63f574f` and merged into this integration branch
  as `948e903`. Focused root userclient/vmctl race tests passed1.305s/1.355s.

Logs are retained under `/Users/cristian/.local/share/agents-cloud-tools/`:
`checkpoint-disposal-cleanup-79a7489-pg.log`,
`checkpoint-disposal-historical-749e655-pg.log`,
`checkpoint-disposal-upgrade-19a550b-pg.log`,
`quarantine-disposal-61d78f4/linux.log`, and
`checkpoint-disposal-http-pg-confirmed.log`.
No installed disposal, released lab hold or runtime cleanup is credited.


## Final source review and installed boundary

The coordinating implementer reviewed composed executable revision
`524f60ffad742fbbef7ee48cf67403c36a51523f`, including current administrator/project
and node authority, immutable exact-copy accounting, successful retry release,
upgrade preservation, helper grants/deadlines, separate node queue and durable
reply recovery, API routes and CLI replay. The host/store specialist reviewed
`e3463a1` (production `61d78f4`) for exact inode/plan binding, partial-delete repair,
FD closure before receipt, projection accounting, and complete typed collection
references without fabricated failed-resume exit. No blocking source finding
remains. This is default implementation review, not an external independent review.

Actual Linux validation now totals22 cases: the13 above, complete terminal source
cleanup5.72s and five genuine subprocess crashes15.94s at test `735d098`, plus
three cancellation/root-inode/file-inode substitution refusals8.67s at `e3463a1`.
Logs: `quarantine-disposal-735d098/linux.log` and
`quarantine-disposal-e3463a1/linux.log` under the local tools directory. Full
composed native packages passed: checkpoint154.319s, hostruntime66.593s,
nodeclient118.684s, localhelper2.789s. Log:
`checkpoint-disposal-composed-regression.log`. Linux-specific tests are credited
only from the actual Linux runs, not the native Mac suite. GitHub reported a clean
mergeable branch and no hosted checks or required review decision.

Read-only QGA70929 reverified the retained lab boot
`b0a6125a-cb90-4700-a5a9-fcc03f5e1243`, original failed report SHA
`a68531c97b1b5d26fc3c6d01afc2bd1edb16cb56e89838d0e6096da6b0cc7fcb`,
and inactive helper. VM UUID remained `7d884427-4524-4109-a73b-fc847229a72d`.
Receipt: `/Users/cristian/.local/share/agents-cloud-tools/retained-13345-preflight-mpy_s4ed`.
These observations do not establish complete runtime absence, historical executed
helper provenance, current CP authority, or installed recovery readiness. Protected
backups, original-schema/identity verification and reviewed provenance attestation
remain required before applying the installed recovery. No live hold was released,
no retained data deleted, and no service state changed by this preflight.

## Disposal beside a live retry (CKP-20)

The warm cleanup report (`docs/reports/m5-warm-file-cleanup-2026-11-15.md:75-78`)
recorded that historical file-transfer cleanup across a retired attempt neither
disposes that attempt's quarantine nor releases its reservation. This typed
disposal is that path, and it does not depend on the retry's state. The control
plane admits it for any checkpoint not being cleaned, collected or retired. The
helper's preparation needs only the exact retirement in the owner's ownership
history and a fleet route set with nothing pending. A launched, recorded version 2
retry is not pending.

Two tests prove the reported state: the retry has resumed and the warm cleanup
grant was issued.

- PostgreSQL `TestRetainedRetiredCopyDisposalAfterWarmRetry`:
  - the warm cleanup grant releases nothing;
  - disposal is admitted as `checkpoint_initial`;
  - nothing is released before the receipt;
  - the copy budget is released exactly once (checkpoint reservation 3→2 budgets);
  - the live retry's `attempt_additional` hold, its checkpoint pointer and the
    retirement bridge that the warm cleanup grant signs are unchanged;
  - the live retry is never admitted as a retired copy.
- Linux `TestRetainedRetiredCopyDisposalWhileRetryRuns` runs the production
  executor beside a running retry at six points: completion, lost response,
  intent published, mid-unlink, objects absent and receipt published. Recovery
  goes through typed lookup or a same-command repair. Afterwards:
  - the retry's copy tree and its `resume_running` ownership are byte-identical;
  - the host projection releases exactly one copy budget;
  - the reboot inventory still accepts the root.

A copy retained across a later transition is disposed by transition predecessor
disposal. On a reboot-fenced machine, reboot storage collection releases it.
Neither needs a new operator action.

Two states stay outside this disposal (review of #670). A retirement that is
admitted but never completes has no cancel, so its attempt's copy stays charged
until installation teardown (register CKP-103). A copy on a revoked node cannot
be disposed after the revoke, because no receipt can be delivered; do the typed
teardown before revoking (register CKP-104).

# Ordinary failed-resume source cleanup

An ordinary terminal drain and failed-copy disposal leave the original disk
owner, accepted predecessor copies and checkpoint payloads retained. Source
cleanup is a separate administrative operation. It consumes the exact accepted
disposal result and independently proves removal of each remaining allocation
class. It does not manufacture a successful resume, a never-launched retirement,
or a replacement ownership history.

## Authority and supported lineage

The control plane reconstructs every checkpoint back to the original generation-1
start. Each successor suspend exit must match the predecessor's accepted physical
runtime, including PID, start ticks, boot, operation/hash and cgroup identity.
Immutable attempt receipts must agree with checkpoint pointers. Orphan branches,
retries, transitions, imported/restarted origins, changed profiles/resources,
changed disk extents and incomplete collection evidence are refused.

The command binds sorted checkpoint/manifest pins and a domain-separated hash of
validated typed suspend, resume, accepted-resume and preexisting collection
receipts. New cleanup collection records cannot alter this original commitment.
It also binds the original start operation/hash, disk owner, profile and selected
cleanup helper binary. The helper executor is measured independently from the
historical executor. Original ownership and audit records stay retained.

Migration 57 stores immutable cleanup commands, exact issued request/execution/
grant history, terminal results and explicit repair generations. Admission and
fresh grants require current administrative and project authority. Historical
terminal reporting remains possible after issuer revocation, using the exact
stored signed grant at its original interval. Signer replacement without the
original verification key remains an explicit historical-authority limitation.

## Logical extents and live reservations

Preparation and result bind these separate full-chain logical amounts:

- Checkpoint count and root/data/memory/state bytes from every pinned manifest.
- Accepted resume-copy count and root/data bytes from each accepted predecessor.
- Original disk-owner root and data bytes, separately.

These are allocation extents, not the total bytes unlinked by one execution.
They include previously collected copies only when the exact earlier collection
receipt and protected physical absence validate. A repaired execution retains the
initial plan totals and proves final absence across all attempts.

The control plane derives amounts from authoritative history, rather than using
caller-provided bytes to calculate quota releases. Previously retired checkpoint
reservations must already carry their exact collection receipt and are left
unchanged. The current failed checkpoint must retain two copy budgets after its
accepted one-copy disposal; an uncollected accepted predecessor retains its
original three budgets. Only those still-live reservations and the original
machine reservation are released after the complete cleanup receipt. Machine
state then becomes deleted. A replay cannot release them twice.

Active file transfers, terminal sessions, source snapshot captures and import
references must settle independently. Ready snapshots and publication allocations
are independent retained objects; this operation neither deletes nor releases
those allocations.

Root's read-only QGA 19275 observation at 2026-11-17 12:20:19 UTC found exactly
three primary backing directories: original owner `57a8…`, accepted predecessor
`6d38…`, and failed resume `b064…`. Checkpoint artifacts contained current
`2e508…` and predecessor `f87b…` only. The same boot was verified. This agrees
with two live source classes plus the failed copy; it is not evidence of an older
copy leak or the cause of resume 13's failure. The private receipt remains in
`retained-source-directory-inventory-1` under the preserved d03d evidence root.

## Delivery, repair and size limits

Operator admission uses `shapebox user checkpoint-ordinary-resume-cleanup` with a
protected input containing `disposal_operation_id` and `helper_sha256`.
`checkpoint-ordinary-resume-cleanup-repair` additionally selects an actually issued
prior execution through `cleanup_operation_id` and `prior_execution_sha256`.

Selected node commands use the original protected node configuration:

- `ordinary-resume-cleanup-deliver --config <path> --operation <id> --command-sha256 <sha256>`
- `ordinary-resume-cleanup-progress` with the same exact selectors.
- `ordinary-resume-cleanup-repair-deliver` with those selectors plus `--repair-operation <id>`.

They do not enroll, heartbeat or start ordinary reconciliation. Lookup precedes
mutation; execution intent precedes helper delivery; the exact receipt is durable
before acknowledgment. Uncertain delivery requires an explicit repair operation.
Repair generations bind their prior execution in the signed preimage and retain
old preparations. Progress prefers protected helper history over merely issued
history, allowing skipped undelivered generations without invented delivery.
A valid earlier receipt supersedes pending repairs.

Commands are capped at 256 KiB, preparation/execution/result values at 512 KiB,
and the exact cleanup helper/HTTP envelopes and node journal at 1 MiB. Other
routes keep their existing limits. The node stores one immutable command and
prior preparation records, reconstructing prior execution hashes instead of
repeating the full lineage sixteen times. Before mutation it checks the largest
terminal journal representation and the aggregate inbox budget. The protected
backend must likewise preflight its durable plan/result envelopes before deletion.

## Validation and remaining gates

Local tests cover exact issued authority, three separate removal proofs, changed
allocation refusal, revocation, explicit repair and earlier-terminal precedence.
A PostgreSQL fixture includes an already-collected predecessor to ensure cleanup
does not overwrite its historical release receipt. Migration upgrade checks retain
older operations and reservations. Typed chain tests cover 1,024 fully populated
entries; node transport/journal tests cover 1,024 pins and sixteen retained prior
preparations. Helper transport is tested through actual Linux Unix sockets with a
fake backend; that is not protected filesystem cleanup acceptance.

Protected backend composition, real descriptor-based source deletion and its crash
matrix, installed selected delivery, the peer's independent normal stop/delete
reconciliation and final installation teardown remain separate gates. The failed
d03d run and witness must never be reused. M3 with persistent M1 proof follows
verified typed cleanup; M5 and a fresh independently identified 100-cycle run
remain in the full execution queue.

Recorded local validation for this CP/node increment:

- Actual PostgreSQL cleanup with one previously collected checkpoint and two
  remaining checkpoint reservations: passed, 39.62 seconds; historical release
  receipt unchanged. Explicit cleanup repair passed in 41.37 seconds.
- Earlier terminal precedence passed in 40.88 seconds after binding synthetic
  recovery/disposal receipt times to the database-issued grant interval. The
  earlier rejected fixture is retained; it failed before cleanup admission.
- Migration upgrade/replay passed in 1.467 seconds; HTTP authority checks passed
  in 1.284 seconds.
- Selected node cleanup/repair tests passed in 48.513 seconds. Maximum 1,024-pin
  wire/journal plus sixteen retained prior preparations passed in 9.848 seconds.
- Composed selected node-agent/vmctl/helper/userclient checks passed in
  0.265 / 0.242 / 4.618 / 0.232 seconds.

These results do not include the protected backend's accepted-predecessor deletion
fixture or installed lab cleanup. Those proofs remain required before deployment.

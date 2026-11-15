# Current-generation dead-resume recovery qualification

Status: **implementation and validation in progress**. Draft PR114 covers a signed read-only probe of an accepted current-v5 resume, CP `recovery_required` fencing and explicit typed checkpoint deletion. No installed runtime acceptance has been established for this increment. The [contract](../checkpoint-dead-resume-recovery.md) separates this product path from earlier signed maintenance and ACK-loss qualification.

## Source evidence

Shared DTO and grant scope `c3f1aae` passed focused native race tests: hostruntime 1.788s and executiongrant 1.456s. `go vet ./internal/executiongrant ./internal/hostruntime` passed. Node integration review found no blocking contract issue. These tests bind the complete resume receipt, challenge window, result record hashes and scope separation; they do not establish actual process death.

The first actual PostgreSQL selector `^TestCheckpointRecovery` failed in 1.810s, without skips. `AuthorityHoldsAndCleanup` rejected an ordinary report with `ErrConflict`; `ExpiredChallengeRefresh` rejected refresh with `ErrConflict`. Investigation is pending; later passes must not erase this attempt.

Pre-freeze review identified read-only side effects from shared lock creation and manager/sweeper accounting. The implementation is being tightened to use existing protected locks and observation-only activity bookkeeping. Final reviewed revision and affected test results remain pending.

## Installed acceptance boundary

A bounded transient systemd probe confirmed that helper SIGKILL also replaces the node because of the installed service dependency. The planned fixture completes two warm resumes, verifies and normally deletes the peer before the fault, then signals only the exact owned helper via pidfd. It must verify installed unit/binary/UID identity, one helper restart, replacement-node durable assignment continuity, original VMM death, unchanged current machine incarnation and retained reservations.

The node must obtain dedicated authority and the helper must prove exact same-boot death without publishing an exit or graceful-stop receipt. Ordinary lifecycle actions must refuse while CP exposes `recovery_required`. Explicit checkpoint deletion must then produce exact typed collection evidence, remove owned backing, release reservations through normal CP completion and pass normal fixture/network teardown.

Completed checkpoint delivery records may be compacted after CP acknowledgment; acceptance must use durable incorporated assignment command/receipt evidence rather than requiring a compactable completed phase file to persist. Recovery selection must also prevent an obsolete failed assignment from starving the current candidate.

No running-peer preservation across helper loss, old-boot recovery, outstanding file-transfer release, public deployment or full M5 completion is claimed. The older quarantined fixture remains untouched.

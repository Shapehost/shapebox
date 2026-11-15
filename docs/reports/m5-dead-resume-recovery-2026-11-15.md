# Current-generation dead-resume recovery qualification

Status: **implementation and validation in progress**. Draft PR114 covers a signed read-only probe of an accepted current-v5 resume, CP `recovery_required` fencing and explicit typed checkpoint deletion. No installed runtime acceptance has been established for this increment. The [contract](../checkpoint-dead-resume-recovery.md) separates this product path from earlier signed maintenance and ACK-loss qualification.

## Source evidence

Shared DTO and grant scope `c3f1aae` passed focused native race tests: hostruntime 1.788s and executiongrant 1.456s. `go vet ./internal/executiongrant ./internal/hostruntime` passed. Node integration review found no blocking contract issue. These tests bind the complete resume receipt, challenge window, result record hashes and scope separation; they do not establish actual process death.

The first actual PostgreSQL selector `^TestCheckpointRecovery` failed in 1.810s, without skips. `AuthorityHoldsAndCleanup` rejected an ordinary report with `ErrConflict`; `ExpiredChallengeRefresh` rejected refresh with `ErrConflict`. The corrected four-test PostgreSQL recovery selector subsequently passed in 4.050s. Frozen CP source `edf4ae758fca13a83bd0964bfb819ca62baf5afd` then passed the expanded actual PostgreSQL suite: 19 machine tests (six managed-checkpoint, four recovery and nine idle) in 11.983s, plus migration history upgrade in 1.662s. Native mTLS/migration race tests and vet passed, and 36 JavaScript tests passed. Exact-source cross-review found no blocking CP issue. The initial failure remains part of this ledger.

Pre-freeze review identified read-only side effects from shared lock creation and manager/sweeper accounting. Frozen node/helper source `ade63fbddcb463b4f40d036889b7fa6ff1c0948e` resolves these findings with existing protected locks and observation-only activity bookkeeping. Exact-source review found no remaining blocker. Focused native race tests passed: hostruntime 4.461s, localhelper 1.720s, and node recovery/lifecycle 2.567s; vet for all three packages and Linux cross-compilation passed. The subsequent corrected Linux results are recorded below; the installed run remains pending.

## First Linux preflight failure

Actual Linux source `ade63fb` failed the hostruntime preflight after 5.838s at `TestCheckpointRecoveryProbeReadOnlyAndExact`: the probe fixture was invalid. The script stopped before binary builds or installed runtime execution; the original log is retained separately as `linux-preflight-attempt-1`. The initial timing explanation was unconfirmed and is not a product finding.

An exact verbose native rerun established that this test skips on the Mac with `root-owned journal fixture requires root`; the earlier aggregate native host success did not execute its read-only manager assertions. The Linux case was its first actual execution in this qualification. The confirmed cause was the missing required machine-command hash. Fixture-only correction `2da0dafbc568ead1b3706d69aae63d67fb7e1dcd` sets that v5 binding before deriving every dependent hash, receipt and ownership record. Exact-source review found no blocker; the timeline and production validation are unchanged. Corrected actual Linux preflight at `2da0daf` passed: hostruntime 6.925s, including the root-only read-only probe and receipt/expired/live/cancel/shutdown refusals. The build log verified 1,122 source files, passed five fixture tests in 0.016s and nine managed-checkpoint tests in 0.075s, completed vet and all four binary builds, and verified the unchanged full-guest candidate. The initial failed preflight remains separate.

## Installed acceptance boundary

A bounded transient systemd probe confirmed that helper SIGKILL also replaces the node because of the installed service dependency. The planned fixture completes two warm resumes, verifies and normally deletes the peer before the fault, then signals only the exact owned helper via pidfd. It must verify installed unit/binary/UID identity, one helper restart, replacement-node durable assignment continuity, original VMM death, unchanged current machine incarnation and retained reservations.

The node must obtain dedicated authority and the helper must prove exact same-boot death without publishing an exit or graceful-stop receipt. Ordinary lifecycle actions must refuse while CP exposes `recovery_required`. Explicit checkpoint deletion must then produce exact typed collection evidence, remove owned backing, release reservations through normal CP completion and pass normal fixture/network teardown.

Completed checkpoint delivery records may be compacted after CP acknowledgment. Harness `92b0271` instead verifies the full durable incorporated v5 command and exact `assignment_received` receipt before and after dependency restart; five focused tests passed in 0.016s and source review found no remaining harness blocker. Recovery selection now uses an independently rotating candidate and reserves part of the lifecycle deadline, with a stale-first/current-second behavioral regression. An obsolete failed assignment cannot permanently monopolize the probe budget.

No running-peer preservation across helper loss, old-boot recovery, outstanding file-transfer release, public deployment or full M5 completion is claimed. The older quarantined fixture remains untouched.

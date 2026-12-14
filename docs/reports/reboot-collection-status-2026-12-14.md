# Reboot collection outcome, 14 December 2026

The [project read](../checkpoint-reboot-retirement.md#project-collection-status)
addresses the status portion of CKP-28. Network owners, ordering,
quarantine verification and L13 remain open.

## Commit uncertainty

At `6ef1ee7d2` a transaction error still returned a populated store result
in all 12 injected cases. The tests covered rollback and a lost reply after
commit for retirement replay, preparation, retirement execution, collection
replay, repair replay and receipt lookup. The HTTP callers already checked
the error. At `5a7a16c83` the [two scenarios](../../internal/machines/reboot_collection_integration_test.go)
passed three times under race on PostgreSQL 16.16. An error now withholds
the result. The normal retry and exactly-once release checks still passed.

## Read-only status

The [store](../../internal/machines/reboot_collection_status.go) and
[handler](../../internal/httpapi/reboot_retirement.go) at `0b89936fe`
read the operation and collection together under project membership.
The test checked a viewer before and after settlement, wrong project,
wrong machine, wrong operation, nonmember and both uncertain commit outcomes.
The [CLI](../../internal/userclient/reboot_collection_status.go) at
`3e9c1b04c` checks all three identifiers and the reported state. Two
focused tests passed three times with race detection using local HTTPS.

At `ac4ac6377` the route matrix included a running collection on a
separate fenced machine. Its authorized GET returned 200. The full
browser and node dispatcher matrix passed 6,706 cases over 147 browser
and 172 node routes. The matrix uses placeholder helper payloads and
tests routing. The machine tests separately exercise actual settlement.
No installed reboot, service change or storage release occurred on a lab host.

The [storage-only cases](../../internal/machines/reboot_checkpoint_deleted_owner_integration_test.go)
at `b0a67c510` cover seven lifecycles across cleaned, deleted and
checkpoint-deleted owners. All seven passed three times with race
detection on PostgreSQL 16.16. They checked the viewer result after
admission, before settlement, after completion and on replay. The live
peer and the prior cleanup or deletion operation did not match the read.

## Quarantine content checks

Before `421a3fab4` the [interruption test](../../internal/hostruntime/reboot_collection_linux_test.go)
changed a synthetic disk in place, preserving its size and restoring its
modification time. Replay deleted the changed file after synced renames
and again in a separate trial after the quarantine marker was durable.

The [Linux helper](../../internal/hostruntime/reboot_collection_linux.go)
now hashes every regular file in the quarantine against the pinned plan.
It checks the descriptor and named file before accepting the bytes and
retains the stat information in memory through unlink. Resuming after the
marker permits missing names but rehashes every surviving file. Both
interrupted trials now stop before the first deletion. A third test
changes the file after the marker during the same invocation and confirms
that the changed file survives. The checks still depend on exclusive
custody and cannot detect changes after the last observation.

Eleven selected Linux ARM64 tests passed three times. With the full
collection selection, 22 top-level tests passed and the crash child
skipped direct entry. The parent exercised the crash boundaries. The
isolated environment used a private tmpfs, no network, a synthetic
machine ID, source fixtures, `DAC_READ_SEARCH` for the unnamed journal
links and Docker `--init` so the helper process ran with a PID above one.
The initial stripped fixture lacked source files for static guards and
ran as PID 1, causing unrelated preparation refusals.

These are small fixture files. The [grant budget](reboot-collection-hashing-budget-2026-12-14.md)
needs measured headroom before installed use. No real host data was deleted.

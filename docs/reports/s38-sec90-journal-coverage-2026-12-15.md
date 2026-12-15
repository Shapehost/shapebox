# S38 journal coverage review, 15 December 2026

**SEC-90 remains open, partially implemented.** This is a source and CI
selection review at `d11f934e6`. A separate local run follows. No installed workload ran. The [register](../security/findings-register.md#sec-90) records prior
Linux runs through slice 5g. Those results apply to the revisions cited there.

## Implemented scope

Slices 1–4 cover node journal writers and readers, node state records,
helper pool and route writers, guest operation records and checkpoint
journals. Slices 5a–5g extend descriptor use to smoke operations, persistent
lifecycle and shutdown journals, tenant pruning, publication import and
abort, and selected fleet route, manager and accounting operations. For
example, smoke journal scans and intent and receipt writes in
`internal/hostruntime/journal.go` use the same open directory. Coverage
of one operation does not establish that every caller shares its descriptor.

## What pull request CI selects

Counts use top-level Go test names beginning with `TestSEC90` in the
Linux build, compared with [ci.yml](../../.github/workflows/ci.yml).
They describe selection only. Subtests and tests under other names are
excluded.

- The dedicated nodeclient job selects the full package, including all 36
  named tests. These include writer and reader fixtures, descriptor cleanup
  and a test hook guard. Some assertions require root, including the
  ownership-change case in `sec90_slice4_review_linux_test.go`.
- The general unit job excludes hostruntime. Its dedicated guard job
  selects **20 of 160** named tests via `GUARD_PATTERN`. Six check that
  hooks are installed only by tests, twelve check journal path primitives
  and the guards' rejection cases for slices 5b–5g, and two check fleet and accounting descriptor reuse.
  The job also runs `TestHostPathInventoryGuard` separately. The inventory
  and source guards do not exercise live directory changes.
- For example, `TestSEC90Slice5gAccountingRepinGuard` is selected.
  `TestSEC90Slice5gAccountsBelowOpenedFleet` and
  `TestSEC90Slice5gClosesDescriptors` need a separate Linux run.

## Supplemental Linux run

The coordinator then ran all 196 named tests at `d11f934e6`, including
the two slice 5g cases above. All 160 hostruntime and 36 nodeclient tests
passed without skips. The Go test command used `-p 1 -v -count=1 -timeout
12m -run "^TestSEC90"` with both packages. Elapsed package times were
294.377 and 134.747 seconds respectively. There was no race instrumentation.

The [offline fixture setup](../../scripts/ci/linux-fixture-check.sh)
provided Go 1.27.3 on Linux ARM64 kernel `6.8.0-100-generic`, two CPUs,
3 GiB memory, private scratch and no network. The test process ran as
UID 0 with effective capabilities `0x4f` and no new privileges. The
selection above replaced the script's normal test list. The Go memory
target was 1450 MiB. Cgroup counters recorded no OOM or kills.

## Remaining acceptance work

Slice 5 still includes stopped recovery and restart lineage, cross-family
lifecycle and shutdown checks, retained disk cleanup, checkpoint collection,
cold and transition cleanup, snapshot store and restore, and remaining
fleet construction, accounting and workspace checks. Examples include
`readRestartLineage` and `verifySnapshotPair`. Slice 6 covers the remaining
forwarding drain reads and history verifiers such as
`VerifySettledSuspendHistory`. The register lists the individual callers.

For each remaining family, the production owner should carry the pinned
directory through the operation and add reader or writer coverage to the
SEC-82 fixtures. Before closure, record the inventory and source guard
results and run the relevant fixtures in the
[qualified Linux environment](../testing/hostruntime-test-environment.md).
Record the revision, kernel, privileges and skips separately. The fleet
constructor also needs the lab profile.

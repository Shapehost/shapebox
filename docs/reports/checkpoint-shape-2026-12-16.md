# Suspended resource and upgrade checks, 16 December 2026

**Scope.** These [M5-06](../design/m5-06-durable-suspend-fenced-recovery.md)
checks used PostgreSQL 16.16 on a private local socket, synthetic checkpoint
receipts and the in-process HTTP handler. No guest memory or guest disks
were captured or transferred. Remote suspend remains disabled.

## What changed

At `898f7e6e2`, changing the suspended machine's stored CPU reservation by
one vCPU still produced a resume command. The scheduler used the original
command to check capacity but reactivated the changed accounting row.
The test changed the row directly in the disposable database. It did
not find a public resize operation.

[Admission](../../internal/machines/checkpoint_shape.go) now locks the
machine and checkpoint reservations until the transaction finishes.
Ordinary resume, transition resume and cold recovery require the original
machine CPU, memory and disk charges, the same project and node, released
compute and a retained disk. The initial checkpoint charge covers three
copies. Reducing it to two requires a recorded initial copy release.
This includes the original completed disposal records and the newer
copy-release ledger. A separately charged retry cannot justify the
reduction.

## Results

- The [store tests](../../internal/machines/checkpoint_shape_integration_test.go)
  rejected a changed CPU, memory or disk reservation, a one-MiB checkpoint
  shortfall and a missing copy charge without release evidence. Ordinary
  and [cold](../../internal/machines/checkpoint_cold_integration_test.go)
  refusals left machine, checkpoint and both reservation rows unchanged.
  The original values allowed admission under the same request key.
- The [HTTP test](../../internal/httpapi/checkpoint_transition_launch_integration_test.go)
  returned 400 for each of four resource overrides on each of three
  admission routes. An approved transition with a changed memory charge
  returned 409. Restoring the original charge gave 202 and replayed the
  same admission. The maintenance plan named the retryable machine as
  an incompatible upgrade blocker after the node generation changed.
- The [upgrade assessment](../../internal/machines/upgrade_maintenance_integration_test.go)
  blocked both matching and incompatible suspended checkpoints. The
  [disposal regression](../../internal/machines/checkpoint_resume_disposal_integration_test.go)
  kept a valid retry available after the initial copy was released.

To repeat the core checks, set `SHAPEBOX_TEST_DATABASE_URL` to an isolated
disposable PostgreSQL database and require each named test to run.

```sh
go test -race -count=1 -tags integration -v ./internal/machines ./internal/httpapi \
  -run '^Test(SuspendedResumeRequiresOriginalShape|CheckpointColdRecoveryAuthorityAndHolds|TransitionLaunchHTTPAndOrdinaryLifecycle|UpgradeMaintenanceRetainedState|ResumeDisposalProvenanceAndExactlyOnceAccounting)$'
```

These checks cover new admissions. They do not prove protection against
out-of-band database changes after commit, a real host upgrade, encrypted
memory publication or fenced recovery on another machine.

# S28 checkpoint ancestry confirmation, 14 December 2026

An independent check of `b65b3d56d` found no regression in the selected
direct, restarted or recovered-owner histories. The
[Linux handoff](../../internal/hostruntime/persistent_restart_linux.go)
retires the predecessor's disk tree under `persistent-disks`. Its
[removal routine](../../internal/hostruntime/persistent_delete_linux.go)
leaves the restart records under `persistent-lineage` intact. Preserve
those records for later collection checks.

The [new tests](../../internal/hostruntime/checkpoint_ancestry_confirmation_linux_test.go)
exercise two boundaries.

- A generation-one owner followed by a warm resume produced the same
  complete collected history with the lineage directory absent or empty.
  The existing ordinary restart fixture also passed after supplying
  the correct stopped predecessor and all five phase records.
- A recovered owner with the predecessor disk tree absent retained all
  four intervals through one ordinary restart and two warm resumes.
  Withholding the intent, preparation, successor, retirement or launch
  record individually caused refusal each time. Restoring each record
  restored the exact four intervals. This checks the composition step
  against a collected source store, a stopped owner and synthetic target
  intervals.

## Reproduction and limits

Both [focused selections](s28-ancestry-review-2026-12-14.md#reproduction-and-limits)
ran twice with Go 1.27.3. On macOS ARM64 at `08d354f2d` all ten PostgreSQL
race executions passed in 32.680 seconds. The loopback server stopped and
its disposable directory was removed. These tests use synthetic observations.

The first Linux ARM64 run with the two added tests passed all 36 executions
but warned that the private home directory did not allow executables.
The clean rerun at `9be638cdd` used an executable private tmpfs in a
network-disabled container. All 36 executions passed without skips.
Linux ARM64 vet with the integration tag passed for hostruntime.

No guest boot, direct suspend of a newly recovered owner, installed disk
reclamation or independent storage recovery was exercised. The installed
mixed-history requirement remains open. No production code changed in
this confirmation.

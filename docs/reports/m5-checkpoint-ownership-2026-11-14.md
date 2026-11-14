# M5 checkpoint ownership foundation — 2026-11-14

Status: bounded storage/ownership foundation accepted at `010d006e5e90443ee76c7d0338f250b336941dbd`, based on `80693c5`. Actual Linux/amd64 Go 1.27.3 race tests on XFS passed in 4.309s and vet passed. See the [transaction and acceptance contract](../checkpoint-ownership.md).

The scoped source increment is a full four-artifact manifest/store and single-use ownership journal in `internal/checkpoint`. It does not enable CP suspend/resume, signed helper execution, Firecracker checkpoint creation/load, CLI lifecycle actions or managed guest RAM continuation.

## Evidence ledger

| Layer | Status | Required evidence |
| --- | --- | --- |
| Manifest/store/journal source | Final source `010d006e` | Full artifacts and single-use ownership; no managed executor |
| Focused unit/race checks | Native combined race 4.011s; vet passed | Native validation preceded the final Linux pass; see archived log |
| Process-crash checks | Actual Linux/XFS SIGKILL cases passed | Durable claim and partial stage, not actual VMM execution |
| Managed helper/CP/CLI integration | Not implemented by this foundation | Serialized lifecycle, signed identity and reservation receipts |
| Actual full checkpoint and RAM continuation | Not qualified | Original exit, single successor, RAM-only continuity, disk consistency and readiness |
| Remote durability/independent host | Open | Separate qualified storage and compatible host evidence |

The acceptance is for synthetic-artifact storage and ownership, including actual writer/claimant process kills. It is not VMM runtime or power-loss qualification. M5-01/02 are not complete, and no full M0–M7 completion claim follows.

## Failed attempts and final evidence

The first Linux delivery verified 13 source hashes, then stopped before tests because the QGA environment lacked GOPATH/GOMODCACHE. The retry uses explicit run-scoped caches without overriding HOME or weakening product guards. That attempt did not reach tests. Attempt 2 passed manifest tests but store fixtures failed before I/O because `UserHomeDir` was consulted before the explicit fixture-parent override. The test-only correction used the explicit parent without HOME; no HOME override or product guard relaxation was introduced.

`ExitProof` is a trusted-caller evidence reference, not a process-death observer. `Retire` blocks reuse logically but does not collect artifacts. No CP dispatch, helper pause/load/resume, CLI lifecycle or live RAM continuity is implemented in this foundation. The next required increment is the complete managed vertical path described in the contract.


The [final acceptance receipt](evidence/m5-checkpoint-ownership/acceptance.json), [Linux validation log](evidence/m5-checkpoint-ownership/linux-validation-final.log), [source inventory](evidence/m5-checkpoint-ownership/source-manifest.json), and [preservation comparison](evidence/m5-checkpoint-ownership/preservation.json) record the bounded pass. Both process SIGKILL cases and artifact/journal negative cases passed. The owned test parent was empty and removed; forwarding remained 0 and network namespaces were absent. All 13 source hashes matched before/after. Current parent snapshots matched seven containers, 55 services and normalized firewall; older historical baseline differences are not erased by this comparison.

[Attempt 1](evidence/m5-checkpoint-ownership/attempt1.json) and [attempt 2](evidence/m5-checkpoint-ownership/attempt2.json), including its [test log](evidence/m5-checkpoint-ownership/attempt2-linux-race.log), remain separate from the successful run.

Cancellation checks are cooperative between reader calls, not a guarantee that arbitrary blocked input readers can be interrupted. The future executor must own bounded/cancellable I/O. Physical process exit receipts are not verified by this store, and retirement performs no artifact GC. These remain explicit integration obligations rather than qualified runtime behavior.

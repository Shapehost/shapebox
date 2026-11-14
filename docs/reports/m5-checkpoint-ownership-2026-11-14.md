# M5 checkpoint ownership foundation — 2026-11-14

Status: product foundation `4873b3a`, based on `80693c5`, has passed native validation; Linux/XFS qualification is pending. See the [transaction and acceptance contract](../checkpoint-ownership.md).

The scoped source increment is a full four-artifact manifest/store and single-use ownership journal in `internal/checkpoint`. It does not enable CP suspend/resume, signed helper execution, Firecracker checkpoint creation/load, CLI lifecycle actions or managed guest RAM continuation.

## Evidence ledger

| Layer | Status | Required evidence |
| --- | --- | --- |
| Manifest/store/journal source | Implemented at `4873b3a` | Full artifacts and single-use ownership; no managed executor |
| Focused unit/race checks | Native combined race 4.011s; vet passed | Results supplied by root; exact commands/evidence to be archived |
| Process-crash checks | Native synthetic-artifact SIGKILL cases; Linux/XFS pending | Durable claim and partial stage, not actual VMM execution |
| Managed helper/CP/CLI integration | Not implemented by this foundation | Serialized lifecycle, signed identity and reservation receipts |
| Actual full checkpoint and RAM continuation | Not qualified | Original exit, single successor, RAM-only continuity, disk consistency and readiness |
| Remote durability/independent host | Open | Separate qualified storage and compatible host evidence |

No runtime or cleanup success is inferred from implementation. Failed attempts and validation limitations will remain recorded separately when evidence is supplied. M5-01/02 are not complete, and no full M0–M7 completion claim follows.

## Validation boundary and initial Linux attempt

The first Linux delivery verified 13 source hashes, then stopped before tests because the QGA environment lacked GOPATH/GOMODCACHE. The retry uses explicit run-scoped caches without overriding HOME or weakening product guards. No Linux pass is inferred from delivery.

`ExitProof` is a trusted-caller evidence reference, not a process-death observer. `Retire` blocks reuse logically but does not collect artifacts. No CP dispatch, helper pause/load/resume, CLI lifecycle or live RAM continuity is implemented in this foundation. The next required increment is the complete managed vertical path described in the contract.

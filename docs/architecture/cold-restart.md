# Cold restart and reservation accounting — proposed acceptance

The source plan defines Stop as ending execution, releasing compute and retaining disks; the next Start is a cold boot (§§5–6). PR #35 delivered automatic create/stop/delete while conservatively retaining compute after stop. This increment must close that accounting gap without weakening ownership or disk persistence. Final live run `service-split-8e8d3c5138c9` passed with cleanup; all 235 hashes matched and final review/PR remain pending.

Release only CPU and guest-memory-plus-overhead reservations after exact authenticated stopped proof verifies VMM exit. Keep disk and snapshot-growth headroom reserved until verified deletion. A stale heartbeat, lease expiry or requested stop is insufficient. Duplicate stopped proofs cannot double-release; old-generation stopped reports cannot release compute reacquired by a newer generation.

Cold Start requires project/action-scoped idempotency, stopped state and retained disk ownership. Atomically reserve compute against current node/project budgets, readiness and policy before dispatch; advance the monotonic machine generation and create a new operation/command identity. Retain assignment to the existing disk-owning node for this first slice. Insufficient capacity leaves the machine stopped with intact disks; it must not silently overcommit or move execution to another host.

The helper must reject stale generation/assignment/grants and prove the previous runtime is stopped. Reuse the exact retained writable root/data disk generation, never replace it with freshly cloned templates. Persist the new launch intent before side effects and recheck host-local capacity. Cold boot creates a new guest boot identity and loses running processes; it is not RAM resume. Exact replay of the new start returns its original result without another process.

## Required acceptance

Write distinct markers to both root and data through the guest, stop and verify compute released while disk/headroom remains. Occupy capacity with another machine and prove restart returns a capacity error without state/disk loss; release that capacity and restart successfully using a new machine generation, operation and guest boot ID. Verify both markers from the rebooted guest rather than relying only on offline inspection.

Race concurrent starts, duplicate stop proofs and delayed old-generation running/stopped/start commands. Prove one compute reservation and at most one owned runtime; old proof cannot release new compute or revive old state. Test lost responses/restart before and after compute reservation, generation publication, helper launch intent and final observation. Unknown runtime ownership remains blocked. Delete after a restart must target the current generation and release retained disk/accounting exactly once.

The first slice remains fixed-profile, no-NIC and same-node. General networking/resource profiles, two-host scheduling, full M0 qualification and remaining M1/M3–M7 work remain open. Reservations reflect enforceable budgets and measured overhead only within the qualified profile; no memory overcommit is authorized.

## Implemented handoff, pending final verification

The control plane now uses immutable incarnation records with a separate current head, immutable create/start response snapshots, compute release/reacquisition and historical-proof fencing. Runtime handoff reflinks both retained writable images rather than cloning templates. It seals/fsyncs ownership, records one durable successor and retires predecessor work before successor launch under the same profile. This is a persistent-data handoff, not RAM restore. Records are retained with a 1,024-entry bound; retention/GC remains separate.

Initial and final affected suites, full vet/four builds and the final enhanced live run passed. Exported evidence confirms all 235 hashes, three-generation marker persistence and stale-proof accounting checks. See the [report](../reports/m2-cold-restart-2026-11-11.md). No broad milestone completion is claimed.

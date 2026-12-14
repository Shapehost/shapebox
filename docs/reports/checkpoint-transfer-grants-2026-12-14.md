# Transfer grant review, 14 December 2026

**S7a remains open.** The 27 readers in [§5.1](../design/m5-06-durable-suspend-fenced-recovery.md#51-cp-admission)
identify where machine placement is read before locking. They do not enumerate
which calls can issue authority. For example, admission in
[checkpoint_resume_disposal.go](../../internal/machines/checkpoint_resume_disposal.go)
and preparation and execution in
[checkpoint_resume_disposal_delivery.go](../../internal/machines/checkpoint_resume_disposal_delivery.go)
need separate cases. A trigger on a write cannot prevent a signature made
from reads. No production authorization or migration changed.

## Review of exported machine store results

The [test at 205e470db](../../internal/machines/transfer_grants_test.go)
names all 87 methods by review group. Of these, 76 lead to machine grant
issuance or reconstruction. The recommendations below assume the source
machine has entered the transfer fence at R1. They grant no exceptions.

| Methods | Path | Test required after R1 |
| ---: | --- | --- |
| 21 | Execution, guest access and publication | Refuse source start, stop, delete, snapshot, export, restore, abort, exec, retirement, file, terminal, desktop and preview grants. Test each action and scope separately. Distinguish publication source from restore target. |
| 15 | Checkpoint and reboot reads | Refuse discovery, suspend, recovery, observation, damage fencing, abort, collection, cleanup, retirement and disposal grants. Any proposed destruction-only path must prove exact ownership and exclusion of the protected copy. |
| 4 | Launch receipts and historical lookup | Refuse same-host resume, cold and transition launch even with prior receipts. Test lookup with both live and expired authorization intervals. |
| 18 | Four probes and fourteen preparation methods | Test first issue and reuse of a still-valid challenge or preparation. A repeated request can skip the update and still obtain a signature. |
| 15 | Execution history | Test two resume and seven transition paths with existing execution history. Test the six ordinary recovery, disposal and cleanup paths including repair where a grant can be signed before it is recorded. |
| 3 | Other writes | Cover transition ownership observation requests, reboot collection and historical file cleanup. Scope any future release exception to the exact obsolete resource. |
| 1 | Node qualification | Keep current node provenance acceptance independent of machine execution. Verify that it cannot authorize a launch. |
| 8 | Transition evidence | Inspect returned terminal, disposal and cleanup records for retained authority. Preserve the original evidence interval and prevent reissue. |
| 2 | Preview checks | Assert the open grant stays empty on check and renewal. Fence renewal separately as an extension of access. |

### Cases where the SQL guard alone cannot settle the question

- [Start](../../internal/machines/authorization.go) verifies a receipt then signs.
  [Terminal](../../internal/machines/terminal_grants.go),
  [desktop](../../internal/machines/desktop_grants.go) and
  [preview](../../internal/machines/preview_grants.go) request authorizers
  can sign from existing session records. A reboot check does not establish
  transfer status. [Exec job](../../internal/machines/guest_exec_job.go)
  updates the authorization timestamp only on start. Test non-start actions too.
  [Preview attachment](../../internal/machines/preview_session.go) returns an
  open grant excluded from JSON. Check and renewal use the same result type
  without populating that field.
- [Reboot preparation and retirement](../../internal/machines/reboot_retirement.go)
  share an authorizer. Cover all three entry points. Likewise the
  [observation authorizer](../../internal/machines/checkpoint_transition_observation_delivery.go)
  can sign from a saved challenge. The [node attestation](../../internal/machines/qualification_provenance.go)
  signs a current qualification acceptance bound to a node and generation.
- The [disposal](../../internal/machines/checkpoint_resume_disposal_delivery.go)
  and [retirement](../../internal/machines/checkpoint_resume_retirement_delivery.go)
  execution paths skip the insert on a matching execution hash. Both can
  sign again within preparation expiry. The disposal freshness check excludes
  reboot fencing and specific checkpoint states. It needs an explicit transfer
  test even if admission is already protected.
- [Transition lifecycle signing](../../internal/machines/checkpoint_transition_terminal_delivery.go)
  reuses recorded times on replay. [Transition lookup](../../internal/machines/checkpoint_transition_selection.go)
  signs an exact stored execution with its original interval. Expired evidence
  cannot renew launch authority. A still-live result requires a separate
  refusal test. [Transition records](../../internal/machines/checkpoint_transition_transport.go)
  can themselves contain [signed execution evidence](../../internal/hostruntime/checkpoint_transition_authorization.go).
- [Resume](../../internal/machines/checkpoint_delivery.go),
  [cold recovery](../../internal/machines/checkpoint_cold_delivery.go) and
  [transition resume](../../internal/machines/checkpoint_transition_delivery.go)
  use conflict-tolerant receipt insertion. Exercise an existing receipt as
  well as an empty ledger. [Ordinary cleanup](../../internal/machines/checkpoint_ordinary_resume_cleanup_delivery.go)
  signs before inserting the grant body. Observe signing as well as committed
  rows and returned grants in the eventual PostgreSQL matrix.

## Evidence and limits

A disposable export of `189a84ee2` with the test applied passed all three
race-enabled runs in 1.395 seconds with Go 1.27.3 on macOS arm64. Native and
Linux amd64 vet passed. The deliberate mutant added an exported
`ReplaySource` method delegating to `AuthorizeStart` and returning a struct
with a recursive pointer and a slice of grants. The test failed with
`unclassified grant result from ReplaySource`. The copy was removed.

```sh
go test -p 1 -race -v -count=3 -run '^TestTransferGrantReview$' ./internal/machines
```

The test traverses concrete result types of exported methods on `*Store`.
It detects additions, removal and duplicate classification without relying
on method prefixes. It cannot detect changed behavior under an existing
signature, opaque serialization, interfaces, callbacks, or other issuers.
The [catalog and writer review](checkpoint-transfer-fence-inventory-2026-12-14.md)
covers a separate risk. Installed refusal, grant settlement, selector exclusion
and concurrency against R1 still need behavioral evidence.

# Offline checkpoint class qualification, 14 December 2026

At `f2f504f54`, the [offline check](../../internal/checkpointpublication/qualification.go)
exercised ordinary cross-host targets in
[the durable suspend design](../design/m5-06-durable-suspend-fenced-recovery.md#32-qualifying-a-target-for-a-given-checkpoint).
No node was qualified and no guest moved. This adds synthetic coverage to
[the storage and compatibility tests](checkpoint-publication-2026-12-14.md).
M5-06 and CKP-08 remain open.

## What passed

The positive fixture used a valid local checkpoint, an independent KVM
platform digest, a matching target qualification digest and the same
class observed by the simulated helper. A current administrator record
cited two distinct receipts for successful planned moves in opposite
directions between two other nodes in the same pool. The check compares
both enrolled node IDs and machine-ID digests. The qualifying pair need
not include the proposed target.

The [tests](../../internal/checkpointpublication/qualification_test.go)
exercised 58 refusals per repetition.

| Cases | Evidence changed |
| ---: | --- |
| 31 | Source manifest, identities, target class, pool, administrative record, reciprocal pair, receipt pins, placement, maintenance, draining, capacity and import capability. A revoked record failed even with two successful receipts. |
| 22 | Eleven changes applied separately to each receipt, including an unsettled move, failed continuity, a tenant project, a different host and a missing planned relinquishment. |
| 5 | The CKP-22 report was absent, unverified, unbaselined, incomplete or changed. A valid changed report returned `host_stack_changed`. Only a valid sanctioned report passed. |

Go 1.27.3 on darwin/arm64 passed all nine focused top-level runs under
race detection. The full package passed once with the local MinIO binary
identified in the [storage report](checkpoint-publication-2026-12-14.md#reproduction-and-limits).
Native and Linux amd64 vet passed. The focused command needs no service.

```sh
go test -p 1 -race -count=3 -run '^TestCrossHost(Class|CanaryReceipts|Stack)$' ./internal/checkpointpublication
```

## Remaining evidence

The fixture supplies two receipt summaries, their pins, current record
state, placement and capacity. The check cannot authenticate receipt
contents, establish freshness, reserve resources or fence a source.
It refuses returns and has no bootstrap waiver. Production work still
includes the audited record and revocation path, administrator commands,
maintenance output, independent checks at admission, seal and claim,
and installed proof of a return and a fenced move between qualified hosts.
The choice of hardware and acceptance of shared-parent evidence remain
outside this test.

# Source fence evidence, 14 December 2026

**No node was fenced or qualified for restore.** These tests use
independently supplied synthetic control-plane records. They exercise
[the proposed fence model](../design/m5-06-durable-suspend-fenced-recovery.md#4-fencing-evidence-model)
without accepting a live power attestation or issuing a grant.

## Authority closure and execution evidence

At `ba32106bd` the [offline checker](../../internal/checkpointpublication/fence_closure.go)
required a current suspended checkpoint, a separate durable manifest
pin, accepted source exit, closed issuance and settled lifecycle rows.
It compared the source, machine, intent and observation time and counted
the grant records against a separate total. A missing, repeated or late
record refused. An expired resume, transition, cold or recovery grant
without an accepted result still blocked transfer. Power evidence could
not resolve that ambiguity.

| Source state | Required evidence in this exercise |
| --- | --- |
| Reachable, planned move | The helper confirms the exact relinquish operation, both manifest pins, generation, durable phase, owner lock, no claim and no runtime. An existing attempt blocks a new receipt. |
| Unreachable, power off | [E1](../../internal/checkpointpublication/fence_power.go) checks the confirmed unique target, external observation, source revocation and intent nonce. Preserved memory blocks acceptance. Provider timestamps cannot order control-plane events. |
| Unreachable, boot changed | [E2](../../internal/checkpointpublication/fence_boot.go) checks the authenticated generation, matching machine identity, complete prior boot history and a new boot accepted after intent and before revocation. |
| Ambiguous execution, missing durability, obsolete checkpoint or unknown machine | Refuse. No rollback exception is implemented. |

Three race-enabled runs passed all seven top-level tests, including
43 planned-move mutations, 44 power evidence subtests and 26 boot
evidence subtests per run. Native and Linux amd64 vet passed.

```sh
go test -race -v -count=3 ./internal/checkpointpublication -run 'Fence|BootEvidence|PowerEvidence'
```

After the [local relinquishment record](checkpoint-relinquish-2026-12-14.md)
became available, the checker also required the canonical ownership
digest, its prior source ownership and independent command and runtime
absence pins. Seven additional mutations, including a different operation
or durable manifest with a recomputed ownership digest, all refused.
All 21 top-level executions passed again in 1.475 seconds.

The [PostgreSQL observation races](checkpoint-fence-tripwires-2026-12-14.md)
used separate test tables. The [schema inventory](checkpoint-transfer-fence-inventory-2026-12-14.md)
identifies additional writers to review before transfer enforcement.

## What remains open

The checker trusts supplied authentication, historical completeness,
operator evidence and independent pins. It cannot establish any of them
by itself. The control plane still needs authenticated persistence,
authority closure, transfer enforcement, administrator policy, incident
delivery and rollback rules. Installed power, boot, claim, import,
settlement and independent-host recovery remain unverified.

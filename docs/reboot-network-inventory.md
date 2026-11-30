# Retained ordinary network inventory

This increment extends the read-only reboot inventory reader to the shared fleet-root `persistent-network` directory. It records the directory's exact inode/device and protected ownership in the graph, and captures ordinary tenant `intent`, `active`, and optional `released` JSON records. It does not inspect or modify current kernel networking, register recovery authority, release reservations, or delete retained files.

The shared location matters: network claims belong under the fleet base, while runtime ownership and guest journals belong under `fleet/<disk-owner-operation>`. A restart operation can differ from that disk owner. Each claim must resolve through its exact operation route to the owner, and its active canonical byte hash must equal the prepared runtime's `NetworkClaimSHA256`. The claim owner digest must match the prepared old boot ID, helper PID, and helper start ticks. The reader validates ordinary pool transitions, policy digest fields, host interface index, and uniqueness of unreleased slots and truncated host-link names across the whole captured pool.

An old `active` record without `released` is retained evidence of an unfinished allocation. It is **not** evidence that a network namespace or interface exists after reboot, nor proof that resources are safe to remove. No live `readPool`, network manager, `Close`, or kernel probe is invoked. All records come from the existing protected FD snapshot and participate in the second inventory pass.

The following remain required work and currently refuse the entire inventory, including unexpected records rather than silently omitting them:

- Intent-only allocations without complete prepared-runtime provenance.
- Qualification claims (`ac-qualification-*`) until the qualification adapter supplies exact ownership and phase bindings.
- Staged restore and activation-intent pool phases, and per-owner `checkpoint-network` request/acknowledgement/activation records. Since CKP-06 N1 the stage-shaped set is classified and refused with a typed reason (`restore_network_record`, `unfinished_restore_network` or `unbound_restore_network`). Since CKP-06 N2 the journal of a completed warm resume is accepted and binds its stage-shaped set; a resume that did not complete refuses `unfinished_checkpoint_network`, and a set no journal binds keeps its N1 refusal. See [Restore network pool form](reboot-inventory-reader.md#restore-network-pool-form-ckp-06-n1-2026-11-27) and [Checkpoint-network journal](reboot-inventory-reader.md#checkpoint-network-journal-ckp-06-n2-2026-11-30).
- Unknown phases, nested pool directories, inconsistent release records, missing route or preparation, malformed/canonical-byte drift, and unsupported retained families elsewhere in the root.

Consequently this increment does not make the real retained quarantine eligible for retirement. Collection, qualification, interrupted lifecycle, warm-network and other unsupported families must all be represented and validated before complete inventory can be claimed. Existing process-loss fencing and typed retirement/execution/accounting remain separate work.

Validation includes pure captured-journal positive and negative tests, portable directory identity/alias tests, and a Linux-root protected filesystem fixture using the actual `poolClaim` serialization with exact prepared and launch bindings. No live quarantine inventory has been attempted by this increment.

The coordinator reviewed exact source commit `2c129590083820c78cba97996b03e2aebcb3f456` with no blocking findings within this bounded slice. Native `TestRecoveryNetworkDirectoryBinding` passed in 0.510 s. The Linux ARM64 test binary compiled successfully, and the coordinator ran these four suites as root in an isolated disposable container:

```text
TestRetainedNetworkSnapshotBindings
TestRebootInventoryRetainedOrdinaryNetwork
TestRecoveryNetworkDirectoryBinding
TestRebootInventoryReadsRealProtectedOldBootFiles
```

All four suites and their selected subtests passed with exit code zero. The exact binary SHA-256 was `3199103924f64516461e3b5b6a1c17cd511f64ca42bbefed650bdc7a47461008`. The private evidence directory `agents-cloud-reboot-network-2c12959-kc9909zb` contains `result.json` and `linux-root.log`; the result binds the source commit and binary hash and confirms preservation of all preexisting containers and removal of the owned test container. This verifies protected-filesystem and captured-journal behavior, not current kernel networking, actual retained-quarantine coverage, registration, or release.

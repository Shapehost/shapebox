# Explicit checkpoint cold recovery — bounded installed acceptance

This increment follows the accepted preclaim refusal and abort in PR #115. It adds an explicit process-loss acknowledgement and a dedicated new disk owner, using the authenticated crash-consistent root/data pair. It does not restore RAM or silently substitute a cold boot for a failed warm resume.

## Current evidence

- Strict SSH succeeds against the existing host-key record for `192.168.50.141` without changes. The isolated VM UUID remains `7d884427-4524-4109-a73b-fc847229a72d`.
- Guest preflight at `2026-11-15T03:21:12.908312Z` verified the previous test services, account, and runtime paths absent; forwarding disabled; no network namespaces; local object store active; old quarantined run preserved. Guest boot remained `ff6f16db-9c08-4d09-91c8-1eb9109166c0`.
- The local PostgreSQL test fixture is separately named and bounded to one CPU, 512 MiB RAM and 128 tasks with ephemeral data and loopback-only access. Existing containers are outside its scope.
- Seven Python refusal/cold-mode tests passed in 0.018 seconds; nine existing managed-checkpoint fixture tests passed in 0.057 seconds. Python compilation of the changed fixtures passed.
- Shared cold-recovery DTO and grant native race tests passed (`hostruntime` 2.435 seconds, `executiongrant` 1.270 seconds), as did vet for those packages. These are source checks, not installed runtime acceptance.

## Frozen-source validation

The integrated backend was frozen and reviewed at `1ffedbe95f512871db51b884eaf520b2fa971847`. Actual PostgreSQL regression tests passed: 22 machine tests in 16.928 seconds and three migration upgrades in 2.403 seconds. The upgrade test preserves version 37 machine, incarnation, checkpoint and reservation history.

Actual root Linux race checks passed: hostruntime 21.444 seconds, localhelper 1.822 seconds, executiongrant 1.074 seconds, nodeclient 21.974 seconds and serviceinstall 1.034 seconds. These include authenticated root/data clones, changed source rejection, retained partial-owner reservations, exact prepared metadata, both-owner deleted history and helper current authority. Vet passed. Existing opt-in actual-RAM-continuity and VM-reset tests skipped; they are not claimed by this run.

The final source `9a191e7b8ed7669967557e5a125f3b2283b3f374` differs only in dashboard confirmation text and its regression test. All 39 UI tests passed. The new confirmation distinguishes old-source collection from deletion of the recovered machine. All 1,159 delivered files were hashed; backend source equivalence was verified. Four binaries were rebuilt, with only the control-plane binary changing. The existing full-role guest candidate and its root/data hashes were verified unchanged.

The exact final source review found no blocking findings. The corrected harness source `83cf08d4b1ff91cb58b1462e4c57ee796fe7bbed` changes only three lab scripts relative to the built product source. Source/hash comparison verified the four reused binaries unchanged, and seven Linux fixture tests plus Python compilation passed. Installed run `service-split-988026252acf` then passed in **363.040771 seconds with normal cleanup verified**. All 1,159 source hashes and four binary hashes matched before and after execution. Tracked in [PR #116](https://github.com/ccycv/agents-cloud/pull/116). Final source/evidence review of `c87bb4dec6793df8cc0d93b0c1b0c6fd865c301d` found no blocking findings; all 52 indexed files and both original result hashes were independently verified.

The accepted original result hash is `89eaea4f4f07ae25ea441c888cdc63c7a8091a2664650f2c474c76e82c052c26`. The complete evidence inventory, including the prior failed result and separate maintenance, is in [the evidence index](evidence/m5-checkpoint-cold-recovery/index.json).

## Failed first installed attempt and separate maintenance

The first run completed source suspension, preclaim refusal and explicit abort. The cold CLI then received a retained `409 no_capacity`: the restored node was `Validating`, with a started qualification and no receipt/acceptance. Capacity was sufficient (24,768 MiB required against 45,056 MiB available quota/capacity). No cold row or new owner was created. The original result hash is `dc248113fdfc386543ad297143dec6c5c90d8cfa5244666332c3175a1ae75825`; it records `passed=false` and `cleanup_verified=false`.

The harness had treated restored service/CPU liveness as enough to attempt admission. It now retires any interrupted qualification through the existing typed `qualification-recover` workflow, restores the exact owned node unit, and waits for accepted current qualification plus control-plane Ready evidence before creating the cold request. A cached rejection is never reset or retried as a new operation.

A separate first maintenance attempt timed out because node startup refused an unresolved previous-generation qualification. Typed qualification recovery then allowed the same cleanup operation `2489eadbb852000fdb81a829b6f293d4` to complete. All product holds were released before schema disposal and fixture teardown at `2026-11-15T03:49:34.371708Z`. Independent checks at `03:49:57.755577Z` confirmed owned paths/account absent, forwarding zero, no network namespaces, local store active and old quarantine preserved. Parent application containers, services and normalized firewall matched the current pre-run baseline. Maintenance does not relabel the failed acceptance run.

## Installed acceptance

The accepted fixture used the existing helper-only synthetic CPU-view mismatch to obtain a genuine preclaim refusal and explicit abort, restored the normal helper view, performed typed qualification recovery, and waited for current Ready evidence. It denied missing acknowledgement without allocating an owner, then verified a fresh operation, generation, workspace, runtime UID and guest boot. Both retained root/data markers survived, the transient process and `/run` state were lost, and new writes to both recovered disks left all original checkpoint artifact hashes unchanged.

A second successor was refused. Both owners remained charged while the recovered runtime ran. Normal Stop of the new owner preceded typed collection of the old checkpoint; that collection released only the old source debt and checkpoint hold, while retaining the new owner’s disk reservation. Ordinary Delete then released the final hold and removed the remaining payloads.

Cold operation: `6c6ab07950e0de0bfd01a251a51f2eb0`. Old-source cleanup operation: `97d195cdfc37731a7cbd96fe9997e0a2`. CLI replay evidence is explicitly local admission-cache replay plus fresh control-plane terminal reads, not a server replay claim.

Independent post-run inspection at `2026-11-15T03:58:17.608511Z` found the owned services, account and fixture paths absent, forwarding disabled and no network namespaces. Local object storage stayed active and the old quarantine stayed preserved. Parent containers, services and normalized firewall matched the current pre-run baseline. The separately owned local PostgreSQL container and private inputs were removed; all eight pre-existing local containers were preserved.

## Limits and remaining gates

This is a same-host, same-boot, intact-checkpoint cold-recovery path after a completed preclaim abort. CPU/microcode differences are permitted by the cold contract; pinned artifacts and the remaining compatibility environment must match. The lab CPU input fault is synthetic, not a hardware-upgrade test.

This increment supports running access, normal Stop, old-source collection and Delete. Subsequent Start and Suspend of a cold-recovered owner remain explicitly denied; repeated lifecycle parity is a remaining gate.

Interrupted cold preparation is deliberately held when no completed result exists. Typed abandoned-preparation disposal, grant-expiry and uncertain-launch fault coverage, corrupt-RAM disk-only recovery, and the broader M5 gates remain open. The local object store is a same-VM fixture and is not off-host durability evidence.

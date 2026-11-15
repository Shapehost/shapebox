# Explicit checkpoint cold recovery — validation in progress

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

The exact final source review found no blocking findings. Installed run `service-split-8b699d1d22ab` failed before cold admission; the original result remains failed. Installed acceptance and pull request remain pending. No cold boot acceptance is claimed here.

## Failed first installed attempt and separate maintenance

The first run completed source suspension, preclaim refusal and explicit abort. The cold CLI then received a retained `409 no_capacity`: the restored node was `Validating`, with a started qualification and no receipt/acceptance. Capacity was sufficient (24,768 MiB required against 45,056 MiB available quota/capacity). No cold row or new owner was created. The original result hash is `dc248113fdfc386543ad297143dec6c5c90d8cfa5244666332c3175a1ae75825`; it records `passed=false` and `cleanup_verified=false`.

The harness had treated restored service/CPU liveness as enough to attempt admission. It now retires any interrupted qualification through the existing typed `qualification-recover` workflow, restores the exact owned node unit, and waits for accepted current qualification plus control-plane Ready evidence before creating the cold request. A cached rejection is never reset or retried as a new operation.

A separate first maintenance attempt timed out because node startup refused an unresolved previous-generation qualification. Typed qualification recovery then allowed the same cleanup operation `2489eadbb852000fdb81a829b6f293d4` to complete. All product holds were released before schema disposal and fixture teardown at `2026-11-15T03:49:34.371708Z`. Independent checks at `03:49:57.755577Z` confirmed owned paths/account absent, forwarding zero, no network namespaces, local store active and old quarantine preserved. Parent application containers, services and normalized firewall matched the current pre-run baseline. Maintenance does not relabel the failed acceptance run.

## Intended installed acceptance

The fixture uses the existing helper-only synthetic CPU-view mismatch to obtain a genuine preclaim refusal and explicit abort, then restores the normal helper view. It requires acknowledgement before admitting cold recovery; verifies a fresh operation, generation, workspace and guest boot; proves retained root/data markers and lost transient process and `/run` state; writes new markers to both recovered disks and rehashes the original checkpoint to verify independent writable copies.

The fixture also checks that a second successor is refused, both owners remain charged, and cleanup follows normal Stop of the new owner, typed collection of the old checkpoint, then ordinary Delete of the new owner. Each phase must release only its own accounted resources. Existing applications and the old quarantined run remain outside the test scope.

## Limits and remaining gates

This is a same-host, same-boot, intact-checkpoint cold-recovery path after a completed preclaim abort. CPU/microcode differences are permitted by the cold contract; pinned artifacts and the remaining compatibility environment must match. The lab CPU input fault is synthetic, not a hardware-upgrade test.

This increment supports running access, normal Stop, old-source collection and Delete. Subsequent Start and Suspend of a cold-recovered owner remain explicitly denied; repeated lifecycle parity is a remaining gate.

Interrupted cold preparation is deliberately held when no completed result exists. Typed abandoned-preparation disposal, grant-expiry and uncertain-launch fault coverage, corrupt-RAM disk-only recovery, and the broader M5 gates remain open. The local object store is a same-VM fixture and is not off-host durability evidence.

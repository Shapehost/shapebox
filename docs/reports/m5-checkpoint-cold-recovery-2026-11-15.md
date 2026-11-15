# Explicit checkpoint cold recovery — validation in progress

This increment follows the accepted preclaim refusal and abort in PR #115. It adds an explicit process-loss acknowledgement and a dedicated new disk owner, using the authenticated crash-consistent root/data pair. It does not restore RAM or silently substitute a cold boot for a failed warm resume.

## Current evidence

- Strict SSH succeeds against the existing host-key record for `192.168.50.141` without changes. The isolated VM UUID remains `7d884427-4524-4109-a73b-fc847229a72d`.
- Guest preflight at `2026-11-15T03:21:12.908312Z` verified the previous test services, account, and runtime paths absent; forwarding disabled; no network namespaces; local object store active; old quarantined run preserved. Guest boot remained `ff6f16db-9c08-4d09-91c8-1eb9109166c0`.
- The local PostgreSQL test fixture is separately named and bounded to one CPU, 512 MiB RAM and 128 tasks with ephemeral data and loopback-only access. Existing containers are outside its scope.
- Seven Python refusal/cold-mode tests passed in 0.018 seconds; nine existing managed-checkpoint fixture tests passed in 0.057 seconds. Python compilation of the changed fixtures passed.
- Shared cold-recovery DTO and grant native race tests passed (`hostruntime` 2.435 seconds, `executiongrant` 1.270 seconds), as did vet for those packages. These are source checks, not installed runtime acceptance.

The installed cold-recovery run, final integrated test results, exact final review, and pull request are pending. No cold boot acceptance is claimed here.

## Intended installed acceptance

The fixture uses the existing helper-only synthetic CPU-view mismatch to obtain a genuine preclaim refusal and explicit abort, then restores the normal helper view. It requires acknowledgement before admitting cold recovery; verifies a fresh operation, generation, workspace and guest boot; proves retained root/data markers and lost transient process and `/run` state; writes new markers to both recovered disks and rehashes the original checkpoint to verify independent writable copies.

The fixture also checks that a second successor is refused, both owners remain charged, and cleanup follows normal Stop of the new owner, typed collection of the old checkpoint, then ordinary Delete of the new owner. Each phase must release only its own accounted resources. Existing applications and the old quarantined run remain outside the test scope.

## Limits and remaining gates

This is a same-host, same-boot, intact-checkpoint cold-recovery path after a completed preclaim abort. CPU/microcode differences are permitted by the cold contract; pinned artifacts and the remaining compatibility environment must match. The lab CPU input fault is synthetic, not a hardware-upgrade test.

This increment supports running access, normal Stop, old-source collection and Delete. Subsequent Start and Suspend of a cold-recovered owner remain explicitly denied; repeated lifecycle parity is a remaining gate.

Interrupted cold preparation is deliberately held when no completed result exists. Typed abandoned-preparation disposal, grant-expiry and uncertain-launch fault coverage, corrupt-RAM disk-only recovery, and the broader M5 gates remain open. The local object store is a same-VM fixture and is not off-host durability evidence.

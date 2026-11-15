# Interrupted cold launch recovery — validation in progress

This increment follows PR #117 (`c730940`) and implements explicit cleanup of an incomplete cold attempt with durable launched-owner provenance. It does not relabel the attempt as never launched or successfully stopped. Full M5 and the original build goal remain in progress.

The dedicated command acknowledges loss of uncommitted target writes. Its receipt binds exact prepared/launched hashes, helper and microVM process identities, host boot, resource drain and target payload removal. The source checkpoint and logical machine charge remain until separate typed source cleanup. Missing launched provenance, live original processes, substituted resources and old-boot ownership remain fail-held. Completed cold results and exact no-launch disposal results are distinct winners; competing authority cannot release the same holds twice.

## Validation state

Shared contract/grant native race tests passed (hostruntime 3.049s, executiongrant 1.799s) and vet passed. CP integration `cce1e76` passed actual PostgreSQL cold/disposal/recovery winner cases (20.850s), migration upgrade (10.660s), worker lost-ACK cases (8.164s), HTTP authorization/acknowledgment cases (2.981s), 41 UI tests and vet.

Actual Linux `e51e65d` passed hostruntime 93.405s, helper 3.179s, executiongrant 1.093s, nodeclient 32.151s and serviceinstall 1.034s. All seven new manager cases executed; opt-in RAM/reset cases were skipped and receive no acceptance credit. The manager cases inject resource validation/drain proofs, so they establish file/journal behavior rather than actual kernel cleanup alone.

The root-artifact correction `f819502` narrowly admits authenticated top-level root:root 0555 Firecracker/jailer binaries. The creator-group correction `daff1039` validates helper-owned paths against protected allocation metadata rather than the verifier's EGID. Actual Linux service-group recovery/history verification across GID 61002→0 passed in 12.93s; focused hostruntime passed in 15.770s. The serviceinstall follow-up matched no tests, so it is compile-only. Four fresh binaries, 1,199 source hashes and the unchanged full guest candidate were verified. Fresh installed execution at `daff1039` with harness `d3ff93b` is pending; no installed acceptance is claimed.

The lab-only fixture watches the exact cold attempt's launched provenance, pauses the exact installed helper and node through pidfds, and requires no started/completed record. It verifies the live microVM and recorded cgroup, waits beyond the original 30-second grant lifetime, and checks all reservations remain held. It then kills only the pinned helper, verifies both original process exits and an empty cgroup, and requests explicit recovery before releasing the node. An exact recovery receipt must precede target release; separate source cleanup must precede final reservation release. The first run reached the frozen launch and executor-death boundaries below, but did not complete normal acceptance.

Fresh guest preflight at 04:57:39 UTC found the prior fixture absent, no network namespaces, forwarding disabled, local object storage active and old quarantine preserved. Only the isolated `agents-cloud-m0-01` is a mutation target; parent inspection remains read-only. The owned local PostgreSQL fixture is bounded to one CPU, 512 MiB and 128 tasks.

Cold-owner lifecycle parity, corrupted-RAM disk-only recovery, independent-host/storage durability, marker-only launch ambiguity and full M0–M7 remain open.

## First installed failure and separate maintenance

Run `service-split-b31f7d0b49b4` remains **failed, cleanup false**, with original result SHA-256 `33d663a41739089dc45d4bf256505e32cd9641b6a58c74f7b000c6b5d574e814`. It observed the live launched VMM, held the fault for 35.001s, then verified original helper PID 54419 and VMM PID 54739 exited and the cgroup was empty. Recovery admission existed when the harness failed its immediate replacement-node executable check. A fork/exec transition is not asserted as the cause without recorded evidence. Harness `d3ff93b` now waits within a strict deadline for the exact executable, UID, stable incarnation and service MainPID; nine focused tests passed in 0.018s.

Maintenance initially refused before a recovery fence because the finite artifact inventory expected the helper group for root:root immutable binaries. The narrow authenticated-artifact fix preserved other ownership guards. Typed target recovery and source collection subsequently succeeded, but root-CLI network verification exposed the creator-group dependence; `daff1039` corrected this using protected allocation records. Final network teardown completed at 05:40:20 UTC. Independent guest inspection at 05:40:29 confirmed clean owned fixture state, active local storage and preserved old quarantine. This separate maintenance does not rewrite the original failed result or count as the fresh normal-run acceptance.

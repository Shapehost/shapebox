# Interrupted cold launch recovery — validation in progress

This increment follows PR #117 (`c730940`) and implements explicit cleanup of an incomplete cold attempt with durable launched-owner provenance. It does not relabel the attempt as never launched or successfully stopped. Full M5 and the original build goal remain in progress.

The dedicated command acknowledges loss of uncommitted target writes. Its receipt binds exact prepared/launched hashes, helper and microVM process identities, host boot, resource drain and target payload removal. The source checkpoint and logical machine charge remain until separate typed source cleanup. Missing launched provenance, live original processes, substituted resources and old-boot ownership remain fail-held. Completed cold results and exact no-launch disposal results are distinct winners; competing authority cannot release the same holds twice.

## Validation state

Shared contract/grant native race tests passed (hostruntime 3.049s, executiongrant 1.799s) and vet passed. Integrated product checks and installed acceptance remain pending.

The lab-only fixture watches the exact cold attempt's launched provenance, pauses the exact installed helper and node through pidfds, and requires no started/completed record. It verifies the live microVM and recorded cgroup, waits beyond the original 30-second grant lifetime, and checks all reservations remain held. It then kills only the pinned helper, verifies both original process exits and an empty cgroup, and requests explicit recovery before releasing the node. An exact recovery receipt must precede target release; separate source cleanup must precede final reservation release. This is a test design, not runtime acceptance.

Fresh guest preflight at 04:57:39 UTC found the prior fixture absent, no network namespaces, forwarding disabled, local object storage active and old quarantine preserved. Only the isolated `agents-cloud-m0-01` is a mutation target; parent inspection remains read-only. The owned local PostgreSQL fixture is bounded to one CPU, 512 MiB and 128 tasks.

Cold-owner lifecycle parity, corrupted-RAM disk-only recovery, independent-host/storage durability, marker-only launch ambiguity and full M0–M7 remain open.

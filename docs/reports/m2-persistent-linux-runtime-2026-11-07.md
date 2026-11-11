# Persistent Linux runtime verification — 7 November 2026

Final run `service-split-c07c74805135` passed with verified cleanup and 196 matching VM/local hashes. [PR #32](https://github.com/ccycv/agents-cloud/pull/32) merged `d0b07244edae38b3978f934dd717ee5e9bd32b80`, reviewed `44513466459feaa8e85cd1b56d5b76a182613ac8`. Evidence, final/initial manifests, validation commands and parent observation are retained under `evidence/m2-persistent-linux-runtime/`.

The implemented slice uses a dedicated Ed25519 execution grant with root-trusted node/public key, current control-plane authority and prior command ACK. Grants are capped at 90 seconds and checked after fresh local generation and against startup deadline. Grant signing uses a separate key from the certificate authority.

The fixed profile supports one active no-NIC Linux runtime: one vCPU, 256 MiB guest plus 512 MiB overhead, 768 MiB cgroup limit, 256 MiB disk and 512 MiB headroom. Local checks require writable XFS free space at least 768 MiB plus 512 MiB per retained runtime, and 1,024 MiB available memory. Qualified smoke networking does not add a NIC to this runtime.

The service-owned manager uses anchored API/vsock descriptors and pidfd/proc ownership, with Wait deferred until Stop. Explicit `runtime-start`, `runtime-inspect` and `runtime-stop --operation ID` consume received commands. Request disconnect is intended to preserve runtime lifetime; uncertain restart refuses PID adoption. Stop retains disks. Control-plane observed state remains pending and reservations remain held until future controller reconciliation.

Final evidence verifies the scoped lifecycle described below. See [architecture](../architecture/persistent-linux-runtime.md). Full M2 and original M0/M1/M3–M7 gates remain open.

## Final lifecycle evidence

The final run interrupted the client after durable launch intent but before the started response; guest boot continued. Exact start replay returned the same child. Stop preserved writable disks, and offline debugfs inspection verified the synced guest write. Repeating start for that terminal operation did not launch another guest. A second guest was stopped by graceful helper shutdown; after helper restart, historical inspect preserved its terminal result.

This proves the bounded first lifecycle, not restart into a new machine generation or deletion. The runtime has no NIC and uses the fixed profile above. Control-plane observed state remains pending and capacity reservations remain held. Controller lifecycle reconciliation is next.

## Tests and revision boundaries

Final race tests passed: hostruntime 3.700 s, localhelper 6.284 s, nodeclient 4.156 s and cmd/node-agent 1.013 s; vet passed. Unchanged initial suites passed: executiongrant 1.021 s, config 1.013 s, machines 19.482 s and HTTP 4.012 s. Control-plane build passed. Initial compile errors (an import cycle, then a pointer comparison) were corrected before live execution and are retained in validation history.

Initial run `service-split-94ceb8c45555` is retained separately; it predates Stop hardening and the final disconnect fixture. Its pass is not final-source evidence. Final source review reported no blockers in helper/grant work; exact-commit review completed for the merged revision.

The fresh parent observation at 09:05:41.143230Z preserved eight baseline container identities and normalized firewall rules. The existing rtkit discrepancy remains at 54/55 baseline services, with the same additionally observed services. No parent changes were performed. Full M0–M7 scope remains open.

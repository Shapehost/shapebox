# Managed IPv4 forwarding — isolated reboot acceptance, 13 November 2026

The `codex/managed-ipv4-forwarding` branch adds explicit, default-off forwarding management to split-service installation. **Run `service-split-d48583222529` passed opt-in apply/replay, isolated-VM reboot, restricted guest networking and explicit recovery with verified cleanup at source revision `6af13eaecda760d77065e4b3d149a29210a9076c`.** All 356 retained source hashes match. This closes this bounded isolated reboot fixture, not the complete clean-host installation or M0/M1 exit gates.

An opted-in plan records a bounded network snapshot and installs a root oneshot dependency before the helper. The unit waits for systemd-sysctl and network-online. Preparation changes only global forwarding and restores the previous all.accept_redirects value; global/default/interface forwarding effects are explicit. Unknown configuration keys, unsupported kernel behavior and requested/active LRO fail closed. Omitted/false configuration preserves legacy plan encoding and unit behavior.

Per-boot intent/completion records precede and follow mutation. Health and replay read the completed journal and compare the config, boot, interface identities and exact current snapshot. Explicit rollback requires inactive managed services, no delegated or known legacy runtime cgroup residue, no owned namespaces and no unresolved durable runtime ownership. Every rollback write is checked against its deterministic expected full state before and afterward. These boundaries are described in [the architecture contract](../architecture/managed-ipv4-forwarding.md).

## Checks and review findings

Focused race checks passed for serviceinstall (1.041 s), cmd/node-agent (1.015 s) and cmd/vmctl (1.061 s). After adding the exact legacy persistent cgroup to the drain guard, the affected serviceinstall rerun passed in 1.041 s. After bounding private configuration/journal reads, serviceinstall passed again in 1.043 s. Scoped serviceinstall vet and the existing runtime/node/CLI vet checks passed. Four Linux binaries and the Darwin CLI built successfully.

Source review findings were resolved for orphan runtime detection, the omitted `/sys/fs/cgroup/agents-cloud-helper-persistent` root, completed-journal verification during health/replay, full-state drift checks between rollback writes, and network-online startup ordering. Tests include bounded feature parsing, interrupted/missing journal completion, boot/config mismatch, symlink rejection, unknown runtime ownership and interface replacement during rollback. No actual host result is inferred from these tests.

## Limits and remaining acceptance

- Health/replay uses strict snapshot equality. New or changed interfaces are not accepted merely because their names resemble owned runtime interfaces.
- Journals retain at most 64 boot directories. There is no automatic garbage collection.
- Nonempty restart history is conservatively refused during rollback rather than guessed to be terminal.
- Interrupted rollback remains blocked for explicit investigation; this is not a generic uninstall implementation.
- Kernel observation and mutation are separate operations. The implementation detects drift but does not provide an atomic fence against concurrent root network managers.
- The actual isolated Ubuntu kernel and boot sequence passed this fixture. Other hosts, kernels, upgrades and broader clean-host delivery remain unqualified.

The root integrator owns remote execution. This fixture did not authorize parent application or firewall changes. Full M0, M1 and the remaining M0–M7 exit gates remain open.

## First actual attempt

Run `service-split-361138fbd201` at revision `eb8e3e1` failed during repeated service-apply after the initial managed installation succeeded. The forwarding systemd unit was missing from the replay validator's unit-file mode cases, so its correct 0644 mode was rejected as if it were a private 0600 configuration file. The run reported verified cleanup and restored original global forwarding to 1; no reboot was attempted. All 355 tracked source hashes matched. Fresh parent containers, services and firewall were identical between `parent-before.json` and `parent-first-after.json`. The failed run remains separate from the subsequent correction and successful acceptance below.

## Successful isolated reboot acceptance

The [prepare result](evidence/m1-managed-forwarding/service-split-d48583222529-prepare.json) deliberately records `passed: false`, `phase: awaiting_reboot` and deferred cleanup. It proves initial 0→1 preparation and repeated apply preserving the node PID; it is not the final result. The separate [resume result](evidence/m1-managed-forwarding/service-split-d48583222529.json) records `passed: true` and `cleanup_verified: true`. The [356-file source manifest](evidence/m1-managed-forwarding/service-split-d48583222529-source-sha256.json) matches revision `6af13ea`.

After reboot, the static network unit activated as the helper's dependency and automatically changed fresh-boot forwarding from 0 to 1. Enrollment identity persisted; a new challenge and generation were accepted before policy-bound Ready and guest admission. Recovery while the helper was active was rejected without journal or forwarding mutation. A real restricted guest passed DNS, HTTP and TCP 443 plus reported IPv6, private-address, metadata, gateway, other-port and spoofing denial checks.

The fixture stopped and deleted the guest, stopped the owned services, and performed explicit same-boot rollback with a durable tombstone. It then restored the original global forwarding policy to 1 using the current boot's interface inventory, without replaying old-boot interfaces. Owned runtime, services, private checkpoint and disposable database schema were cleaned up. These observations do not establish arbitrary uninstall, upgrade or crash recovery support.

Fresh parent observations from [10:09:13.948899 UTC](evidence/m1-managed-forwarding/parent-first-after.json) to [10:14:47.250375 UTC](evidence/m1-managed-forwarding/parent-after.json) have identical current container pairs, running-service lists and normalized firewall hash. Historical baseline differences remain visible in those files and are not claimed restored or attributed to this run.

The replay correction validates the network unit's exact 0644 mode and planned hash, and binds private network configuration to its installation directory and plan digest. Qualification completion now precedes strict repeated-apply snapshot checks. Final affected serviceinstall race tests passed in 1.041 seconds; scoped vet, four Linux binaries and the Darwin CLI build passed. Exact source review found no remaining blockers before the successful actual run. Forwarding PR finalization remains separate from this acceptance; bounded guest-file foundations are the next implementation increment.

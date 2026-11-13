# Managed IPv4 forwarding — source validation, 13 November 2026

The `codex/managed-ipv4-forwarding` branch adds explicit, default-off forwarding management to split-service installation. **Actual forwarding apply, reboot persistence, guest networking and recovery acceptance have not run.** Source checks do not close the clean-host installation or reboot prerequisite.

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
- Upstream Linux 6.8 inspection informs the supported contract; the actual Ubuntu kernel and boot sequence still require isolated validation.

The next acceptance fixture must exercise opt-in apply/replay, explicit recovery negatives, reboot persistence through the owned unit, actual restricted guest networking, cleanup and a fresh parent-preservation interval. The root integrator owns all remote execution. No parent application or firewall mutation is authorized by this report. Full M0, M1 and the remaining M0–M7 exit gates remain open.

## First actual attempt

Run `service-split-361138fbd201` at revision `eb8e3e1` failed during repeated service-apply after the initial managed installation succeeded. The forwarding systemd unit was missing from the replay validator's unit-file mode cases, so its correct 0644 mode was rejected as if it were a private 0600 configuration file. The run reported verified cleanup and restored original global forwarding to 1; no reboot was attempted. All 355 tracked source hashes matched. Fresh parent containers, services and firewall were identical between `parent-before.json` and `parent-first-after.json`. The failed run remains separate from the subsequent correction and future acceptance.

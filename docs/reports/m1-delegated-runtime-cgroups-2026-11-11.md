# Delegated runtime cgroups — repeated acceptance verified, 13 November 2026

Two consecutive complete installed-service runs passed without harness writes to root cgroup controllers: `service-split-3a79cf72f1d2` in 568.960334 seconds and `service-split-b556d0514c39` in 568.453568 seconds. Both verified cleanup and matched 289 local/VM source hashes. Systemd supplied CPU, memory and PID delegation; actual jailed runtimes used helper-configured limits and atomic cgroup placement. Final source review at `97d9a06cff83ebab3704e94e4a033501f7610994` found no blockers; later changes only add this evidence/documentation. Full M1 and reboot/forwarding acceptance remain open.

Python compilation passed for `scripts/lab/managed_smoke.py` and `scripts/lab/service_split_smoke.py`. The final mechanism uses helper-written/read-back leaf limits and atomic `UseCgroupFD`/`clone3` placement, with all jailer cgroup flags removed; unsupported placement fails closed. Systemd may enable ancestor controllers, while application/jailer ancestor writes are forbidden. Focused race suites passed for hostruntime (5.069 s), localhelper (6.367 s), installer (1.180 s), serviceinstall (1.036 s) and node-agent (1.014 s), along with vet, four Linux builds and the Darwin CLI build. Both full runs verified helper restart/history behavior, empty runtime children before helper shutdown, two concurrent guests, persistence, owned exec and revoked-heartbeat denial. See the [contract](../architecture/delegated-runtime-cgroups.md).

The repeated missing-CPU-delegation setup failures motivated this change; the two final runs establish the bounded delegated-service behavior. Existing guests and parent applications must remain untouched outside the owned fixture. Full milestones remain open.

## Retained first live attempt and generation correction

Run `service-split-69146b05d79d` failed at the first persistent runtime start with verified cleanup. The harness had admitted immutable start commands and then restarted the helper to add runtime trust. Systemd recreated the delegated cgroup, changing the inode bound into the node generation; the helper correctly rejected the stale command generation.

The corrected harness configures runtime trust before admission, explicitly retires old qualification through the existing recovery protocol, and obtains a fresh challenged receipt for the replacement delegation. Empty-fleet helper restarts for capacity configuration and restoration likewise recover qualification before new admissions. Historical stopped runtime inspection remains tested separately. No generation check, clock, expiry or database state is bypassed. The final consecutive runs below resolve this harness failure.

## Subsequent retained attempts

Attempt `service-split-55faf9280f45` failed preflight before guest execution because Ubuntu kernel updates required a reboot. Cleanup was verified. After verifying that no lab helper/node services or Firecracker processes remained, root rebooted only the isolated VM. The replacement boot/kernel requires fresh qualification; no preflight bypass was introduced.

Post-reboot attempt `service-split-42345d55f1a0` reached the managed smoke shutdown/restart check and failed with verified cleanup. Its harness incorrectly parsed a stale-generation `smoke` rejection as a JSON receipt. A delegated service restart replaces the inode bound to smoke generation, so execution replay must fail closed. The corrected harness requires that inode change, rejection without execution evidence, unchanged journal/no recreated cgroup, and exact historical failed receipt retrieval through `smoke-inspect`. The final consecutive runs below resolve this harness failure.

The 13 November post-reboot attempt has 289 matching source hashes. Its parent observation window was mid-run (07:18:09Z) through after cleanup (07:27:46Z), with containers, running services and normalized firewall unchanged; it is not a full before/after baseline. A fresh baseline was captured before corrected run `service-split-64b609d87f82`. No parent application changes were performed.

The outer VM CPU configuration was read back without mutation: four vCPUs, each capped at 100000/100000 microseconds, with no aggregate domain cap. Earlier shorthand describing a one-core outer cap is not supported by these current cgroup/XML observations. The delegated runtime retains its separate one-vCPU leaf limits. See the architecture contract for the libvirt distinction.

Run `service-split-64b609d87f82` again reached the final managed smoke restart check, then failed because the new stderr assertion compared text to captured bytes. Cleanup was verified. The bytes assertion is corrected; this attempt is retained and does not count as a passing run. Its 289 source hashes matched, and the fresh parent before/after containers, services and firewall remained identical.

Focused managed restart/history run `service-split-a021e4f80d9f` passed with cleanup after the bytes assertion fix, with 289 matching source hashes. It proves the corrected tail checks, not the complete two-guest fixture. The subsequent full run `service-split-aee63466ac92` failed as recorded below; this focused pass does not count toward complete-run acceptance.

Full run `service-split-aee63466ac92` completed runtime/restart/history checks, then failed the final revocation assertion because it compared against an earlier lifecycle sequence before later requalification heartbeats. Cleanup was verified and 289 source hashes matched. The corrected assertion captures the stopped agent's current server sequence immediately before revocation and verifies the denied heartbeat cannot change it. This attempt is retained as failed, not a complete pass.

## Consecutive complete passes

`service-split-3a79cf72f1d2` completed the full fixture with cleanup in 568.960334 seconds. Its 289-file source binding and actual runtime/restart/history assertions are separate from the focused `a021e4f80d9f` pass. The fresh parent interval from 07:50:45Z to 08:00:38Z preserved containers, running services and firewall exactly. Evidence is retained under [delegated cgroups](evidence/m1-delegated-cgroups/).

The second complete run `service-split-b556d0514c39` passed in 568.453568 seconds with cleanup and the same 289 source hashes. Its fresh parent interval, 08:00:38Z–08:10:34Z, again preserved containers, running services and normalized firewall rules. No parent application mutations were performed. Earlier failed attempts remain retained as failures. This verifies repeated delegated installation/runtime behavior; complete M1 and persistent forwarding after reboot remain open.

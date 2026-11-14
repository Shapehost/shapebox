# Controlled node memory pressure — 14 November 2026

Harness source `2f42bfa` adds an opt-in, fixed-VM OOM experiment around the already installed 256 MiB node service. The [procedure and acceptance boundaries](../node-memory-pressure.md) distinguish forced node-victim recovery from natural worker OOM, publication journals, workload sizing and full milestone readiness.

## Source and fixture validation

Nineteen focused Python checks passed both locally and inside the isolated Linux VM: seven pressure-primitive tests, two recovery tests, two prior memory-policy tests, one runtime-install contract test and seven generation-capture tests. They cover attribution refusal, original-counter handling, foreign membership, watchdog/direct-child cleanup, exact identity/heartbeat recovery and prior fixture behavior. Python compilation and diff checks passed. Source review identified a missing wrapper start-time comparison; the final source binds both PID and start ticks to the primitive's exact victim.

No Go product source changed. All 591 product/module files were compared with the prior accepted runtime build, and its four binaries were copied only after exact hash verification. The source manifest records 668 delivered source files, matching before execution. Node SHA256 remains `5cc9e68a2ce18dd9a93b11b2bdf6c0f38470e440f66ecf384750c67d1c423683`; pinned guest SHA256 remains `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`. This is reuse of tested binaries with matching product inputs, not a new product build or rerun of the earlier Go suite.

## Experimental conditions

The supervisor remains outside `/system.slice/agents-cloud-node.service`. It verifies the exact executable, node PID/start time, UID/GID and capabilities, leaf membership, cgroup identity, installed policy and VM headroom. It suspends the node by pidfd and admits one bounded, OOM-protected stress child into that leaf. The child has an eight-second alarm, 512 MiB address-space limit and 384 MiB allocation ceiling; the supervisor has its own deadline. Failure cleanup removes pressure before resuming a surviving exact node. No node victim-score, cgroup limit, OOM-group policy or installed unit setting is changed.

Acceptance requires original-descriptor OOM counter proof plus cursor-bounded kernel records identifying the exact memory-cgroup victim, and then exactly one automatic node restart with identity and heartbeats preserved. The two-guest trace separately checks both live guest process identities, boot IDs and markers, then package execution, cold restart, deletion, final installer replay and cleanup. A missing proof remains inconclusive.

## Remaining gates

The forced conditions do not show that a normal workload naturally exceeds or fits the budget. Publication/import resume/cancel/drain journals still require pressure acceptance after fresh publication credential installation is implemented. Ancestor capacity, helper memory enforcement, generation-bound CP capacity, managed compressed-v2 qualification, independent-host/storage recovery and full M0–M7 remain open.

Evidence is retained in [the evidence directory](evidence/m1-node-memory-pressure/). The live result below passed terminal inspection.

## Live acceptance

Run `service-split-b1f8c2cb6bad` passed on its first live pressure attempt in **367.595916 seconds**, with 32 guest commands and verified cleanup. The original node was PID 17800/start ticks 1129295; the replacement was PID 18466/start ticks 1146443. The restart count changed from 0 to 1 through the existing service restart policy.

The original cgroup identity was device 28/inode 10336, with its event descriptor device 28/inode 10368. Captured counters changed `oom=0→1` and `oom_kill=0→1`; `oom_group_kill` remained 0. Kernel records after the captured cursor identified `CONSTRAINT_MEMCG`, the exact node leaf as both OOM and task cgroup, PID 17800, UID 61002 and `node-agent`, followed by the matching killed-process record. The supervisor observed the old pidfd exit and reaped the pressure child in **0.177334293 seconds** from pressure authorization. This elapsed value is the pressure/cleanup interval, not service recovery latency. The unchanged observed settings were `OOMPolicy=stop`, `memory.oom.group=0`, node `oom_score_adj=0`, MemoryMax 256 MiB and zero swap. VM available memory before the attempt was 15569436672 bytes.

After automatic restart, the same enrolled identity and configuration remained, heartbeats advanced, and helper/gateway process identities were unchanged. Both guest process ownership records, boot IDs and root/data markers survived the node loss. Subsequent package execution, first-guest cold restart, peer preservation, running deletion and reservation release passed. Final completed-plan replay preserved the replacement node and its memory policy.

All 668 source hashes matched before/after. VM networking and immediate parent container/service/firewall observations were unchanged. The disposable node/helper installation and pressure processes were absent after cleanup; PostgreSQL and local storage remained active and DATA stayed root0700. No parent application or service configuration was changed. The separate final state check found no remaining pressure supervisor or child.

This result is intentionally `publication_recovery_qualified=false` and `compressed_v2_qualified=false`. Next implement fresh, protected publication credential installation, then qualify publication resume/cancel/drain under attributed node OOM. Host/CP capacity evidence and original milestone gates remain separate.

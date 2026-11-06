# Helper Linux smoke verification — 6 November 2026

The final actual jailed Linux smoke passed in the isolated lab. [Run helper-linux-0f5887b053e8](evidence/m1-helper-linux-smoke/helper-linux-0f5887b053e8.json) completed in 2.829733 seconds with verified cleanup. It includes successful boot and isolation, completed receipt replay, active-operation shutdown cleanup, failed receipt replay after helper restart, and unfinished-intent rejection after restart. This qualifies the bounded no-NIC smoke only; every response retains `ready: false`.

The successful guest reported state `Running` and boot ID `033d9c51-6449-425d-8100-e73064f8067b`. The block probe, runtime UID 61001, seccomp mode 2, cgroup membership, separate network namespace and chroot checks passed. A second active jailer operation was canceled during helper shutdown; cleanup completed and a durable failed receipt was retained. Restarting the helper replayed that exact failed receipt without launching another runtime. A separate unfinished intent blocked launch after a helper process restart.

The final node-agent binary SHA-256 is `1f2fcad907a8f2023cec346bfa710a7e394b852fc8356256da56f0371be1c9b0`; harness SHA-256 is `9a1fe626dc2d21b22f1b8ddad7e7024701a3372344235c2c633015346abe83ac`. The receipt records the guest-agent digest and trusted profile with Firecracker, jailer, kernel, root and data artifact digests. The helper profile hash is `4ed5fd03b8f440255d5602cd01afd212f3d1865071f6a9ccb1298204eec71300`.

| Attempt | Result | Evidence boundary |
| --- | --- | --- |
| [497770e691b4](evidence/m1-helper-linux-smoke/helper-linux-497770e691b4.json) | Failed before launch, 0.214406 s; cleanup passed | Cached Firecracker was owned by the Ubuntu user. The harness now copies digest-verified artifacts into its owned root-controlled location without relaxing ownership checks. |
| [81a67cc3635d](evidence/m1-helper-linux-smoke/helper-linux-81a67cc3635d.json) | Passed, 2.266780 s; cleanup passed | Boot/isolation/exact replay and unfinished intent tested before the shutdown review fix; no helper restart in that recovery check. |
| [0f5887b053e8](evidence/m1-helper-linux-smoke/helper-linux-0f5887b053e8.json) | Passed, 2.829733 s; cleanup passed | Final shutdown fix, active cancellation, restart replay and restart ambiguity checks included. |

Review identified that graceful helper shutdown needed to wait for active smoke cleanup. The implementation was fixed before the final run. Focused Go 1.27.3 race tests passed for hostruntime (1.196 s), localhelper (6.262 s) and cmd/node-agent (1.012 s); focused vet passed. The earlier pass is not evidence for this later revision. PR review and merge are pending.

See [contract and remaining acceptance](../architecture/helper-linux-smoke.md). Dedicated unprivileged service integration, complete readiness smoke stages, runtime reconciliation, networking, original M0 hardware/checkpoint gates and later product milestones remain open. A separate fresh read-only parent comparison after the final smoke preserved all eight baseline Docker ID/name pairs, all 55 baseline services running, and normalized nftables rules. Source formatting was fetched and the harness hash matched the receipt. This remains isolated-lab evidence, not production qualification.

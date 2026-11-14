# Isolated node memory-pressure qualification

The lab-only pressure test targets the installed node service in the authorized `agents-cloud-m0-01` VM. It is not a production fault switch. The target is the fixed `/system.slice/agents-cloud-node.service` leaf with a 256 MiB limit, zero swap, the expected executable and UID/GID61002. The helper, guests, gateway, PostgreSQL, local object store and parent host are not pressure targets.

The test deliberately suspends the exact node through a pidfd. A disposable stress child enters only that leaf, protects only itself from kernel OOM selection, and touches bounded anonymous memory. This forces the verified node to be the eligible victim under controlled contention. It does not simulate natural worker allocation and does not establish that a production workload fits the selected budget.

An independent supervisor remains outside the leaf, owns the child and node pidfds, and cleans up even if the caller disappears. Child and supervisor deadlines, address-space and allocation ceilings bound the attempt. The supervisor resumes a surviving node on failure. The test does not modify installed limits, unit text, node victim score or OOM-group policy. Foreign cgroup members, changed identities, unknown settings or insufficient VM memory headroom cause refusal before pressure.

Acceptance requires all of:

- The original cgroup's identified event source records exactly one OOM kill during the attempt.
- Kernel records identify a memory-cgroup OOM and the exact node PID, UID and cgroup, with a matching killed-node record after the captured journal cursor.
- The old node pidfd exits and the pressure child is terminated and reaped within its bound.
- The ordinary service policy automatically starts one replacement with the expected executable, credentials, memory limit and zero swap.
- The enrolled node identity is unchanged and its heartbeat sequence advances.
- The helper and gateway identities and generated configuration remain unchanged.
- Both guest process identities, boot IDs and persistent markers remain unchanged; authenticated execution resumes.
- The remaining package/cold-restart/deletion trace passes, final installer replay preserves the replacement node, and owned cleanup and host/network preservation pass.

Missing victim or original-counter evidence is inconclusive. A SIGKILL, restart count, generic OOM message, or replacement-cgroup counter alone is not acceptance. The failed/inconclusive attempt must remain recorded.

Invoke the existing fresh-runtime lab mode with `--node-memory-pressure --runtime-install-policy --linux-product-candidate <pinned-candidate-directory>`. The pressure mode cannot be combined with historical configuration-mutating fault fixtures. It is single-use within the run and preserves the original installation contract.

This test covers node recovery with two active guests. Publication/import interruption, cancellation and drain journals require their own acceptance. Fresh publication credentials through the installer, effective ancestor capacity, helper memory enforcement, generation-bound CP capacity, managed compressed-v2 qualification and the original M0–M7/off-host gates remain open.

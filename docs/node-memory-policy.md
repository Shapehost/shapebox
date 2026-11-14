# Explicit node-process memory policy

The split-service installer accepts an optional `resource_policy` in its configuration. This is a fresh-install and completed-plan replay feature. It does not upgrade existing installations or qualify compressed publication readiness. Omitting the policy preserves the legacy installation path; legacy installations have no limit qualification from this feature.

The following values are an experimental lab example, not production sizing recommendations. Quantities in this policy are bytes. The runtime capacity configuration uses MiB.

```json
{
  "resource_policy": {
    "version": 1,
    "node": {
      "memory_max_bytes": 268435456,
      "swap_max_bytes": 0,
      "transfer_slots": 1
    },
    "host": {
      "system_reserve_bytes": 2147483648,
      "helper_reserve_bytes": 268435456,
      "node_reserve_bytes": 268435456,
      "runtime_budget_bytes": 2147483648
    }
  }
}
```

These fields augment the existing service-install configuration. Every reserve must be explicit. The installer rejects allocations whose sum exceeds the host's observed `MemTotal`, a node reserve smaller than its process maximum, nonzero swap, unsupported versions or transfer-slot counts, and runtime plus qualification capacities larger than the runtime budget. Available/free memory is not substituted for total capacity. Apply checks the current total again before installation or replay.

The node unit receives `MemoryMax` and `MemorySwapMax=0`. Completion verifies systemd properties and the corresponding cgroup-v2 kernel files, process membership and process identity. Completed replay verifies those values again and refuses changed state. This readback proves the configured leaf limit at observation time; it does not establish workload sizing, OOM recovery, available ancestor capacity or protection from other host consumers. System and helper reserves are accounting allowances, not enforced cgroup limits. The helper's delegated guest tree is not constrained by the node process limit.

Runtime-enabled nodes using a policy must supply an explicit `runtime` configuration containing a protected `trust_file`, `capacity` using the existing fleet-limit schema, and an optional `qualification_reserve`. The reserve must match whether automatic qualification is enabled. The installer pins the trust file, installs it root-only, and generates the helper's runtime configuration. Unknown runtime capacity is rejected rather than counted as zero. An inventory-only node with no runtime configuration uses zero runtime allocation; this does not qualify runtime execution.

The trust document identifies the intended node and Ed25519 public key. New enrollment tickets reserve the identity before redemption; bind that reservation to `expected_node_id` and the runtime trust as described in [fresh runtime installation](runtime-installation.md). The execution public key still comes from protected administrator provisioning. Do not substitute another node's trust or modify generated helper configuration after installation to claim clean-install acceptance.

Fresh managed compressed-v2 admission remains disabled. Before enabling it, qualify generation-bound policy evidence, CP capacity checks, actual worker memory and interruption/recovery behavior, and the relevant runtime/storage gates. Independent storage and second-host recovery remain separate requirements.

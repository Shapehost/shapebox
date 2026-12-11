# Node installer preflight and plan

`shapebox node install` currently supports observation and a durable proposed plan only. These observation/plan modes do not install packages, create services, format storage, modify networking or make a node Ready. The separate [inventory-agent apply workflow](node-installer-apply.md) uses a concrete version-2 plan. Use the [isolated lab report](reports/m1-installer-preflight-2026-11-06.md) for actual evidence.

Prepare an effective-user-owned regular config file with no group/other access. It rejects symlinks, unknown fields, trailing JSON and invalid paths/digests. For example, replace every placeholder with an existing owned path and independently verified lowercase SHA-256:

```json
{
  "data_dir": "/var/lib/shapebox",
  "min_memory_bytes": 1073741824,
  "min_disk_bytes": 4294967296,
  "artifacts": [
    {"kind":"node-agent","path":"/ABSOLUTE/node-agent","sha256":"REPLACE_WITH_64_LOWERCASE_HEX"},
    {"kind":"firecracker","path":"/ABSOLUTE/firecracker","sha256":"REPLACE_WITH_64_LOWERCASE_HEX"},
    {"kind":"jailer","path":"/ABSOLUTE/jailer","sha256":"REPLACE_WITH_64_LOWERCASE_HEX"}
  ]
}
```

The example thresholds mirror one lab policy, not supported production minima. Select positive memory/disk requirements for the actual planned workload, host reserve and checkpoint headroom. `node_config_file` is optional and, when provided, must be an absolute clean path. `data_dir` must already be the intended mounted storage; an empty or unmounted disk is never inferred disposable. It must be owned by root with mode exactly 0700; otherwise preflight reports `storage.data_boundary` as Blocked ([INS-42](security/findings-register.md#ins-42)).

```sh
./bin/shapebox node install --preflight --config /ABSOLUTE/PRIVATE/installer.json
./bin/shapebox node install --plan --config /ABSOLUTE/PRIVATE/installer.json \
  --output /ABSOLUTE/PRIVATE/new-plan.json
```

Each command obtains fresh observations within a30-second context. Plan creation records config, observed host/storage identity and proposed steps, publishes a new mode0600 file and refuses overwrite. Read JSON findings as well as the exit code: unmet prerequisites return a nonzero result; a plan can describe blocked findings and must not be treated as approval to apply. The plan is an observation-bound proposal, not a guarantee that conditions remain unchanged later.

Observations include OS/architecture/kernel, CPU virtualization, KVM device access, cgroup controllers, systemd, available memory/disk, storage identity/read-only state, clock/reboot status and artifact hashes. Read-only XFS inspection does not prove reflink behavior or run an actual microVM. `PreflightPassed` means these observations meet this config; it is not installation completion or Ready.

The product accepts supported generic Ubuntu24.04 hosts. The separate lab harness is guarded to `agents-cloud-m0-01` and checks scoped before/after state. The informational version-1 plan remains non-applicable; the separate version-2 inventory-agent workflow implements scoped apply. The next slice must revalidate plan/artifact/host identity, journal explicit changes, handle interruption/replay and preserve unrelated applications, SSH/network configuration and storage. Explicit physical-device preparation remains a separately authorized operation.

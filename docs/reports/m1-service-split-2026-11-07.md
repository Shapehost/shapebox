# Unprivileged node and root helper service verification

The final isolated-lab run [service-split-2068aa371253](evidence/m1-service-split/service-split-2068aa371253.json) passed in 1.721741 seconds with verified cleanup. It exercised the actual systemd units, TLS control-plane process and PostgreSQL test schema in `agents-cloud-m0-01`. The parent host's eight baseline container ID/name pairs, 55 running services and normalized nftables rules were checked again after the final run and preserved.

The agent ran as UID/GID 61002 with zero effective capabilities; the helper ran as UID 0. The data root remained mode 0700. The agent could not read the protected configuration directory, original ticket or data root, but could authenticate to its helper socket. Another UID with the same socket group was rejected. Systemd's read-only credential mount supported enrollment without weakening the general private-key file reader.

The installed agent reported a separately labelled helper observation (`available`, `PreflightPassed`, `reported_only: true`, `ready: false`). Its own sandbox correctly reported no KVM device. The node remained `Validating`. Reapplying the same installation preserved the service PID and disabled boot-enable policy. Restarting the control plane and agent preserved the key, certificate, node ID and monotonic heartbeat sequence. Revocation returned HTTP 403 without changing the revoked node's last accepted sequence.

A foreign fixed configuration root was refused before installation intent or changes. The installer records root-controlled ownership and integrity metadata, including state and reserved bind-target inode/UID/GID. Completed replay verifies required hashes and fixed file modes. Incomplete intent fails closed for explicit recovery; this is not automatic interrupted-install repair or migration of the prior root inventory service.

## Validation and revision boundary

On Go 1.27.3 in the isolated VM:

- `go test -p 2 -race -count=1 ./internal/serviceinstall ./internal/nodeclient ./internal/localhelper ./cmd/node-agent ./cmd/vmctl` passed (1.052 s, 1.155 s, 6.263 s, 1.012 s and 1.036 s respectively).
- `go vet ./internal/serviceinstall ./internal/nodeclient ./internal/localhelper ./cmd/node-agent ./cmd/vmctl` passed.
- Actual service harness passed after the final completion-record hardening. The evidence receipt binds the vmctl, node-agent and control-plane binary digests and harness digest.
- Python syntax compilation and `git diff --check` passed.
- All 114 tested Go source/module/harness hashes matched the local tree; [immutable manifest](evidence/m1-service-split/tested-source-sha256.json).

Final vmctl SHA-256: `c240c1f59c7bfd21d7dee2066b08f19c85f00e9633131735d1dba4823b641c60`. Node-agent SHA-256: `37be516d458da1208d7776f533bab22d7f5f6fc95da548f63038a93012a3d6fc`. Harness SHA-256: `4ee5574c0dcc7132eb81c1623d1e7d2bf3c2b316552c42bd42657d6fec74b8f9`.

## Retained attempts

| Run | Result | Evidence boundary |
| --- | --- | --- |
| [f92b6680f13f](evidence/m1-service-split/service-split-f92b6680f13f.json) | Failed planning; cleanup passed | Ubuntu `getent initgroups` omits the primary group when there are no supplementary groups. Account validation now accepts that form while rejecting extra groups. |
| [2d8f8ad53c46](evidence/m1-service-split/service-split-2d8f8ad53c46.json) | Failed immediate service UID check; cleanup passed | `Type=simple` start can return before the service finishes dropping privileges. Installation now waits up to ten seconds for verified service state and UID/GID. |
| [bce0c52ca626](evidence/m1-service-split/service-split-bce0c52ca626.json) | Harness failed; cleanup passed | The harness read the old inventory-state path after the new service had enrolled. Corrected to `DATA/service-agent/identity.json`; product code was unchanged by this correction. |
| [13f48992c687](evidence/m1-service-split/service-split-13f48992c687.json) | Passed; cleanup passed | First complete service run, before final journal hash/mode hardening. |
| [2068aa371253](evidence/m1-service-split/service-split-2068aa371253.json) | Passed; cleanup passed | Final tested revision with strict completion-record checks. |

The temporary services, fixed installation paths, account/group, credentials and test database schema were removed. The product requires an explicitly preprovisioned account; account creation/removal belongs only to the scoped lab harness. See the [installation runbook](../runbooks/service-install.md).

This proves service separation and observation, not Ready admission. Optional smoke under the managed helper service, complete DNS/egress/isolation qualification, generation-bound readiness, interrupted-install reconciliation, upgrades/uninstall, independent-host/off-host M0 gates and later milestones remain open. No production deployment or hosted CI was added.

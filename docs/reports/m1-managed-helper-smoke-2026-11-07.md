# Managed helper smoke verification

The actual installed helper service passed the jailed Linux smoke and service-stop cleanup test in `agents-cloud-m0-01`. Final run [service-split-de101d2a2b84](evidence/m1-managed-helper/service-split-de101d2a2b84.json) completed in 4.292164 seconds with verified cleanup. The test exercised the same concrete service installer, protected profile, preprovisioned agent UID and systemd unit used by the service-split implementation.

The authorized UID 61002 submitted only an operation ID. The root helper launched the pinned Firecracker/jailer under runtime UID 61001, observed a running guest and boot ID, verified the disk write/read, seccomp mode 2, cgroup limits, chroot and separate network namespace, then persisted a successful clean receipt. A repeated operation returned the exact receipt.

During a second launch, the harness stopped `agents-cloud-helper.service` through systemd. The helper completed cleanup and persisted a failed receipt before service shutdown finished. Restarting the service preserved that receipt and returned it without relaunch. Cancellation happened during launch; it is not evidence of cancellation after guest readiness. The ordinary service checks also passed: unprivileged agent, empty capabilities, root-input denial, exact socket UID, enrollment, repeat install, restart identity and revoked mTLS403.

The runtime fixture verifies pinned BusyBox, Firecracker, jailer and kernel inputs, builds disposable guest disks and reserves only its own cgroup parent. It preserves runtime journals before cleanup and refuses to delete a fixture whose owned run directory or cgroup still has resources. Unprivileged test clients receive a minimal environment, excluding the database test environment. The first pass [993f679d5bb8](evidence/m1-managed-helper/service-split-993f679d5bb8.json) predates that environment tightening; the final pass validates it.

Validation: Python syntax compilation, `git diff --check`, and the actual installed-service harness passed. No Go production source changed, so the focused Go race/vet suite from PR #18 was not redundantly rerun. Final harness and fixture SHA-256 values match the exported receipt. The parent comparison after the final run preserved all eight baseline containers, all 55 running services and normalized nftables rules. Temporary services, account/group, disks, namespaces, cgroup and test schema were cleaned up.

Run the lab acceptance only inside the nominated isolated VM:

```sh
python3 scripts/lab/service_split_smoke.py --runtime-smoke
```

The receipt remains `linux_smoke_only` with `ready: false`. This closes the managed-service execution check, not complete readiness: DNS/egress qualification, broader network negatives, generation-bound admission, runtime reconciliation, original M0 gates and remaining product milestones are still required.

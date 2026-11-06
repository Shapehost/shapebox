# Installer preflight and durable plan — 6 November 2026

Actual run [`installer-preflight-74223663279f`](evidence/m1-installer-preflight/installer-preflight-74223663279f.json) passed in 0.931391 seconds with cleanup verified. It performed read-only host observation and explicitly wrote a private plan; it did not apply installation changes or qualify Ready. The receipt binds vmctl and harness hashes, observed identity and exact artifact pins. Exact commit `68813906de14c6dcd6921d4646242fdafe9fc666` passed review with no blockers and source/harness hash verification; [PR #13](https://github.com/ccycv/agents-cloud/pull/13) merged as `a08e7da`.

The lab reported Ubuntu 24.04 amd64, kernel 6.8.0-147-generic, writable XFS mount 54/device 64784/inode 128, 15,793,676,288 bytes available memory and 45,995,151,360 bytes available disk. CPU virtualization, read/write KVM device open, required cgroup-v2 controllers, systemd and synchronized clock checks passed; reboot-required was false. KVM device open is not a VM-create/boot qualification. Read-only inspection explicitly leaves reflink/full-copy behavior unverified.

The protected configuration used operator-selected 1 GiB memory/4 GiB disk thresholds for this lab experiment only. They are not product minimums or density promises. Node-agent, Firecracker and jailer file digests matched their supplied pins. Preflight and plan returned exit 0/PreflightPassed. The output plan matched stdout, had mode 0600 and refused overwrite. A deliberately incorrect artifact digest produced the specific blocked finding rather than an unrelated failure.

Before/after comparisons preserved mounts, routes, sysctls, enabled units and data-directory entries. The only intended write was the private plan/test evidence. Cleanup passed. These scoped comparisons are not a new comprehensive LAN-parent application check.

## Validation and correction

Root reports installer race checks passed in 1.023 seconds, vmctl race checks in 1.042 seconds and vet passed. Review identified missing rejection of a read-only XFS mount; explicit `ST_RDONLY` rejection and its regression test were added before the live run. The wrong-artifact harness negative now asserts the actual digest-mismatch finding. Review findings were resolved with no blockers reported; final reviewed identity and PR #13 merge are recorded above.

[Setup and usage](../node-installer-preflight.md). Generic Ubuntu 24.04 product logic does not hardcode the lab hostname; the remote lab harness does. Apply, installation journals, rollback/recovery, services/network mutation, node smoke and Ready promotion remain later work. Original M0 hardware/Android checkpoint-cycle gates and broader M1 acceptance remain open.

Executed focused checks (Go 1.27.3):

```sh
go test -p 2 -race -count=1 ./internal/installer ./cmd/vmctl
go vet ./internal/installer ./cmd/vmctl
python3 -m py_compile scripts/lab/installer_preflight_smoke.py
```

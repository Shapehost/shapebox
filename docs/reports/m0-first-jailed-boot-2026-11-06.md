# First jailed Linux microVM — 6 November 2026

**Outcome:** first bounded Linux boot through jailer passed inside the isolated Ubuntu 24.04 lab VM. Existing parent applications were preserved. M0 remains open.

Implementation: [boot harness](../../scripts/lab/boot_smoke.py), [artifact manifest](../../scripts/lab/artifacts.json), [run instructions](../../scripts/lab/README.md). The final tested harness SHA-256 is `7bed3f23f1a2dc7cd34184892df75f99cea834e0de415f872cc44c2fef1fb76b`.

## Environment and assertions

Outer VM `agents-cloud-m0-01` on the nominated LAN host, Ubuntu kernel 6.8.0-147, nested AMD KVM, XFS. Firecracker and matching jailer 1.16.0. Inner Linux kernel 6.1.155 from the explicit upstream v1.15 CI object; the v1.16 artifact prefix was empty. Kernel hash is pinned in the manifest, with HTTPS acquisition provenance but no independently verified signature. BusyBox is pinned to its installed static binary digest. No production-template claim.

Verified guest readiness and a synced marker on a separate ext4 data disk; UID/GID 61000; seccomp mode 2 on all four VMM threads; chroot inode identity; separate network namespace; membership and configured memory/CPU/pids limits. No network device was attached. All per-run process/jail/disk/namespace/cgroup resources were cleaned. This does not prove enforcement under exhaustion, guest-agent/vsock readiness, DNS/egress or adversarial tenant isolation.

## Run history

| Run | Result | Disposition |
|---|---|---|
| `m0-7a10b86aa6b54e94` | Failed | Kernel mounted devtmpfs automatically; init attempted a duplicate mount under `set -e` and panicked. Removed redundant mount. Cleanup passed. |
| `m0-379377ac1bff4f32` | Failed assertion after readiness | A textual `/proc/PID/root` comparison was invalid across pivot-root namespaces. Replaced with inode/device identity comparison; no isolation check waived. Cleanup passed. |
| `m0-2498857203a0468b` | Passed | First successful boot/block/isolation smoke. |
| `m0-43d3bc786f6a4ec6` | Passed | Final harness with SIGTERM cleanup and cleanup-error reporting. |
| `m0-4f915119d78b4cfd` | Passed | Same final harness repeated successfully with fresh runtime resources. |

Sanitized machine-readable receipts, including failures, are in [evidence/m0-first-boot](evidence/m0-first-boot/). Raw serial logs remain restricted inside the VM under `/var/lib/agents-cloud/reports/`.

Additional negative test: run a temporary copy of the harness with an all-zero expected kernel digest; it failed with `Kernel checksum mismatch` before allocating any run resources. Temporary test files removed. Final inspection found no run directories, network namespaces or child cgroups left over. No 100-cycle lifecycle qualification credit is claimed from these smoke tests.

## Parent preservation

Read-only comparison against the existing preparation baseline verified all eight original Docker container IDs remained running, all baseline running services remained running, and parsed nftables rules were unchanged after excluding counters/metadata. No parent application, package, network rule or disk configuration was changed. Work ran inside the lab VM; the outer VM remains running.

## Tracker mapping

M0-02 is **in progress**: setup/run/collect/cleanup now exist for the first boot, but broader lifecycle/fault/retention work remains. M0-04 is **in progress**: jailed Linux boot, block I/O and inspected isolation/limits passed; vsock/guest agent, DNS/egress, resource-pressure enforcement and broader cleanup faults remain. M0-03 remains open for SDK/API evaluation despite runtime pins. Next build the guest protocol and restricted networking, then extend storage/checkpoint tests. Android, second host, off-host durability and dedicated qualification are unchanged and open.

# Lab-first CI with disposable Hetzner overflow

This pilot changes execution capacity for the existing source CI; it does not
add deployment, Firecracker/KVM acceptance or production credentials. Tests
must use the CPU only. `scripts/ci/check-cpu-only.sh` fails if graphics devices
are visible in the test container, and the lab VM has no GPU or nested
virtualization devices. Runner-level Docker jobs perform the guard inside the
same container as their tests; GitHub-hosted VMs can expose virtual DRM on the
outer host, which is not passed into those containers.

## Routing and cost bounds

Set `AGENTS_CLOUD_CI_PILOT_ENABLED=true` only after acceptance. Jobs authored and
triggered by `ccycv`, with same-repository code, use `agents-cloud-cpu-pilot`.
Other actors and fork PRs retain GitHub-hosted execution. Removing the variable
returns new jobs to `ubuntu-24.04`; already queued jobs need cancellation and a
fresh run. Keep `nodeclient` hosted: its 120-minute timeout exceeds the cloud
worker's 85-minute shutdown and 90-minute deletion deadlines.

The existing controller on the CrowdArc host checks this repository with a
separate scoped credential. No new controller VM is needed. It gives the lab
120 seconds to claim jobs, then provisions a CPX42 worker in the existing
isolated Hetzner CI project. All projects share a two-worker ceiling and a
12-launch rolling 24-hour allowance, including failed boots. Exhausted budget
leaves work queued for the lab; it does not silently increase spending or move
queued jobs to GitHub. One complete CI run has eleven eligible jobs, so an
offline lab can consume most of the shared daily allowance.

Each cloud VM runs one GitHub JIT job. Success, failure or cancellation exits
the runner and powers off the VM. An independent janitor deletes powered-off
workers and workers aged 90 minutes, even if GitHub is unavailable or the
runner cannot shut down. Its primary IPv4 is automatically deleted with the
server. The worker receives only short-lived JIT registration, never the
Hetzner key or repository PAT. Docker administration is limited to that VM.
Controller source and safety tests are in `ccycv/crowdarc/deploy/ci-pilot`.

## Lab isolation and installation

The new `agents-cloud-lab-1` VM replaces the unrouted `crowdarc-lab-3` slot on
`root@192.168.50.141`. Verify SSH trust using existing configuration. Before
installation, confirm runner 3 is idle and has no custom labels, set its
restart policy to `no`, and stop it. Retain its container and volume for rollback.
Never stop or recreate another project's active runner.

Run `deploy/ci-runner/provision-lab.sh` as root on that verified parent. It
refuses existing VM names/directories, checks the pinned pristine Ubuntu image,
and reserves a full 64 GiB disk while retaining at least 100 GiB free. It never
modifies either existing Agents Cloud development VM. Resource bounds:

- 4 vCPUs, a four-CPU quota and CPU shares 256.
- 8 GiB guest RAM, no guest swap; 9 GiB parent hard limit including QEMU
  overhead. A dedicated parent systemd slice enforces `MemorySwapMax=0`,
  a four-CPU aggregate quota, low CPU/I/O weights and a 4096-task ceiling.
  Audit the effective cgroups, not only libvirt XML: its swap limit can map
  to additional swap on cgroups v2.
- Dedicated preallocated 64 GiB OS/Docker/work disk, no host filesystem sharing.
  Disk I/O is capped at 100 MiB/s and 2000 IOPS; discard does not release its reservation.
- No GPU, host-device passthrough, nested KVM or parent Docker socket.
- Private guest Docker daemon, used by pinned nonprivileged root test containers.
- Runner service has a private device namespace and a 2048-task limit.

The existing two CrowdArc slots and Askio slot remain capped at 4 CPUs / 8 GiB
apiece. The combined CI guest/container allocation stays 16 CPUs / 32 GiB,
plus the VM's bounded virtualization overhead. Jobs can overlap across projects;
these hard limits remain in force regardless of expected scheduling patterns.

Use the trusted parent's QEMU guest agent, pinned to the new domain UUID, to
run `deploy/ci-runner/install-guest.sh` inside the guest. Supply a short-lived
registration token for **ccycv/agents-cloud** on stdin. The script refuses to
replace an existing runner, verifies the runner archive SHA256 and registers
only `agents-cloud-cpu-pilot` and `agents-cloud-lab`. Never copy a long-lived PAT
or the shared SSH private key into the guest. Runner updates are deliberate:
drain first and install the reviewed version before GitHub's update deadline.

The persistent lab runner uses GitHub's pre/post-job hooks to restore ownership
of its dedicated `_work` tree to the runner account. Root container jobs otherwise
leave a root-owned `.git` directory that blocks a later runner-level checkout.
The hook lives outside the runner application, runs as `runner`, and uses the
VM's own Docker daemon with a read-only root filesystem, a single work-directory
mount, no network and a 120-second timeout. It changes ownership without following
symlinks; it does not delete workspaces or change test-container root fixtures.
Both hooks are configured so an interrupted job is repaired before the next job.
For an existing runner, drain it before installing the hook and service environment,
run the hook once as `runner`, then restart the service. Cloud JIT workers are
single-job VMs and do not need this persistent-workspace repair.

## Acceptance and rollback

The existing `ci.yml` manual dispatch accepts `pilot_check=success|failure|cancel`
and `pilot_target=lab|cloud`. These modes run only infrastructure acceptance,
using the same pinned Go container, PostgreSQL service, root-owned fixtures and
CPU device guard. `normal` runs every existing check with unchanged exclusions,
image pins and timeout limits. Forced-cloud acceptance uses an additional label
that the lab does not have; it never requires stopping another project's runner.

1. Run local controller unit tests, shell syntax and `actionlint` checks.
2. Verify lab acceptance and compatible full CI jobs. Check live VM CPU/RAM,
   absence of graphics devices, Docker service access, and unrelated lab workloads.
3. Run forced-cloud success, deliberate failure and cancellation. Verify each
   server **and primary IP** disappear through the provider API. A stopped server
   alone is not acceptance. Do not increase the launch allowance without approval.
4. Review the final commits and existing required checks before merging. Record
   run URLs and cleanup evidence separately from source completion.
5. Enable the routing variable only after those checks pass.

Rollback removes the routing variable and disables `agents-cloud-ci.timer`
with `agents_cloud_enabled=false` on the shared controller. Leave the janitor
running until all disposable workers are gone, and preserve the shared ledger.
Drain the lab runner, stop its service/VM and disable VM autostart before
restoring the preserved CrowdArc slot. Do not run both slots together or delete
VM disks, volumes or the retained rollback container as routine cleanup.

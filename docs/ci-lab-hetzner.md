# Lab-first CI with disposable Hetzner overflow

This pilot changes execution capacity for the existing source CI; it does not
add deployment, Firecracker/KVM acceptance or production credentials. Tests
must use the CPU only. `scripts/ci/check-cpu-only.sh` fails if graphics devices
are visible in the test container, and the lab VM has no GPU or nested
virtualization devices. Runner-level Docker jobs perform the guard inside the
same container as their tests; GitHub-hosted VMs can expose virtual DRM on the
outer host, which is not passed into those containers.

## Status: GitHub-hosted routing (2026-12-10)

The repository became public on 2026-12-10, and `AGENTS_CLOUD_CI_PILOT_ENABLED`
is `false`. Every regular CI job runs on a GitHub-hosted `ubuntu-24.04` runner,
free for a public repository ([where it runs](ci.md#where-it-runs)).

- No regular job carries the self-hosted labels. Only the dispatch-only
  `CI infrastructure acceptance` job (`pilot-acceptance`) still names them: a
  manual dispatch by the owner with `pilot_check` other than `normal`, on the
  lab runner (`agents-cloud-lab` label) or, with `pilot_target=cloud`, on a
  cloud worker (`agents-cloud-pilot-cloud`).
- The variable changes only the workflow's routing. It does not stop the
  overflow controller, which still watches this repository and starts a cloud
  worker for a queued job that names its labels. A worker started before the
  switch stays registered and idle until the janitor deletes it (90 minutes at
  most); on 2026-12-10 one such worker was online after the switch, and
  `agents-cloud-lab-1` was not registered.
- Workflow files are part of a pull request: a pull request run uses the
  workflow as changed by that pull request, so a changed `runs-on` can name the
  self-hosted labels. A fork's run waits for a maintainer's approval
  ([public repository settings](ci.md#public-repository)); approving it runs
  its code on whatever runner it names. Self-hosted runners reach no job of a
  fork only once the controller stops watching this repository and no runner
  is registered with it (owner actions).

The rest of this page describes the pilot as built. Its routing applies again
only if the owner sets the variable back to `true`.

## Routing and cost bounds (pilot enabled)

Set `AGENTS_CLOUD_CI_PILOT_ENABLED=true` only after acceptance. Jobs authored and
triggered by `ccycv`, with same-repository code, use `agents-cloud-cpu-pilot`.
Other actors and fork PRs retain GitHub-hosted execution. Removing the variable
returns new jobs to `ubuntu-24.04`; already queued jobs need cancellation and a
fresh run. `nodeclient` also requires the `agents-cloud-lab` label, so it runs
only on the lab runner and never on a cloud worker: its 120-minute timeout
exceeds the cloud worker's 85-minute shutdown and 90-minute deletion deadlines.
Other actors and fork PRs still run it GitHub-hosted.

The existing controller on the CrowdArc host checks this repository with a
separate scoped credential. No new controller VM is needed. It gives the lab
120 seconds to claim jobs, then provisions a CPX42 worker in the existing
isolated Hetzner CI project. All projects share a two-worker ceiling and a
48-launch rolling 24-hour allowance, including failed boots (increased from 12
with owner approval on 2026-12-09). Exhausted budget leaves work queued for the lab; it does not silently increase spending or move
queued jobs to GitHub. One complete CI run has eleven eligible jobs and can
consume eleven starts if the lab is offline. Two-worker concurrency
still bounds simultaneous cloud capacity; the allowance is not a monetary cap.

Each cloud VM runs one GitHub JIT job. Success, failure or cancellation exits
the runner and powers off the VM. An independent janitor deletes powered-off
workers and workers aged 90 minutes, even if GitHub is unavailable or the
runner cannot shut down. Its primary IPv4 is automatically deleted with the
server, normally on the janitor's next minute tick after shutdown. The
90-minute limit is an emergency deadline, not idle retention: no VM is kept
warm for another job. The worker receives only short-lived JIT registration,
never the Hetzner key or repository PAT. Docker administration is limited to that VM.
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
modifies the existing lab VMs (`agents-cloud-m0-01`, `agents-cloud-m0-02`). Resource bounds:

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
registration token for **Shapehost/shapebox** on stdin. The script refuses to
replace an existing runner, verifies the runner archive SHA256 and registers
only `agents-cloud-cpu-pilot` and `agents-cloud-lab`. Never copy a long-lived PAT
or the shared SSH private key into the guest. Runner updates are deliberate:
drain first and install the reviewed version before GitHub's update deadline.

### Persistent lab checkout ownership

The fresh-guest installer configures the same [job hook](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/run-scripts)
before and after each job on `agents-cloud-lab-1`. A root container can leave
`.git/FETCH_HEAD` or `.git/index.lock` inaccessible to the next host checkout.
The second opportunity to repair ownership covers an interrupted job. The
pilot stays disabled. Hosted and single-job cloud runners use no such hook.

The installer requires fresh application, tool-cache and hook directories and
pulls the pinned Go image once. The hook runs as `runner` and uses only the
guest's own Docker daemon. Its worker has no network, a read-only root, one
CPU, 64 MiB of memory, 64 processes and a 90-second alarm inside a 120-second
hook limit. Docker must support [nonrecursive bind mounts](https://docs.docker.com/engine/storage/bind-mounts/#recursive-mounts).
The only writable bind is `/opt/actions-runner/_work/shapebox/shapebox`.

The hook accepts an absent checkout, verifies the mounted directory's identity
and changes only root-owned directories and regular files. It skips symlinks
inside the tree and refuses symlinked path components, other mounts, hard-linked
files, special files, depths over 64 and trees over 100,000 entries. Keep the
guest dedicated to a single trusted runner with no concurrent workspace writers.
The repair is not atomic. Drain and inspect the guest on failure. Do not widen
the mount or bypass a refusal.

Run `SHAPEBOX_RUNNER_FIXTURE=1 python3 -IB deploy/ci-runner/test_install_guest.py -v`
as root in a disposable Linux container with only temporary storage and no Docker
socket or network. The fixtures exercise actual ownership changes and mock Docker
invocation. Live acceptance still requires a root container checkout followed by
a successful host checkout on the isolated VM.

## Checkpoint test I/O

The checkpoint job runs the full package with
`SHAPEBOX_CHECKPOINT_TEST_PARENT=/checkpoint-ci`, a root-owned, mode-0700 tmpfs
capped at 2 GiB. These fixtures default to `HOME`, so the existing `/tmp` tmpfs
alone did not move their 128 MiB artifacts off the lab's throttled disk. The job
checks the mount and permissions before testing. The guest still has the same
4-CPU / 8-GiB / no-swap bounds; this mount does not reserve additional host RAM.

The crash-state model uses explicit durability hooks; these source tests are
not physical disk/power-loss acceptance. Run every checkpoint test on tmpfs,
then run both `TestDFRecorderPinsMaterialisedInodes` and
`TestDFRecorderRefusesUnpinnedIdentity` again with the parent override cleared,
so the default disk filesystem still exercises the inode-reuse regression.
No test is excluded and the full-suite timeout is unchanged. For rollback,
remove the fixture mount/override and return the full suite to its default
parent; retain the lab resource limits.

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

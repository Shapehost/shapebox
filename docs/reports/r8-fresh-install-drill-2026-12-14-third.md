# Third Paris installation rehearsal on 14 December 2026

**R8 failed at step 5 after enrollment.** The guest passed the IPv6 denial
check and every other recorded network check. The runtime could not confirm
that the source disks were unchanged. Both files matched their original
digests when checked later. The reason for the earlier failure is unresolved.
No workload ran. Enrolled-node teardown, revocation and VM removal passed.

## Build and installation

The [R8 drill](../runbooks/r8-fresh-install-drill.md) tested
`d59f16339d161dd82c3d1564c08d3473ea42f452` from
[PR #1129](https://github.com/Shapehost/shapebox/pull/1129). Ancestry
checks included #1034, #1037, #1038, #1040, #1044 and #1080.
Two Go 1.27.3 builds of `v0.0.0-drill.1` for Linux AMD64 matched using a
disposable signing key. These SHA-256 values identify the drill artifacts.

| Artifact | SHA-256 |
| --- | --- |
| Archive | `6028b322c104f73c6a365cff605d7738068400fa571f2405c049f7c0a78ad97c` |
| Manifest | `8a736deaef9a456947e2f484a708906d0f3b23b90a23cb817f4c832796d899a3` |
| Separate failure summary tool | `3de2522d3c95c7035dc3045cceac3532124dad327b97c15a4501fdf6d4aa08b9` |
| Normalized Linux reference and installed tree | `db8beecd9b2c3b96290cafb120e6e2b06e61b519369bec173f884c1ec202ecd7` |

The signed manifest listed 17 files.

```text
LICENSE
NOTICE
THIRD_PARTY_NOTICES
bin/control-plane
bin/control-plane-recovery
bin/guest-agent
bin/node-agent
bin/shapebox
sbom/control-plane-recovery.spdx.json
sbom/control-plane.spdx.json
sbom/guest-agent.spdx.json
sbom/node-agent.spdx.json
sbom/shapebox.spdx.json
share/systemd/shapebox-control-plane-backup.service
share/systemd/shapebox-control-plane-backup.timer
share/systemd/shapebox-control-plane.service
share/sysusers.d/shapebox-control-plane.conf
```

The Ubuntu 24.04 parent used a Xeon E5-2620 v3. Five initial SSH
connections timed out before the inventory succeeded. RAID1 was
resynchronizing at that observation. This run supplies no performance
qualification. Available root space was 883 GiB before VM creation.

Guest setup stopped before formatting the data disk. Netplan required
matching DNS overrides for DHCPv4 and DHCPv6. Inspection confirmed that the
new data disk remained unformatted. Setup continued on the same guest with
matching overrides. After upgrade and reboot, the Ubuntu 24.04 guest ran
kernel 6.8.0-155-generic with eight vCPUs and 32 GiB RAM. It had 44 GiB
free on the OS filesystem and 314 GiB free on the 320 GiB XFS data disk.
Nested KVM API 12, VM creation, independent writable clones and clock
synchronization passed.

| Step | Result |
| --- | --- |
| 1. Release | Both offline received-tree checks passed. Native AMD64 bootstrap, release verification, extraction and readback passed. GNU tar 1.35 produced matching normalized digests on the isolated Linux reference and the guest. |
| 2. Baseline | Only the expected generated data mount unit and mount path matched the installation name. No matching account or group appeared. |
| 3. Control plane | PostgreSQL 16.16 role separation, migration, service startup and metrics checks passed. A same-origin bootstrap request and CLI login confirmed project ownership. |
| 4. Scheduled backup | The timer was active and enabled. The service exited successfully. The encrypted entry, scratch database cleanup, metrics and local hook agreed in the [four-file check](../runbooks/r8-fresh-install-drill.md#check-the-backup-evidence-before-cleanup). The recorded backup interval fell within the service start and exit seconds. Offsite storage remains untested. |

## Qualification failure

The image builder checked the pinned BusyBox before building and read it
back from the root image. Both filesystem checks and the guest-agent
comparison passed. The service plan passed. The apply phase stopped
when the enrolled node reported a retained qualification failure. There
was one attempt. The [failure summary](../../scripts/lab/r8-failure-summary/main.go)
reported `smoke_failed` after 61.69 seconds, with guest readiness, block
probe and cleanup verified.

The retained receipt showed successful network rebind and all ten
network checks, including `ipv6_denied`. This provides a positive
observation with the new route check. It cannot explain the
[second rehearsal](r8-fresh-install-drill-2026-12-14-second.md).
The clone, independent write, reopen and both image clone checks passed.
The remaining storage flag was `source_images_unchanged=false`.

| Later read-only SHA-256 comparison | Size | Elapsed | Result |
| --- | --- | --- | --- |
| Root image | 2 GiB | 14.769 s | Matched build digest |
| Data image | 1 GiB | 3.989 s | Matched build digest |

The [runtime cleanup](https://github.com/Shapehost/shapebox/blob/d59f16339d161dd82c3d1564c08d3473ea42f452/internal/hostruntime/runner_linux.go#L116-L154)
shares a 15-second deadline between network cleanup and sequential
verification of both images. The later comparisons took 18.758 seconds
in total. Deadline expiry is plausible. The comparisons used a different
process at a later time, and the receipt does not distinguish timeout,
read failure or digest mismatch. A helper I/O statistics read also failed
because the counter file was absent. The exact cause and source integrity
at qualification time remain unverified. A future disposable run should
record bounded per-image verification outcomes and elapsed times while
retaining the requirement that both checks pass.

## Teardown and evidence limits

- **Steps 6–9 skipped.** Qualification stopped before capacity registration.
  No workload, running sweep, workload reboot or console checks ran.
- **Step 10 passed for the enrolled failure path.** Observation found
  zero unattributed entries and zero owners with qualification retained.
  Both observers stopped. Teardown plan, check, apply, receipt verification
  and node revocation passed. No replacement node was installed.
- **Step 11 passed.** The finish phase checked the four archive anchors
  and service shutdown. The torn-down sweep had one unfiltered journal
  match. The live comparison reproduced the count and identified frozen
  rule 2, the control-plane backup and recovery format family. No residual
  legacy name remained. The count alone cannot identify the exact string.
- **Step 12 skipped.** The separate [ARM64 Compose rehearsal](r8-compose-arm64-2026-12-14.md) of `d59f16339`
  recorded in `4e696835a` reported zero legacy matches in configuration and logs,
  with two containers, three volumes and two networks in the resource
  check. The prescribed interactive AMD64 transcript remains outstanding.

The [offline sweep review](../../scripts/lab/r8_sweep_review.py) accepted
the `stopped-before-workload` layout. Both sweeps had seven empty result
files covering names, units, kernel objects, environment, filtered journal,
namespace objects and traversal errors. The baseline unfiltered count was
zero. Both mount lists contained the ordered labels `devices`, `run`,
`root`, `shared_memory`, `locks`, `cgroup`, `boot`, `efi`, `data` and
`root_runtime`. The torn-down sweep also listed `namespaces` last.

The private tally matched all 51 command records and the explicit skips.
Steps 1–5 recorded 24, 2, 1, 5 and 11 commands respectively. Steps 10 and
11 recorded six and two. The eight nonzero exits were the five connection
timeouts, the first setup attempt, qualification and the I/O statistics
read. The transcript check verifies structure only. Raw transcripts,
mount paths, system identifiers and journal contents remain private.

Shutdown was confirmed before removal of the disposable VM. Available
root space returned to 883 GiB at the reported precision. The [Android build](android-builder-2026-12-14.md) used a separate guest
after removal of the first one. The second guest also shut down and was
removed. The cleanup process verified removal of the physical server and
temporary SSH key at 21:11 UTC. A separate project inventory across six
zones found no servers or SSH keys. The local disposable key pair and
release outputs were removed. This partial run grants no release acceptance.

## Verification budget after the drill

The change in `2ba48f1d1` keeps the independent 15-second context for
network teardown. It cannot interrupt synchronous filesystem calls such
as cgroup removal. Checking both source digests
now uses the time left in the original run, capped at 90 seconds and
subject to any earlier caller deadline. A changed, unreadable or
unverified disk still fails qualification. No retry or new time allowance
is granted.

An offline control restored the original shared deadline and reproduced
the false storage flag with intact images. At `687bcce32` all six
source verification tests passed on Linux AMD64, including a run
deadline expiring during successful cleanup. The selection had 56
top-level passes and one skip for a separate real-boot transition test.
At `0e7675b4e` the same selection passed 57 top-level tests with the
same skip. The added test gave a simulated 83-second run either 90 or
82 seconds remaining under the helper deadline. Only the first passed
qualification. Both receipts replayed without repeating the run. This
does not measure the full helper on hardware.

The simulated timeout does not explain the installed failure conclusively.
Repeat the full installation with the new build before granting credit.

### Deadline test stability

On Linux ARM64 at `33199cbec`, the simulated expiration test failed
99 times in 300 runs. The sleep could finish at exactly 90 seconds
before cancellation became visible. Commit `96f546d0c` waits for the
deadline signal and checks its cause. Both deadline tests passed 100
times each at one, two and four Go processors on Linux AMD64. The same
change in a temporary ARM64 export also passed all 600 runs. This
correction changes only the test.

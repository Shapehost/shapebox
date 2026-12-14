# Fourth Paris installation rehearsal on 14 December 2026 UTC

**R8 stopped at step 6 before any workload mutation.** Two successful
qualifications verified both source disks. The installed node briefly
reported Ready. Its heartbeat then aged out and the first workload check
refused placement. The drill never registered capacity, quota or a
template and never issued a machine creation request.

## Candidate and environment

The [drill](../runbooks/r8-fresh-install-drill.md) used the public
[PR #1136](https://github.com/Shapehost/shapebox/pull/1136) merge
`52ecfca9cb2e6f76e2682e5d7ef36cc74cde4a7a` with #1034, #1037,
#1038, #1040, #1044, #1080 and #1092 in its history. Two offline Go
1.27.3 builds of `v0.0.0-drill.1` for Linux AMD64 matched using a
disposable signing key. Production signing remains outside this drill.

| Artifact | SHA-256 |
| --- | --- |
| Archive | `e36dd3b8a9018e5fd69967cf47ec475481775d0662bba771ef6970cc565dcf8e` |
| Manifest | `9d966d871b081ce60f09d99f460b315cfaf11fd351429504425135158e35c3d5` |
| Normalized Linux reference and installed tree | `6142d7731186385cdf939cb6332ab159ea19efe4734d45b3f0c0848600b95ece` |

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

Ten anonymous GitHub source downloads matched the release comparison.
The private Mac and Linux checks verified all 17 files. The installed
guest independently verified the signed archive and extracted it.
GNU tar 1.35 produced the same normalized digest as the isolated reference.

The fresh Ubuntu 24.04 parent had a Xeon E5-2620 v2, two SATA SSDs
and an active RAID1 resync during setup. The nested VM had eight vCPUs,
32 GiB of RAM, a 48 GiB OS disk and a dedicated 320 GiB XFS disk.
Post-reboot checks passed on kernel `6.8.0-155-generic` with KVM API 12,
project quota accounting and enforcement, and independent writable
clones. This single host provides no pool or performance qualification.

## Installation and loss of readiness

- **Steps 1–3 passed.** Two read-only SSH attempts timed out during
  initial boot. The signed Ubuntu image, dual-stack DNS setup, baseline,
  control-plane installation and administrator session checks passed.
- **Step 4 passed.** The encrypted backup, verification record, metrics
  and local hook agreed. The guest service ran from 22:43:15 to 22:43:36
  UTC. Both backup timestamps fell inside that interval. No offsite
  transfer was tested.
- **Step 5 passed.** The installed BusyBox and its disk readback matched.
  Enrollment, approved artifact policy and the helper observers passed.
  The trace included 34 probe references. At the end of the step the
  node, helper and network services were active with zero restarts.
  The database retained two successful smoke receipts, both with
  `source_images_unchanged=true`. The measured runs took about 82.53
  and 82.99 seconds. The [previous failure](r8-fresh-install-drill-2026-12-14-third.md)
  did not recur here. Its original cause remains unconfirmed.
- **Step 6 failed.** The inventory changed before registration. No
  manual readiness override or retry was used.

| UTC observation | Sequence | Last heartbeat UTC | State | Smoke current | Policy approved |
| --- | --- | --- | --- | --- | --- |
| End of step 5, by 22:57:40 | 6 | 22:55:41.047 | Ready | Yes | Yes |
| Step 6 at 22:58:06 | 6 | 22:55:41.047 | Validating | No | Yes |
| Follow-up at 22:58:48 | 7 | 22:58:39.352 | Validating | No | No |
| Follow-up at 22:59:48 | 8 | 22:59:39.929 | Validating | No | No |

The [inventory view](../../migrations/0008_qualification_retirement.sql)
requires a heartbeat less than two minutes old. Sequence 6 expired near
22:57:41. The next heartbeat arrived 178.305 seconds after sequence 6.
At sequence 8 a read-only database snapshot showed epoch 4, a null
reported generation and no current qualification ID. The
[heartbeat writer](../../internal/enrollment/store.go) invalidates
qualification when the generation disappears. Losing the inventory
approval flag alone does not establish policy revocation or host drift.

The [helper metrics](../generation-measurement.md) snapshot showed
nine observations, two successes and seven deadlines. Total observation
time was 270.685 seconds. Root disk checks took 173.553 seconds in
aggregate and data checks took 86.933 seconds. All nine root reads
succeeded. Eight data reads succeeded and one was canceled. Maximum
concurrency was one. These process totals cannot identify which single
request hit a deadline. The observed timings leave little room in the
30-second generation limit. They do not measure raw disk throughput.

## Cleanup and limits

Steps 7–9 and 12 were skipped. There was no running machine, reboot
of an installed workload, diagnostic console test or Compose run.

**Steps 10–11 used the enrolled, zero-owner path.** A separate wrapper
checked the successful boot markers, both inventory snapshots, the
step 6 refusal before mutation and empty machine inventory. The first
guard stopped before mutation because silent file comparison used the
procfs boot ID file size. Streaming the boot ID confirmed both matches.
Both observers exited. The cordon request returned the documented
`node_capacity_unset` conflict.

The node stopped inactive. The helper exited 1 with
`smoke recovery required` and systemd reported failed. No helper process,
populated cgroup or runtime directory remained. Two qualification
intents and two receipts were present. The reason for the helper exit
remains open. The [teardown procedure](../operator/node-teardown-apply.md)
allows a stopped failed unit. A separate continuation checked that exact
state without restarting services or repeating the stop. The decision
record identified the step 6 refusal. The plan had zero owners and
zero unattributed entries. Check, apply, receipt verification, unchanged
workspace, four archive anchors and node revocation passed. The control
plane and backup timer were disabled and stopped. No reinstall was attempted.

The offline reviewer accepted `stopped-before-workload`. Baseline and
torn-down sweeps each had seven empty filtered results. The ordered mount
labels were `devices`, `run`, `root`, `shared_memory`, `locks`, `cgroup`,
`boot`, `efi`, `data`, `root_runtime`. The final sweep additionally had
`namespaces` before `root_runtime`. The unfiltered journal count changed
from zero to one. The second frozen backup rule matched, with no residual
name. The count does not identify a unique literal.

Private command transcripts passed the structure check with 54 commands
and six nonzero exits. Steps 1–6 had 14, 2, 1, 4, 5 and 10 commands.
Steps 10 and 11 had 16 and two. The nonzero exits were the two connection
timeouts, workload refusal, a diagnostic that assumed non-null capabilities,
the boot ID comparison and the inactive-only helper check. A separate
status request was refused locally by the busy recorder before dispatch.
The transcripts record wrapper outcomes. They do not provide a complete
interactive record of every inner command. Sensitive logs stay private.

After shutdown, QEMU and port forwarding were gone. Parent free space
returned to 883 GiB at the reported precision. The VM, server, temporary
SSH identity and release outputs were removed. Independent inventory
confirmed no servers across six zones and no project SSH keys.

**Next acceptance** requires fresh full generation checks, sustained
readiness across qualification and later heartbeats, and a successful
workload through deletion, reboot, diagnostics, teardown and reinstall.
Keep the two-minute freshness rule and execution grants intact.

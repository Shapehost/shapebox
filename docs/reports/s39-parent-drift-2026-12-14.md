# Parent inventory changes on 14 December 2026

[LAB-08](../security/findings-register.md#lab-08) remains open. On the
[November desktop run](m3-desktop-integration-2026-11-14.md), a later
matching sample did not explain intermediate changes. The new
[offline comparison](../../scripts/lab/parent_drift.py) at `f2ab5074f`
checks each ordered six-field parent observation against the original
baseline. It accepts the existing parent observation format for the
quarantined VM. It does not collect host data, decide attribution or
authorize a teardown.

Use a separately recorded SHA-256 for the first input. Supply all subsequent
observations in acquisition order. Keep the report with the input hashes
in the private evidence directory. Each file must be regular and at most
1 MiB. The limit is 512 files including the baseline. This example uses
only published evidence in the repository.

```sh
d=docs/reports/evidence/retained-13345-retirement
python3 -B scripts/lab/parent_drift.py \
  --baseline-sha256 7916f4d5ea9da64dd0b212bf63c2e578c3a3fc2e2387579bc23a4c9a8b4e0a3d \
  "$d/parent-before.json" "$d/parent-after.json" "$d/parent-after-disposal.json"
```

The example returned **1**. The first comparison matched. The final
sample had two additional containers, one additional service and a
different normalized firewall digest. This agrees with the
[original disposal report](retained-13345-retirement-2026-11-16.md).
The longest interval between observations was 16,865.634288 seconds.
Changes inside an interval can go unseen. The inputs alone do not prove
that all samples were supplied. Preserve the capture manifest and review
the corresponding host records separately.

Exit 0 means every supplied observation matched, 1 means at least one
changed even if the last matched, and 2 means the comparison was invalid.
The summary omits service and container names. Five [tests](../../scripts/lab/test_parent_drift.py)
passed on Python 3.9.6, 3.11.15, 3.12.13 and 3.13.13. They include
a return to baseline, nanosecond ordering, duplicate fields, malformed
inputs and the published samples. The original November desktop causes
remain unresolved.

## Original baseline and changes during each run

Two additional [regression tests](../../scripts/lab/test_parent_drift.py)
passed with the original five on Python 3.9 and 3.12. They distinguish
changes within a run from differences already present at the first
observation. [TST-014](../security/findings-register.md#tst-014)
and [LAB-16](../security/findings-register.md#lab-16) remain open.

| November observation | What the retained records establish |
| --- | --- |
| [7 November](evidence/m1-helper-network/parent-observation.json) | 54 of 55 original services were running. The missing service exited successfully at 07:06:46 UTC. Two new services were present. The count of original services excludes those additions. |
| [11 November](m3-guest-exec-helper-2026-11-11.md#parent-comparison) | The same 53 original services ran at both endpoints. A service added after the original baseline failed with exit status 1. Container and firewall observations matched within the run but both already differed from the original baseline. These older files lack the identity and normalization fields required by the six-field reader. |
| [15 November](network-upload-failure-2026-11-15.md) | An unrelated service ended normally during the earlier attempt. The later matching comparison belongs to a separate run. |
| [16 November disposal](evidence/retained-13345-retirement/parent-final-delta.json) | The first observed change falls between 07:11:53.770326 and 07:14:40.179633 UTC. Two containers and one service appeared and the firewall digest changed. |
| [16 November quarantine](evidence/retained-13345-retirement/quarantine-postconditions.json) | A separate comparison records five workers growing to twenty with changed container identities. Firewall data was absent. The disposal samples cannot establish the cause of this later change. |
| [17 November](retained-d03-peer-cleanup-2026-11-17.md#parent-preservation) | A new container and firewall change were visible before the recovery session. The later matching recovery samples do not establish original baseline equality. |

The five-sample disposal comparison inserts the
[staging](evidence/recovery-8136090/parent-after-staging.json) and
[certificate](evidence/retained-13345-certificate-preparation/parent-after.json)
observations between the first two files in the example. Both retained
copies of the starting file match byte for byte. The longest gap drops
to 14,613.148278 seconds. The final change counts agree with the archived
delta. No continuous observation or actor attribution follows from these
samples. To resolve causation, the workload owners would need corresponding
service and container event records for each interval. Preserve missing
records as unknown and keep any acceptance decision with the owner.

## Lab02 returned to its original off state

At 07:13 UTC on 14 December the coordinator drained the shared gate
and repeated the parent, guest, storage and idle checks. Lab02 matched
the expected domain UUID, guest hardware UUID, boot and XFS mount.
No active project units, logged-in sessions, pending systemd jobs,
database clients, builds, power inhibitors or clone scratch directories
were observed. The existing PostgreSQL server was idle. The parent had
124,282,175,488 free bytes and 70,260,629,504 after projected active
disk growth. The raw all-disk verdict stayed negative. The authorized
exception applied while lab01 was off with autostart disabled and the
separate CI guest's disk was fully allocated.

A graceful guest-agent shutdown targeted only the verified lab02 UUID.
Libvirt reported `shut off (shutdown)`. No forced stop, parent reboot,
archive removal or other VM change was requested. Lab01 remained off
with autostart disabled. The CI guest retained its domain and runtime IDs.

The offline comparison of 15 parent observations from 13 December
21:15:59 through 14 December 07:14:25 UTC returned exit 1. At 07:14:00
one additional service, `NetworkManager-dispatcher.service`, appeared.
The two subsequent observations matched the reference except for time.
Container and normalized firewall observations matched throughout the
samples. The final state matched, while the full sequence recorded
a transition. Timing alone does not establish its cause. The shared
gate and backup were confirmed open at 07:14:25 UTC.

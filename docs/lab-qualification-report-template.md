# Lab qualification report — template

**Blank template: no qualification result.** Copy to a dated file under `docs/reports/` when a run begins. Link the completed report from the [tracker](implementation-tracker.md); follow [prerequisites](prerequisites.md). Keep raw logs in restricted storage where needed and commit only sanitized evidence.

## Run identity and authorization

- Run ID / date / engineer / reviewer: pending
- Tracker task IDs: pending
- Harness and guest-agent exact commit / PR: pending
- Authorized test scope, hosts, changes, reboot/power-loss permissions: pending
- Report visibility and protected artifact reference (no credentials or signed URLs): pending
- Reproduction commands and expected assertions: pending

## Start-gate evidence

| Requirement | Named owner | Evidence | Result |
|---|---|---|---|
| P0-01 scope/access | Pending | Pending | Not checked |
| P0-02 host/KVM | Pending | Pending | Not checked |
| P0-03 capacity | Pending | Pending | Not checked |
| P0-04 storage | Pending | Pending | Not checked |
| P0-05 network/recovery | Pending | Pending | Not checked |
| P0-06 candidate artifacts | Pending | Pending | Not checked |
| P0-07 tooling/build location | Pending | Pending | Not checked |
| P0-08 evidence/cleanup | Pending | Pending | Not checked |
| P0-09 second host | Pending | Pending | Not checked |
| P0-10 Android inputs | Pending | Pending | Not checked |
| P0-11 isolated object store | Pending | Pending | Not checked |
| P0-12 complete report/cycle evidence | Pending | Pending | Not checked |

## Exact compatibility fingerprint

Duplicate rows as needed. Record each host independently. Distinguish candidate/tested/qualified/rejected; missing evidence is not a pass.

| Component or property | Host A / guest profile | Host B / guest profile | Source/digest/config | Status |
|---|---|---|---|---|
| OS/kernel/architecture | Pending | Pending | Pending | Candidate |
| CPU vendor/model/features/microcode | Pending | Pending | Pending | Candidate |
| KVM/cgroup/security configuration | Pending | Pending | Pending | Candidate |
| Device/filesystem/reflink/mount | Pending | Pending | Pending | Candidate |
| Network rules and IPv6 policy | Pending | Pending | Pending | Candidate |
| Firecracker / matching jailer / snapshot format | Pending | Pending | Pending | Candidate |
| Go / SDK or typed adapter | Pending | Pending | Pending | Candidate |
| Guest kernel/source/config | Pending | Pending | Pending | Candidate |
| Root/data images and device order/paths | Pending | Pending | Pending | Candidate |
| Guest agent / vsock protocol | Pending | Pending | Pending | Candidate |
| Android/ReDroid/container runtime | Pending | Pending | Pending | Candidate |
| ADB/scrcpy/software graphics/desktop | Pending | Pending | Pending | Candidate |
| Object store / SDK / checksum contract | Pending | Pending | Pending | Candidate |
| vCPU/RAM/device layout/CPU template | Pending | Pending | Pending | Candidate |

## Capacity and reproducibility

- Host RAM reserve, guest sizes, VMM overhead and safe concurrency: pending
- Disk logical/physical sizes, growth, checkpoints, staging and reserve thresholds: pending
- Artifact storage, bandwidth, upload concurrency and retention: pending
- Setup/build/run/collect/cleanup commands, tool versions and inputs: pending
- Writable guest mounts, Android data and container-layer locations: pending
- SDK feature-gap assessment against pinned API and adapter decision: pending

## Runtime and correctness results

| Scenario | Command / run ID | Expected invariant | Actual result / evidence | Finding |
|---|---|---|---|---|
| Linux jailer boot + cleanup | Pending | Verified isolation, readiness and no leaked runtime/network/storage | Not run | Pending |
| XFS clone/growth/storage pressure | Pending | Independent writable clones and reserved safe headroom | Not run | Pending |
| Full checkpoint + same-host restore | Pending | Matching RAM/device/all-disk generation; no duplicate runtime | Not run | Pending |
| Restore memory-file lifetime | Pending | Immutable backing retained until runtime releases it | Not run | Pending |
| Clock/vsock/agent reconnect | Pending | Readiness and reconnection recover explicitly | Not run | Pending |
| Android boot/display/ADB/Binder | Pending | Staged readiness and software-display interaction | Not run | Pending |
| Repeated Linux cycles | Pending | At least 100 with no unexplained state loss | Not run | Pending |
| Repeated Android cycles | Pending | At least 100 with app/display/clock state assertions | Not run | Pending |

Record attempted, passed and failed cycles separately for each profile. Preserve failure evidence and the exact commit/fingerprint used for any rerun; do not hide initial failures by reporting only the last successful run.

## Measurements

For each metric report hardware/profile, sample count, concurrency, cold/cached condition, units and distribution (including tail behavior where the sample supports it). Do not invent p99 estimates from insufficient samples.

| Metric | Conditions/sample count | Result | Evidence |
|---|---|---|---|
| Linux ready / terminal / desktop | Pending | Not measured | Pending |
| Android boot complete / interactive frame | Pending | Not measured | Pending |
| Freeze / local commit / remote durability | Pending | Not measured | Pending |
| Local resume / download-and-resume / reattach | Pending | Not measured | Pending |
| Local disk fork / remote disk restore | Pending | Not measured | Pending |
| Steady/burst CPU/RAM and agent memory/GC | Pending | Not measured | Pending |
| Display latency / frame rate / bandwidth | Pending | Not measured | Pending |
| Concurrent snapshot throughput / storage impact | Pending | Not measured | Pending |

Mark measurements outside the run's implemented scope as **not measured**, with the responsible later milestone. Full product API/controller/gateway timings become measurable after those components exist; M0 primitive timings cannot stand in for them.

## Failure analysis and cleanup

| Finding | Severity | Reproduction/evidence | Owner | Resolution commit / retest | State |
|---|---|---|---|---|---|
| None assessed yet | Pending | Pending | Pending | Pending | Not reviewed |

- Processes/cgroups/TAPs/namespaces/rules/temp files after cleanup: pending
- Protected artifacts retained, retention deadline and deletion owner: pending
- Host baseline/configuration restored or authorized residual changes: pending

## Gate decision

- Linux cycle totals, assertions and unexplained failures: pending
- Android cycle totals, assertions and unexplained failures: pending
- Two-host reproducibility and exact supported scope: pending
- Same-host restore qualification: pending
- Cross-host RAM restore: **unqualified unless separately demonstrated with fencing and compatibility evidence**
- Reviewer and exact reviewed commit/report revision: pending
- Accepted/rejected profiles, blocking findings and rationale: pending
- M0 decision: **not assessed** (pass / fail / revise scope)
- Updated capacity expectations, roadmap estimate and next authorized work: pending

Completing M0 establishes a regression baseline. It does not establish public production readiness, universally portable RAM snapshots or arbitrary APK compatibility.

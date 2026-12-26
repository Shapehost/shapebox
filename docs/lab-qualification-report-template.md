# Lab qualification report — template

**Blank template. No qualification result.** Copy to a dated file under
`docs/reports/` when a run begins. Adjust relative links for that directory
and link the completed report from the [tracker](implementation-tracker.md).
Follow [prerequisites](prerequisites.md). Keep identifying inventories and
logs in restricted storage and commit only sanitized evidence.

## Run identity and authorization

- Run ID / date / engineer / reviewer: pending
- Tracker task IDs: pending
- Harness and guest-agent exact commit / PR: pending
- Authorized test scope, hosts, changes, reboot/power-loss permissions: pending
- Report visibility and protected artifact reference (no credentials or signed URLs): pending
- Reproduction commands and expected assertions: pending

## Prerequisite evidence

P0-01 through P0-08 cover starting M0. P0-09 through P0-12 cover completion.
For [LW18](runbooks/lw18-two-host-lab.md), record the applicable §0 answers
in the protected report and reference them here.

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

Record the LW18 tier, host roles, evidence of physical independence and
any nested reference measurements. Use protected references for host
identifiers. Where the [pre-install inventory](runbooks/lw18-preinstall-inventory.md)
applies, record the inventory and pin file digests, same-boot review and
verification results per host. Record paired differences and remaining
unknowns separately from any checkpoint class assessment.

- Host A role, inventory and verification evidence: pending
- Host B role, inventory and verification evidence: pending
- Tier, independence evidence, differences and candidate pool rationale: pending

Use a separate row for each configuration or guest profile. Give each
version a source and artifact digest or state the gap. Track candidate,
tested, qualified or rejected status separately for each host. Mark
inapplicable items with a reason.

| Component or property | A version / evidence | A status | B version / evidence | B status |
|---|---|---|---|---|
| OS image / architecture / kernel build and command line digest | Pending | Not checked | Pending | Not checked |
| Kernel image and modules packages / firmware packages | Pending | Not checked | Pending | Not checked |
| BIOS vendor / version / date / image | Pending | Not checked | Pending | Not checked |
| CPU model / stepping / flags / topology / microcode | Pending | Not checked | Pending | Not checked |
| Memory / ECC if available | Pending | Not checked | Pending | Not checked |
| KVM API and module parameters / cgroups / security settings | Pending | Not checked | Pending | Not checked |
| Data device model / firmware / capacity | Pending | Not checked | Pending | Not checked |
| Installed XFS / reflink / mount options | Pending | Not checked | Pending | Not checked |
| NIC driver and firmware / network rules / IPv6 policy | Pending | Not checked | Pending | Not checked |
| Release commit / signed manifest / installation receipt | Pending | Not checked | Pending | Not checked |
| Firecracker / matching jailer / snapshot format | Pending | Not checked | Pending | Not checked |
| Go / SDK or typed adapter | Pending | Not checked | Pending | Not checked |
| Guest kernel / source / config | Pending | Not checked | Pending | Not checked |
| Root and data images / device order and paths | Pending | Not checked | Pending | Not checked |
| Guest agent / vsock protocol | Pending | Not checked | Pending | Not checked |
| vCPU / RAM / device layout / CPU template | Pending | Not checked | Pending | Not checked |
| Android / ReDroid / container runtime | Pending | Not checked | Pending | Not checked |
| Binder / binderfs / memory sharing / software renderer | Pending | Not checked | Pending | Not checked |
| ADB / signed native RFB and installed measurements / sample APK and source | Pending | Not checked | Pending | Not checked |
| Desktop server / client / acceptance browser executable | Pending | Not checked | Pending | Not checked |
| Independent object store / TLS / SDK / checksum contract | Pending | Not checked | Pending | Not checked |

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
| Android sample apps and viewers ([M6-04](runbooks/android-managed-acceptance.md#m6-04-steps-optional-m6_04-block)) | Pending | Approved APK set and hashes, fork advances from generation 1 to 2, source retains generation 1 after cold restart and final resume, typed ARM-only refusal, viewer input and limit checks, graphics measurements and cleanup | Not run | Pending |
| Repeated Linux cycles | Pending | At least 100 with no unexplained state loss | Not run | Pending |
| Repeated Android cycles | Pending | At least 100 with display, ADB, Binder, app state and clock assertions | Not run | Pending |

### Cycle evidence

Copy a row for each host, run and rerun. Reference the exact release,
harness commit and profile above. Link the original failure to its
diagnosis, fix and rerun. Explain interrupted or unverified cycles.
Record cold readiness with Android's two-cycle run. Keep each campaign's
counts separate, including failed attempts and cleanup results.
If the Android pilot included `m6_04`, reference its run ID in both the
pilot and M6-04 rows. Otherwise record the separate M6-04 run above.
Leave M6-04 unassessed until its evidence is reviewed. The 100-cycle
count alone establishes no sample app coverage.

| Campaign | Host / profile / run ID | Attempted | Passed | Failed | Assertions / failures / cleanup receipts |
|---|---|---|---|---|---|
| Linux disk, 100 | Pending | — | — | — | Not run |
| Linux network, 2 | Pending | — | — | — | Not run |
| Linux network, 100 | Pending | — | — | — | Not run |
| Android cold readiness and 2 cycles | Pending | — | — | — | Not run |
| Android, 100 | Pending | — | — | — | Not run |

#### Optional offline check of cycle rows

The [campaign checker](../scripts/lab/lw18_campaigns.py) reads a private
UTF-8 JSON document of up to 1 MiB from stdin. Supply an array with one object per attempt
in run order. Use the [synthetic examples](../scripts/lab/test_lw18_campaigns.py)
to prepare the input. Omit unrun campaigns. Keep the report and original
receipts for review.

```sh
python3 -IB scripts/lab/test_lw18_campaigns.py
python3 -IB scripts/lab/lw18_campaigns.py < "$PRIVATE_LEDGER"
```

| Fields | Meaning in this check |
|---|---|
| `campaign` | `linux_disk_100`, `linux_network_2`, `linux_network_100`, `android_2` or `android_100`, matching the rows above |
| `host`, `profile`, `release`, `harness` | Stable aliases for the host and exact configuration in the protected report |
| `run`, `assertions`, `cleanup` | Run alias, run-specific evidence reference and cleanup reference. Give each run and its assertion record unique aliases, even for reruns |
| `attempted`, `passed`, `failed`, `unverified` | Nonnegative integer counts. Attempted equals passed plus failed plus unverified, up to the campaign size. Exclude unattempted cycles |
| `cleanup_ok`, `cold_ready` | Boolean cleanup result for every row. Include the boolean cold readiness result only for `android_2` |
| `failure`, `diagnosis`, `rerun_of` | Reference a finding for any incomplete run, failed check or unverified outcome. Add the diagnosis reference when available. For a rerun, name the earlier diagnosed run in the same campaign |

Use opaque references of 1–128 ASCII letters, digits, dots, underscores or
hyphens, starting with a letter or digit. Avoid placeholders. The checker
never opens or prints these references. An undiagnosed attempt blocks a
later attempt in the same campaign on the same host, profile, release
and harness. Omitting `rerun_of` or naming an older diagnosed attempt
does not clear that failure. Record the diagnosis on the failed row.

Exit 1 indicates inconsistent or unsupported input. Exit 0 can include
failed runs. Review incomplete and undiagnosed counts, campaigns without
a complete individual run and any network or Android 100-cycle attempt
without an earlier complete two-cycle run for the same configuration.
Explain configuration changes after fixes. The checker never pools cycles.
The field `linux_disk_100_complete_host_aliases` counts distinct host
aliases with a complete Linux disk run. Repeating the campaign on B
still counts as one. The field `linux_disk_100_max_host_aliases_per_context`
gives the largest distinct host count among complete Linux disk runs
sharing the same profile, release and harness aliases. It is zero when
there are no complete disk runs. A total of two with a maximum of one
means the two aliases have no matching configuration. The maximum can
come from an earlier release or a different pair. For tier 2, check A
and B against the selected release, original inventories and receipts.

To check the selected pair, wrap the same array in an object with exactly
two fields, `runs` (the array) and `selection`. Supply `host_a`, `host_b`,
`profile`, `release` and `harness` in `selection`, using the same opaque
references as the rows and two distinct host aliases. This form adds
`selected_linux_disk_100_complete_host_count`. It counts each selected
alias once if it has a complete Linux disk run matching all three
configuration references.

To review Android on host B, add the optional `android` object inside
`selection`. Supply exactly its own `profile`, `release` and `harness`.
For example, the following selection reviews separate Linux and Android
profiles on the same pair.

```json
{
  "host_a": "A", "host_b": "B",
  "profile": "desktop", "release": "linux-n", "harness": "disk-n",
  "android": {"profile": "mobile", "release": "android-n", "harness": "cycles-n"}
}
```

The Android completion checks require the selected host B and all three
Android references.

- `selected_android_2_complete` requires a complete two-cycle run with
  cold readiness and cleanup.
- `selected_android_100_after_2_complete` also requires a separate complete
  100-cycle run later in the ledger. A later pilot cannot supply evidence
  for an earlier long run.

To review the Linux network witness runs, include `linux_network` in
`selection`, with exactly the following fields. It can coexist with
`android`. Use the selected A or B alias for the machine under test.

```json
{"host":"A","profile":"desktop","release":"linux-n","harness":"witness-n"}
```

The network completion checks are `selected_linux_network_2_complete` and
`selected_linux_network_100_after_2_complete`. The first requires a complete
two-cycle run. The second requires that pilot and a later complete
100-cycle run. Both runs must match all four references and pass cleanup.
Use the same harness alias for the same verified harness revision.
Preserve separate run IDs, bundle pins and witness proofs for each run.

For each selected campaign, `selected_android_100_missing_prior_two_cycle_context`
or `selected_linux_network_100_missing_prior_two_cycle_context` counts every
100-cycle attempt before a completed two-cycle pilot with the same host,
profile, release and harness. Failed and interrupted attempts count too.
A later successful pilot or long run leaves these counts unchanged.

A completed run stays in the summary even if a later attempt fails.
Read the completion fields alongside these counts of runs with a failure
reference and no diagnosis. Each count uses the same host, profile,
release and harness as the corresponding completion check.

| Selection | Counts of undiagnosed runs |
|---|---|
| Pair | `selected_linux_disk_100_undiagnosed_runs` across A and B |
| `android` | `selected_android_2_undiagnosed_runs` and `selected_android_100_undiagnosed_runs` on B |
| `linux_network` | `selected_linux_network_2_undiagnosed_runs` and `selected_linux_network_100_undiagnosed_runs` on the chosen host |

The checker omits counts for unselected campaigns. Each campaign can
have at most one undiagnosed run per matching host because the checker
refuses another attempt in that context until a diagnosis is recorded.
Zero can also mean no attempt was recorded.

With a selection, `selected_cleanup` reports disk cleanup separately for
`linux_disk_100_host_a` and `linux_disk_100_host_b`. Each optional selection
adds its two campaign names, such as `android_2` and `android_100`.
Each entry uses only the exact selected host, profile, release and harness.

- `failed_runs` counts all matching attempts with `cleanup_ok: false`,
  including diagnosed failures.
- `latest_ok` gives the cleanup result of the last matching attempt in
  ledger order, or `null` if none matched. A partial run can pass cleanup.

A clean rerun leaves earlier failures in the count. Verify their resolution
against the original cleanup receipts.

Use `selected_attempts` alongside `selected_cleanup`. The two objects use
the same keys and match the same configuration. Each entry contains
three fields.

- `incomplete_runs` counts all matching attempts that did not complete,
  including diagnosed failures and interruptions. A successful rerun
  leaves the earlier attempts in this count.
- `latest_complete` describes the last matching row in ledger order.
  It requires the full cycle count to pass, successful cleanup, cold
  readiness for the Android pilot and no failure reference.
- `latest_counts` gives `attempted`, `passed`, `failed` and `unverified`
  from that single row. The checker never adds cycles across attempts.

Both latest fields are `null` when no row matches. An early long run can
be complete on its own. Check pilot order separately before relying on it.

The remaining totals cover the entire ledger. Review every failure and
interruption even if another run completed. Verify order against the
original timestamps.

The summary cannot authenticate receipts, establish coverage on either
host, admit hardware or qualify any campaign.

## Measurements

Use a separate row for each host, guest image and cold or cached condition.
Include the workload, concurrency, link measurements where relevant, sample
count, units and distribution. Report tails only where sample size supports them.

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

For M0-12, record each decision independently. Leave unreviewed areas
pending. Identify the candidate, limitations and open findings for each
decision and record the reviewer and owner sign-off against this revision.

| Area | Proceed or revise | Scope, evidence and rationale | Reviewer / owner / date |
|---|---|---|---|
| Linux | Pending | Pending | Pending |
| Android | Pending | Pending | Pending |
| Storage | Pending | Pending | Pending |
| Checkpoints | Pending | Pending | Pending |

- Linux cycle totals, assertions and unexplained failures: pending
- Android cycle totals, assertions and unexplained failures: pending
- Two-host reproducibility and exact supported scope: pending
- Same-host restore qualification: pending
- Cross-host RAM restore: **unqualified unless separately demonstrated with fencing and compatibility evidence**
- Reviewer and exact reviewed commit/report revision: pending
- Accepted/rejected profiles, blocking findings and rationale: pending
- M0 decision: **not assessed** (pass / fail / revise scope)
- Revised capacity and delivery estimate using measured throughput, remaining work and authorized windows: pending
- Next authorized work: pending

Completing M0 establishes a regression baseline. It does not establish public production readiness, universally portable RAM snapshots or arbitrary APK compatibility.

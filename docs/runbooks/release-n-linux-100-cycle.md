# LW8 disk half: Linux 100-cycle managed checkpoint run for release N

**100/100 verified with cleanup on 13 December 2026.** The [disk report](../reports/release-n-lw8-disk-2026-12-13.md) preserves both the failed first run and the independent pass. See the [installation and pins](../plans/completion/execution.md#installed-disk-diagnostic). A diagnostic grants no register credit. It is the disk half of LW8 in the
[lab evidence plan](../lab-evidence-plan.md#group-a-release-n-on-lab02). The
network half (CKP-34, with deny probes and the external witness) needs H-WIT and
stays with the [network witness controller](network-checkpoint-witness-controller.md);
it is not covered here.

It runs the existing managed reliability harness
(`scripts/lab/service_split_smoke.py`, the one behind every earlier 100-cycle
attempt) with release N's binaries and a release-N minimal candidate, for 100
consecutive managed Suspend/Resume cycles of one live Linux machine. The reference
runs, all preserved and none credited:

| Run | Source | Result | Report |
| --- | --- | --- | --- |
| `service-split-442922f5ee3c` | `96d523e6` | aborted after 29 verified cycles (KVM async-page-fault stall) | [I/O reliability ledger](../reports/m5-checkpoint-io-reliability-2026-11-15.md#continuous-run-observed-stall-and-subsequent-abort) |
| `service-split-8fac286b8669` | `beebfad3` | **failed at 77/100**: CLI retained-request budget (1,024) exhausted (CKP-30) | [terminal failure](../reports/m5-checkpoint-io-reliability-2026-11-15.md#terminal-failure-of-the-fresh-no-kvmapf-run) |
| `service-split-2b2e8f803323` | `0e1160c0` | **100/100 writer cycles, then `Peer did not delete`**; hold release not captured before schema teardown (CKP-31) | [tracker](../implementation-tracker.md), [lifecycle cleanup priority](../lifecycle-cleanup-priority.md) |
| `cycles-3757170da2f6` | M0 raw harness | 100/100 raw nested checkpoint cycles (M0-09, nested only) | [M0 idle checkpoint](../reports/m0-idle-checkpoint-2026-11-06.md) |

The fixes since then are in release N: expiring CLI/CP/node exec retention
(`0e1160c`, [contract](../exec-request-retention.md)), and the current-Stop/Delete
cleanup priority (#161, `4288d6d4`).

## What this run closes, and what it does not

| Register row | Result on a pass | Evidence that closes it |
| --- | --- | --- |
| [CKP-30](../security/findings-register.md#ckp-30) | **closes**: retention qualified in a fresh 100-cycle run | 100 verified cycles; `linux_product_candidate.helper_exec_budget` with remaining capacity > 0 for each owner at the end; the CLI request-file count below 1,024 throughout ([E.2](#e2-progress-observation-read-only)) |
| [CKP-31](../security/findings-register.md#ckp-31) | **closes**: installed acceptance of #161 cleanup priority | `passed: true`, `cleanup_verified: true`, and `managed_checkpoint.reservations_released: true`, which the fixture sets only after it asserted, **inside the fixture schema before teardown**, that no machine or checkpoint hold is unreleased (`scripts/lab/managed_checkpoint_fixture.py:342`, `:349`, `:351`) |
| M0-09 (tracker, not a register row) | **part** only: nested-host Linux lifecycle cycles with persistent data and process assertions on release N | dedicated-host cycles stay with LW18 |
| CKP-34 | nothing | network half (H-WIT) |

It does **not** show: tenant network traffic (the workload is no-NIC disk and
RAM: `docs/checkpoint-io-reliability.md:39`), physical power loss (LW13), Android
cycles (LW15), independent-host durability (LW18), or any behaviour of install A.

## The slot: this run cannot share lab02 with install A

The plan places LW8 on install A. **The existing harness refuses to run beside
any installation.** It creates its own disposable installation (its own CP
process, schema, service plan and apply) and refuses before any change when:

- a current or legacy installation path, runtime socket directory, forwarding journal or systemd unit is present, including an override or dangling link
- a node, helper or network unit is loaded under either product name
- the service account or group under either name, UID 61002 or GID 61002 already exists

See `require_empty_installation` in the [split-service fixture](../../scripts/lab/service_split_smoke.py). The current installation uses `/opt/shapebox-services`, `/etc/shapebox-services` and `/var/lib/shapebox-node`. The lab retains its private `/var/lib/agents-cloud` storage root.

Install A has all of these from LW1 E. So the disk run needs a lab02 with no
installation. Running the harness's checks away or adapting it to drive install
A's API would be a new tool and a new review; it is not proposed here.

| Slot | When | For | Against |
| --- | --- | --- | --- |
| **S0** (recommended) | after LW1 B (release N built, delivered, minimal candidate verified) and **before LW1 D** (install A) | needs no unbuilt source and no human input; does not touch install A; gives M5 its disk run early | a failed run is preserved for typed recovery (`retained_for_recovery`, `scripts/lab/service_split_smoke.py:1978-1981`) and its installation paths then block LW1 D until that recovery is done. The 77/100 recovery took several typed maintenance runs |
| S1 | after LW14 (install A torn down) | no interaction with install A at all | LW14 is blocked on CKP-02 T3 source, so S1 is blocked too |
| S2 | on lab03 (H-VM2) | parallel with group A | lab03 is not a pinned lab: `scripts/lab/lab_identity.py:6-7` admits only `agents-cloud-m0-01` and `agents-cloud-m0-02`; needs a source change and its own review |

**H-SLOT: S0, APPROVED.** The coordinator decided on 27 November 2026, under
the user's 22 November delegation: run the LW8 disk-half harness after release
N is built (LW1 B) and **before install A is created** (LW1 D), accepting that
a failure blocks LW1 D until its typed recovery and reviewed teardown are done.
This changes the plan's order (LW8 disk before LW1 D–F and LW2–LW5); the
plan's "LW1–LW5 passed" prerequisite existed because a failure would end
install A early, which does not apply in S0. LW1 records the same decision
([LW1 B.4](release-n-lab02-install.md#b4-the-lw8-disk-run-comes-before-d-h-slot)).

**Relation to D100.** [Checkpoint fault gates, D100](checkpoint-fault-gates.md#d100-release-n-100-cycle-disk-run-ckp-30-ckp-31-ckp-04-part)
describes a different driver for the same rows: `soak-harness` against install A.
It is not this page's run and does not replace it. D100's former blocker,
keeping a failed run's machine instead of draining it, is now the harness's
`preserve_on_failure` ([soak runbook](soak.md#preserving-a-failed-machine);
tested on fakes only). The coordinator's H-SLOT decision chooses this page in S0. One
reported 100-cycle pass closes CKP-30 and CKP-31 under whichever page produced
it. Never run both against one release-N window without a new decision.

## Prerequisites

| ID | Prerequisite | State |
| --- | --- | --- |
| P-LW1B | [LW1 B](release-n-lab02-install.md#b-release-n-and-candidates) passed: release N verified and extracted on lab02, minimal candidate `CANDIDATE_OK`, `guest-bootstrap` built from `REV_N` | LW1 |
| P-SLOT | H-SLOT = S0 (approved, see above): no install A yet (LW1 A.4's pre-D pass) | answered |
| P-DB | the disposable test database: `/opt/agents-cloud-lab/secrets/postgres-test.env` on lab02, naming a localhost database `agents_cloud_test` (the harness refuses any other: `scripts/lab/service_split_smoke.py:557-559`) | pre-check C.1; the network launcher reads the same file (`scripts/lab/checkpoint_network_two_cycle_launcher.py:107`) |
| P-DISK | ≥ 64 GiB free on `/var/lib/agents-cloud` before the install ([storage preflight](../../scripts/lab/managed_checkpoint_fixture.py)) | pre-check C.1 |
| G-L1 | [Disk-only launcher](../../scripts/lab/checkpoint_disk_cycle_launcher.py) with a fresh state directory, guest lock, pinned inputs, post-run rehash and terminal writer validation | Diagnostic launched |
| G-L2 | [Read-only observer](../../scripts/lab/checkpoint_disk_progress.py) for progress, request counts and terminal evidence | Live progress observed |
| G-L3 | Record the harness commit separately from the binary release and pin each fresh source inventory independently | Diagnostic recorded locally. Publish reviewed pins before general reuse. |
| H-WIN | Reserve the Linux window including cleanup and stop before its deadline | Approved through 15 December 2026 at 16:36 UTC for this campaign only |

No other human input. H-WIT is only for the network half.

## Conventions

As [LW1 conventions](release-n-lab02-install.md#conventions) (bash, absolute
paths, `compose`/`send`, pin checks before first use, the fresh-cycle stop
list, boot `BOOT_A`). Pre-checks: LW1 [A](release-n-lab02-install.md#a-pre-checks-every-lw1-sitting)
items 1–4 with the pre-D pass. Keep the Mac awake only for the sittings that
send to lab02; the run itself does not need the Mac (it runs under one QGA
handle that the launcher observes, as the 17 November network run did).

## B. Bundle (Mac and lab02)

1. Bundle directory `/opt/agents-cloud-lab/disk-cycles-$REV8-$DAY/` (root,
   `0700`; every parent root-owned and not group- or other-writable, as the
   launcher checks), with `bin/` holding release N's `control-plane`, `shapebox`, `guest-agent`
   and `node-agent` **copied from LW1 B.2's verified `extracted/bin/`**, and
   the required Python modules under `scripts/lab/` from the reviewed harness revision. Never rebuild these binaries for the run.
2. Copy the authenticated raw format-4 manifest to `release-manifest.json`. Write `candidate-sha256.json` from the independent candidate verification, mapping exactly `build-manifest.json` and `SHA256SUMS` to their lowercase SHA-256 values. Build `source-sha256.json` on the coordinator from the expected inputs. Map every regular file except the inventory itself, including the initrd, to its SHA-256 by relative path. Its own SHA-256 is `MANIFEST_SHA`. Use private root-owned directories, single-link regular files and mode `0755` for binaries. Exclude bytecode and symlinks.
3. Snapshot initrd: `build-guest-initramfs.py <guest-bootstrap> <output>` from
   LW1 B.1's `guest-bootstrap` (`scripts/lab/build-guest-initramfs.py:1-5`), into a
   new root-owned file under the bundle. Record its SHA-256.
4. `CAND=/var/lib/agents-cloud/linux-images/<minimal candidate of LW1 B.3>`.

The binaries' hashes must equal the release N manifest values; the harness
records them in its result (`scripts/lab/service_split_smoke.py:607-608`).

## C. Pre-run (read-only, one sitting)

### C.1 Host checks

`observe-state.sh` and the parent baseline. Pass: boot `BOOT_A`; no installation
path of the list above; no `shapebox` or `agents-cloud` account or UID 61002; no node or helper
unit loaded; `/var/lib/agents-cloud` free ≥ 64 GiB; the PostgreSQL unit active;
`postgres-test.env` present, root `0600`; no other lab harness running and no
`checkpoint-cycles.lock` or `boot-smoke.lock` held.

### C.2 Two-cycle diagnostic (optional, recommended)

One launcher run with `--cycles 2` first. A two-cycle pass is diagnostic only
(`--checkpoint-io-cycles` below 100 "is diagnostic only",
`scripts/lab/service_split_smoke.py:393`) and grants nothing. It shows the bundle,
candidate, initrd and database work together before 1–2 days are committed.
Its installation is torn down by the harness on success. A two-cycle failure
stops here and is settled like a 100-cycle failure.

## D. The 100-cycle run

```bash
python3 "$K/scripts/lab/checkpoint_disk_cycle_launcher.py" \
  --parent-ssh-target root@192.168.50.141 \
  --lab-vm agents-cloud-m0-02 --lab-vm-uuid cb9d447f-5fc1-4e42-9358-4db0d7925d83 \
  --bundle /opt/agents-cloud-lab/disk-cycles-$REV8-$DAY \
  --source-manifest-sha256 "$MANIFEST_SHA" --source-commit "$REV" \
  --candidate "$CAND" --snapshot-initrd <initrd path> \
  --state-directory "$E/launch-state" --cycles 100
```

The disk launcher uses the network launcher's flags
(`scripts/lab/checkpoint_network_two_cycle_launcher.py:138-140`) minus
`--network-config`. Inside lab02 it runs the harness as:

```
service_split_smoke.py --runtime-install-policy --linux-product-candidate <CAND> \
  --managed-checkpoint --checkpoint-io-reliability --checkpoint-io-cycles 100 --snapshot-initrd <initrd>
```

Every flag exists: `scripts/lab/service_split_smoke.py:337`, `:385`, `:392-393`,
`:407`, `:412`; the count must be 2..100 (`:439`) and managed mode requires the
candidate and the initrd (`:454`).

Run rules:

- One run. No retry, no restart, no second launcher for the same bundle. A
  restarted fixture is a new attempt, never a continuation
  (`docs/checkpoint-io-reliability.md:5`).
- Never send a mutating payload to lab02 while it runs. Never edit a clock,
  expiry, identity or database row to keep it going
  (`docs/checkpoint-io-reliability.md:31`).
- The harness generates its own execution signing key in its work directory
  (`scripts/lab/service_split_smoke.py:332-340`) and removes it with the
  installation. It is not H-KEY.

### E.1 Before the managed loop

After the [13 December failure](../reports/release-n-lw8-disk-2026-12-13.md), fresh bundles require [receipt-based accounting](../../scripts/lab/checkpoint_exec_retirement_budget.py). Each new exec must add exactly one to live plus retired intents. Retirement can reduce the live count. The observer retains support for older evidence. Never combine versions within a history. The harness limits live intents to 1,024 per owner and reserves `8 × cycles + 32`
primary and `4 × cycles + 32` peer intents and refuses the run if the initial
count plus that reservation exceeds 1,024 (`docs/checkpoint-io-reliability.md:53-58`).
A refusal here is a stop with nothing to settle beyond the harness's own
cleanup.

### E.2 Progress observation (read-only)

New disk runs require `backing_check: sha256-v1`. Every verified cycle
compares the checkpoint ID and suspend and resume manifests, checks both
current backing files and reads them locally against the manifest SHA-256
values. On cycles two and later this read follows predecessor collection.
Require separate memory and state files. The live observer checks root
ownership, mode 0444 and one link on each file. Replay checks that the
reported device and inode pairs differ. Earlier reports cannot establish
the live owner or link count. On the same host boot, the replacement VMM
must have a new process identity and start no earlier than the source.
Distinct PIDs may share a start tick.

The harness holds both original backing files open across collection
and its replay. This prevents a second replacement with identical bytes
from reusing the original inode number before the path check. It closes
both descriptors on success or exception and checks runtime identity
again after reading. Keep the
`backing_rehash` duration separate from collection latency. Include the
additional disk reads in the window and avoid comparing cache-sensitive
measurements across verification modes. Never copy memory into the report.

The observer labels earlier reports `metadata`. They cannot satisfy the
current launcher. Never mix verification modes in an observation history.


Run `python3 -IB "$BUNDLE/scripts/lab/checkpoint_disk_progress.py" "$RUN"` on lab02 after checking the observer digest. Save successful JSON observations on the coordinator. Append a final observation with `--terminal` after the launcher succeeds. Run the same script with `--history` on the saved JSON lines through stdin. Keep failed observations separately. Samples cannot establish a continuous maximum.

Record every 4–6 hours the progress file's cycle count and stage,
`helper_exec_budget` (last observed counts and remaining capacity), and the CLI
state directory's `request-*` count. The CLI refuses a new request at 1,024 such
files (`internal/userclient/storage.go:169-191`); that refusal ended the 77/100 run.
Expected: the CLI count stays bounded (expired v2 exec identities are collected:
`docs/exec-request-retention.md:7-8`); the helper's remaining capacity stays > 0.
A count within 64 of 1,024 is recorded and reported to the coordinator at once;
it is not a reason to intervene.

Also read, without changing anything: node certificate rotations and accepted
qualifications in the harness's monitor records (the run must survive about 30
renewals a day; the earlier runs observed them).

### E.3 Terminal result

The launcher returns when the QGA handle exits. Pass, all of:

- QGA exit 0, the launcher's summary `passed: true`, `cleanup_verified: true`;
- `/var/lib/agents-cloud/reports/<id>/result.json` (`scripts/lab/service_split_smoke.py:597`, `:2075`):
  `linux_product_candidate.managed_checkpoint.completed: true`, `cycles` a list of
  exactly 100, `same_ram_process_all_resumes: true`, `reservations_released: true`,
  `artifacts_removed: true`, and `backing_rehashed: true` on every cycle;
- `binary_sha256` equal to release N's manifest values;
- the bundle re-hashed unchanged after the run (the launcher does this);
- `observe-state.sh` after: no installation path, no account, forwarding `0`,
  no residual runtime namespaces; parent comparison equal.

## Stop and settlement

| Outcome | What it means | Settlement |
| --- | --- | --- |
| refusal before install (C, E.1) | nothing installed | none; fix the input with a review; a new launcher run is a new attempt |
| `passed: false`, `retained_for_recovery: true` | the harness kept its work, schema and holds (`scripts/lab/service_split_smoke.py:1978-1981`); the failure-only CP summary is captured before anything else (`:1940-1941`) | **stop.** Preserve the result bytes, the schema, the work directory and all holds. Typed recovery only (the 15 November maintenance sequence is the precedent: same-node certificate recovery, typed continuation of the existing Stop/Delete identities, then a reviewed teardown). In S0 this blocks LW1 D |
| QGA handle lost or the launcher timed out | outcome unknown | **do not restart and do not kill the handle**; observe read-only until it exits; the launcher keeps the handle and does not kill it (as its network twin: [controller runbook](network-checkpoint-witness-controller.md)) |
| kernel stall (the 29-cycle case) | a process in D state, the run not advancing | read-only kernel observation, then a coordinator decision; a host reset is H-PWR and destroys the run's RAM state |
| any boot change during the run | lab02 rebooted | stop; the run is failed; the reboot path is LW13's, not this page's |

A failed run is never rewritten, re-counted or continued. Its cycle count is
reported as "N/100 verified", never as partial credit.

## Evidence

One report `docs/reports/release-n-lw8-disk-<date>.md` with a sanitized evidence
index:

- `REV_N`, the bundle's `MANIFEST_SHA`, the three binary hashes, candidate pins,
  initrd hash, launcher and payload pins;
- the H-SLOT answer (S0, the coordinator's, 27 November, under the user's 22 November delegation);
- the result's id, its SHA-256, `passed`, `cleanup_verified`, the 100 cycle
  records' durations (suspend, resume, collection) and resource measurements;
- each cycle's `suspend_timing` (the helper's `snapshot_create_ms`, `total_ms`
  and `grant_headroom_ms`, or `available: false` with its reason) and the run's
  `suspend_timing_summary`, read against the 30 s grant rule in
  [checkpoint-suspend-grant-timing.md](../design/checkpoint-suspend-grant-timing.md) §4
  (CKP-105, C5); a release whose helper predates the event records
  `reason: no_event` on every cycle, and the report says so;
- `helper_exec_budget` at start and end, every E.2 reading of the CLI request
  count (CKP-30);
- the `reservations_released` assertion and `cleanup_receipt` (CKP-31);
- certificate rotations and qualifications seen during the run;
- before/after host observations and parent comparisons.

No DSN, credential, private key or session file goes into the report.

## Teardown

On a pass the harness tears its own installation down and the E.3 observation
proves it; nothing else is installed. On a failure there is **no teardown by
this page**: the retained installation is the input to typed recovery, then a
reviewed teardown (CKP-02 T3, once built, or a run-specific reviewed tool).

## Optional: the M0 raw cycle runner (M0-09 nested part)

`scripts/lab/checkpoint_cycles.py --guest-agent <path> --cycles 100`
(`scripts/lab/checkpoint_cycles.py:60-64`) runs raw nested Firecracker checkpoint
cycles without the product; it takes a runner lock and expects no other harness
between cycles ([checkpoint harness notes](../../scripts/lab/CHECKPOINT.md)). With
release N's guest agent it would refresh the 6 November nested result. It needs
the M0 harness inputs under `/opt/agents-cloud-lab` (`lab-runtime`, kernel,
`artifacts.json`), which this page does not re-verify. Run it only in the same
no-install slot, after the managed run, and only with its own window approval.
It does not close M0-09: that needs dedicated hosts (LW18).

## Validation of this page

Checked without lab access: every `path:line` citation was read in the tree at
`996f27c4` and checked with the `internal/docscheck` citation logic; the
harness flags and refusals were read in the source. The independent review of
#766 re-read them at `41da46d4` (27 November) and re-ran the citation check in
a `golang:1.27.3` container. The December diagnostic supersedes the earlier launcher and observation gaps. Full acceptance still requires the separate 100-cycle result.

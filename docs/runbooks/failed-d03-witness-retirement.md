# Retiring the failed d03 witness

This is a separate terminal-evidence and archive path for the failed 100-cycle
attempt. It preserves the exact report SHA `8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a`,
its 12 recorded cycles and resume-13 failure. It cannot confer 100-cycle acceptance.
No lab or endpoint action has been executed by this source change.

After accepted ordinary recovery, failed-copy disposal, full source cleanup,
peer normal-stop reconciliation/deletion, and installation teardown, assemble
these private inputs:

- `receipts.json`: exactly `cleanup` (the complete typed
  `OrdinaryResumeCleanupResult`, embedding recovery and disposal) and `peer`
  (the exact normal `DeleteReceipt`). Do not replace these with booleans.
- `observation.json`: fresh `observed_at`, exact `vm_uuid` and `vm_boot_id`,
  `cp_acceptance` and `absence` objects matching the strict schema in
  `plan_network_d03_retirement.py`. CP observation must bind the exact cleanup
  and peer deletion IDs/digests, deleted machines, and zero remaining machine
  and checkpoint holds. Absence covers the original controller, all owned
  process lineages/cgroups/namespaces, services, paths, account, forwarding,
  original installation-plan hash and parent comparison. Retain the underlying
  observation bytes whose hashes are recorded. Do not assert absence from old
  inactive-unit observations or infer release from physical deletion.
- Fresh endpoint observation in the existing failed-endpoint schema, with the
  pinned machine/unit/binary, authenticated consumed journal at sequence at
  least 8249, ownership lock and exact service PID/start ticks.

Build `./scripts/lab/failed-network-terminal` from the reviewed combined source;
record its binary SHA256. The executable consumes bounded JSON on stdin and uses
actual Go typed contract validation, including nested recovery/disposal, all
three cleanup removal classes and exact peer deletion. The d03 selector requires
13 checkpoint pins, original boot, failed operation and original owner identity.
Synthetic fixture data cannot pass the real selector.

Run `collect_network_d03_terminal.py --report <original> --receipts <private-json>
--observation <private-json> --validator <absolute-reviewed-binary>
--validator-sha256 <pinned-sha> --output <new-private-terminal-json>`.
The collector validates supplied evidence and writes exclusively; it does not
observe hosts, authenticate CP responses or grant mutation authority. Its digest
is a provenance pointer, not remote attestation. Root must review the underlying
observations and deploy the exact reviewed collector/validator before relying on
this output. Inputs remain private owner-only regular files, never credentials.

`plan_network_d03_retirement.py --report <original> --terminal-evidence <terminal>
--endpoint-observation <endpoint> --output <new-plan>` is local and plan-only.
Both observation times must be within five minutes at planning and archival.
The original failed report remains unchanged; the successful-run evidence
adapter is never used for this failure.

After review and fresh re-verification, the executable archive path is
`archive_network_d03_witness.py` with the same three input flags plus
`--expected-machine-id 049e085666244635bd3195e5bf230590` and
`--expected-unit-sha256 6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9`.
Only root on the endpoint may execute it. It reuses the existing exclusive
transition lock, unique intent, exact service stop, journal ownership lock,
same-filesystem rename, preserved credential and durable archive receipt.
It never generates an identity, starts a service, retries or rolls back.

The dedicated history reader pins all seven existing transition directories and
phase/plan/baseline bytes, plus all four nested fresh phase/plan identities and
bytes from root's read-only 17 November inventories. It verifies
the completed 4b53-to-d03 rotation, authenticated old sequence-1045 archive, and
current state directory/ownership-lock lineage. Journal inode may change with
atomic commits; directory/lock identity may not. Unknown/pending transitions or
changed historical bytes fail closed before stop. Historical directories and
the consumed journal are preserved. Any interruption requires explicit review
of the durable phase; never rerun the executor automatically.

A future fresh run is a separate reviewed configuration and activation action.
The archived d03 identity must never restart. Source tests do not establish
installed cleanup, endpoint archival, or any M0–M7 acceptance.

## Prerequisite status, 17 November 2026 16:00 UTC

Ordinary recovery, failed-copy disposal, full source cleanup and peer
stop/deletion are complete, and CP holds are zero. Typed receipt inputs were
exported to a protected lab file, `final-typed-receipts-1/receipts.json`
(`ce4c1483…`), which holds the cleanup result `3ef946b5…` and the peer
`DeleteReceipt` `1715d1ca…`. Installation teardown has **not** been performed:
services, paths, account 61002 and enabled forwarding remain. The absence fields
therefore cannot be true yet. Do not assemble `observation.json` or run the
collector, planner or archive adapter until a reviewed teardown has completed and
been independently observed. See the
[peer cleanup report](../reports/retained-d03-peer-cleanup-2026-11-17.md#boundary-and-what-remains).

## Status, 17 November 2026 16:52 UTC

The first teardown run [refused at `plan`](../reports/retained-d03-installation-teardown-2026-11-17.md)
on the managed run's fixture symlinks. Nothing was applied, so the absence fields
are still false and retirement remains blocked. The endpoint was not contacted.
The original witness, failed report and consumed journal are unchanged.

## Status, 17 November 2026 17:27 UTC

The third teardown run [applied and was independently observed](../reports/retained-d03-installation-teardown-2026-11-17.md#third-attempt-1723-utc-teardown-applied-and-independently-observed).
Services, installation paths, account 61002 and forwarding are absent on boot
`d7a1d856…`, and the parent comparison is equal. Retirement was **not**
attempted, and the endpoint was not contacted. These inputs are still missing:

- the fresh `cp_acceptance` and `absence` observation, assembled into
  `observation.json`;
- root review, and the pinned `failed-network-terminal` validator and collector;
- a fresh endpoint observation within five minutes of the lab02 observation;
- the separate execution review that the plan's `execution_allowed: false`
  requires.

Run retirement before execution-order step 2 reinstalls services on lab02:
after that, the absence fields can no longer be observed fresh.

## Status, 17 November 2026 18:05 UTC

Phase 1 produced a [retirement plan](../reports/failed-d03-witness-retirement-plan-2026-11-17.md)
without executing anything. Read-only pre-checks confirmed that lab02 is still
clean on boot `d7a1d856…` with CP holds at 0. They also confirmed the endpoint
matches every pin at sequence 8249 and that no `failed-d03…` target exists.

No merged tool can produce `cp_acceptance` while the restricted CP is stopped.
The read-only `d03-cp-observe` for that is in review in
[PR #347](https://github.com/Shapehost/shapebox/pull/347). Until it merges, do
not assemble `observation.json` and do not run the collector or planner.

The plan also records three preparation needs:
- the original `result.json` is 0644, so it needs a hash-verified 0400 copy;
- the validator `1c9e9c26…` needs a copy in a 0700 directory;
- staging on lab02 and the endpoint needs approval.

The plan lists exactly what the execution review must check.

## Phase 2 prerequisites and approvals, 17 November 2026

Nothing in this section has been executed. It records the review of phase 1 and
the coordinator's decisions for phase 2, which collects evidence and plans only.

**CP observer.** [PR #347](https://github.com/Shapehost/shapebox/pull/347) was
reviewed and merged at `2a27a7370c1744e2d7f26721f881b85d9f2d70ed`. Build
`./scripts/lab/d03-cp-observe` from exactly that revision with `golang:1.27.3`
and `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath`. The expected
SHA-256 is `ed709d411d0bd710c6ac989b3c78be3b6560721b8409235fb46e4ebd4c8d2b5c`.
Reproduce it before staging, and stage only bytes with that hash. The
pre-review build `15d091ed…` is superseded and must not be used.

Its `--typed-receipts` input is the validator's stdout for `receipts.json`. Run
the validator copy with `receipts.json` on stdin and write stdout to a new 0600
file in the working directory. The observer's `--database-url-file` is the
retained root 0600 DSN file, used in place. Never copy, print or log it.

**Approved for phase 2.** These are file writes outside every installation path
and absence check. They are not installations or witness changes.

1. **Report copy.** Make a 0400 copy of `result.json` in the working directory
   and verify that it hashes to `8a17711d…`. Leave the original untouched,
   including its 0644 mode.
2. **Validator copy.** Copy validator `1c9e9c26…` as a single-link 0500 file
   into a root 0700 directory, and re-verify its hash.
3. **Lab02 working directory.** Create one new root-only (0700) directory with
   an exclusive create. It must not be inside, or equal to, any teardown source
   or any path that `install_paths_absent` checks. It holds the observer, the
   validator copy, the report copy, the Python package and private outputs.
4. **Endpoint source package.** Stage one reviewed source package in a new
   root-only directory on the endpoint. It must be outside the service's
   installation, state and transition directories.
5. **Python package.** The staged package must contain the full import closure
   of the collector, planner and archive adapter, plus the two d03 pin files:
   twelve files in total. The [phase 1 report](../reports/failed-d03-witness-retirement-plan-2026-11-17.md#tool-revisions)
   lists their hashes. Write a hash manifest for the package and verify it after
   staging.

These approvals cover collection and planning only. The plan's
`execution_allowed: false` stands. Running `archive_network_d03_witness.py`
still requires a separate execution review after planning, and then a fresh
window.

**Glue scripts must be committed before use.** Phase 2 needs two pieces of glue:

- the lab02 absence payload that produces the `absence` object;
- the endpoint observer wrapper that produces the
  `failed_endpoint_readonly_observation`.

Neither is in the repository. Neither was found in the phase 1 records, which
hold only the pre-check scripts. Do not run either from inline or ad hoc text.
Before any use, phase 2 must commit both under `scripts/lab/`, next to the
collector and planner, and merge them through a reviewed pull request. That
review must confirm each of the following:

- **Read-only.** No mutation and no service or process start. The only writes
  are exclusive new files in the approved working directory.
- **Exact field mapping.** The absence output has exactly the nine `ABSENCE`
  booleans plus `observation_sha256`, `installation_plan_sha256` (`beec032c…`)
  and `controller_qga_pid` (4268). Each boolean is derived only from the
  evidence the phase 1 report's absence mapping names, observed fresh. That
  includes all 13 teardown sources, and every 61002 database: `passwd`, `group`,
  `shadow`, `gshadow`, `subuid` and `subgid`. `observation_sha256` is the
  SHA-256 of the retained raw output bytes.
- **Endpoint schema.** The wrapper composes only the reviewed
  `D03Host`/`FailedArchiveHost` read path and emits the existing
  failed-endpoint schema.
- **No secrets.** No output contains credential bytes or credential digests, a
  DSN, a ticket, a journal MAC or manifest content.
- **Tests.** Tests cover the field mapping and refusal of partial evidence.

After the merge, record both scripts' paths and SHA-256 values at the merged
revision in this runbook. The staged bytes must match them.

**Open decision.** Three root-owned `/run` entries still carry the dangling
GID 61002. The absence glue review must decide, and record, whether these
entries fail `account_absent`. Phase 2 must not assume either answer.

## Phase 2 glue scripts, 17 November 2026

This section adds source only. Neither script has run on lab02, the parent or
the endpoint. Nothing in this section counts as an observation.

| Purpose | Script | Tests |
| --- | --- | --- |
| Lab02 absence, operator parent check, `observation.json` | `scripts/lab/observe_network_d03_absence.py` | `scripts/lab/test_observe_network_d03_absence.py` |
| Endpoint `failed_endpoint_readonly_observation` | `scripts/lab/observe_network_d03_endpoint.py` | `scripts/lab/test_observe_network_d03_endpoint.py` |

**Hashes pinned at merge.** The reviewer fills these from the merged revision.
The staged bytes must match them.

| File | Last changed in (PR #358 final head) | SHA-256 |
| --- | --- | --- |
| `observe_network_d03_absence.py` | `44d515939e42fca9613a450f28d3f3288ef8a170` | `0c6b97455c1a575bffb733e1a1c41352638578f80ee06e49e3b357a090d36442` |
| `observe_network_d03_endpoint.py` | `d18301536289ff6e17ce18327e6ee524aa1671b6` | `ccb2e331f85ffee0638ae12102300e50e5232fcc47636c50f9c7f32ebd222d2a` |

These are the bytes at the PR's final head. Before staging, confirm that the
merge commit holds the same bytes:
`git show <merge-sha>:scripts/lab/<file> | sha256sum`. If either differs, stop.

Both import only modules already in the twelve-file package, so the staged
package becomes **fourteen** files: the twelve listed in the phase 1 report plus
these two. Its manifest must cover all fourteen.

**Dangling GID decision.** The coordinator decided the open question above:

- A root-owned entry that only carries the dangling GID 61002 does **not** make
  `account_absent` false. Each one is listed in `residual_dangling_gid_paths`.
- Any other entry owned by UID or GID 61002 makes `account_absent` false. So
  does a root-owned setgid-61002 regular file, and so does any process with
  61002 in its real, effective, saved, filesystem or supplementary IDs.

The planner's `absence` object is strict, with exactly twelve keys. The residue
list is therefore kept in the raw lab02 observation, whose bytes
`observation_sha256` binds. It is not added to `absence`. The expected residue
is `/run/netns`, `/run/agents-cloud-helper-network.lock` and
`/run/agents-cloud-fleet-identity.lock`. Review any other listed path before
planning.

### Field mapping

`observe` reads facts only. A pure `derive` function turns them into the eight
lab02 booleans, and `observation` runs `derive` again on the retained bytes. It
refuses if the stored result differs or if any field is false.

| Field | Evidence the script reads |
| --- | --- |
| `controller_exited` | `/proc/4268` absent on lab02. The operator mode also checks that operator PIDs 48179 and 48189 do not exist. Any existing PID counts as present, including a reused one. A reused thread ID also counts, because `/proc/<n>` resolves it even though `/proc` does not list it |
| `all_owned_lineages_absent` | `/proc/19789`, `/proc/4462` and `/proc/17967` absent, including as thread IDs. Every task (thread) of every process is checked. No task has UID/GID/groups 61002 or 200000–200099. No task runs a firecracker, jailer, `node-agent`, `vmctl` or `control-plane` executable. No task runs an executable under the release root, recovery `bin` or work directory. No task is in an owned cgroup. No command line names an installation path, except for the observer and its ancestors. Command lines are never retained |
| `owned_cgroups_absent` | cgroup v2 only. None of the seven teardown-owned cgroups exists. No cgroup directory name contains `firecracker` or `jailer`. No cgroup directory is owned by UID or GID 61002 or 200000–200099, as delegation or the jailer would leave it |
| `owned_namespaces_absent` | `/run/netns` is empty or absent, and `/sys/class/net` is exactly `enp1s0` and `lo` |
| `services_absent` | For each of the node, helper, network and restricted CP units, `systemctl show` reports `not-found`, `inactive`, `dead`, `MainPID=0`, and no fragment or drop-in. No path under `/etc/systemd`, `/run/systemd`, `/usr/lib/systemd`, `/lib/systemd` or `/usr/local/lib/systemd` is named after a unit or its `.d` directory, or links to one |
| `install_paths_absent` | All 13 teardown sources and `/run/agents-cloud-helper` are absent. No mount is at or under a source, that runtime directory or an anchor |
| `account_absent` | `passwd`, `group`, `shadow` and `gshadow` exist. No `agents-cloud` or 61002 entry in `passwd`, `group`, `shadow`, `gshadow`, `subuid` or `subgid`. Only file, line number and reason are kept. NSS lookups by name and ID fail. No 61002 process. A whole-filesystem `lstat` walk finds no non-residue 61002 entry. The walk skips `/proc`, `/sys` and the contents of the four teardown anchors. Each anchor must be `root:root` 0700, or absent. Unreadable paths, or more than 256 residue entries, make the field false |
| `forwarding_removed` | IPv4 `ip_forward`, IPv4 `all` and `default` forwarding, and IPv6 `all` forwarding are all `0`. `nft list ruleset` prints nothing. `iptables-save` and `ip6tables-save` have no `-A` rules |
| `parent_baseline_preserved` | The operator mode repeats `lab-d03-teardown parent-compare`. It checks the hash of the post-teardown baseline file, requires a later fresh observation, and requires the containers, services and firewall to be equal |
| `installation_plan_sha256` | Pinned `beec032c…`. Must equal the hash-verified report's `plan_sha256` |
| `controller_qga_pid` | 4268 |
| `observation_sha256` | SHA-256 of the exact raw lab02 observation file |

Before anything else, `observe` refuses unless it shares PID 1's mount, PID,
network, cgroup and user namespaces. It checks this again at the end, together
with the host and boot. A private namespace would hide paths, processes or
cgroups.

`observation.json` copies `cp_acceptance` from `d03-cp-observe` and checks that
its `observation_sha256` is the hash of `cp-observation.json`. It also checks
that this bound snapshot is read-only and repeatable-read, and that it names
the same cleanup and peer-deletion IDs and the same peer receipt digest. The
snapshot must show zero unreleased reservations and exactly two deleted
machines. Its `observed_at`
is the earliest of four times: the lab02 observation, the operator check, the
fresh parent observation and the CP observation. All four must be at most 300
seconds old when it is assembled, allowing 30 seconds of future skew.

The endpoint observer composes the reviewed `D03Host`/`FailedArchiveHost` read
path: machine ID, unit and binary pins, exact running service, PID and start
ticks, cgroup, authenticated journal at sequence 8249 or later, and journal
lock binding. It runs the full history reader: seven pinned directories, four
nested identities, the sequence-1045 archive, and the current directory and
lock lineage. It also checks that no `failed-d03…` target exists. It adds two
read-only checks:

- `/proc/locks` must show exactly one holder of the bound `owner.lock`: an
  exclusive `FLOCK` held by the service PID;
- a second runtime and journal read must equal the first.

It validates its output with the planner's own `validate_endpoint` before
writing. The credential is read to authenticate the journal and is never output
or digested.

### Use in the phase 2 window

Every output is one new 0600 file, created with `O_EXCL` in a directory owned
by the caller with no group or other bits. Both scripts disable bytecode
writes, so the staged package stays byte-identical to its manifest. Run every
package script, including the collector and planner, with `python3 -B`. All inputs are owner-only, single-link
0400/0600 files. Exit status 3 means evidence was written, or assembly was
refused, because a field is false. Other failures print a fixed error line and
exit 1.

1. **Operator.**
   `observe_network_d03_absence.py operator --parent-baseline <copy of labop-teardown3-parent-after-20261117.json> --parent-baseline-sha256 <its full e0ee8c13… hash> --parent-observation <fresh parent-observe output> --output <new file>`.
   Stage the output into the lab02 working directory as 0600.
2. **Lab02 QGA, as root.** Run `d03-cp-observe` as in phase 1. Then run
   `observe_network_d03_absence.py observe --output <workdir>/absence-observation.json`.
   Retain that file: its hash is `observation_sha256`.
3. **Lab02.**
   `observe_network_d03_absence.py observation --report <0400 report copy> --absence-observation <…> --operator-observation <…> --cp-observation <…/cp-observation.json> --cp-acceptance <…/cp-acceptance.json> --output <workdir>/observation.json`.
   Then run the collector exactly as above.
4. **Endpoint, as root.**
   `observe_network_d03_endpoint.py --output <new root 0700 dir>/endpoint.json`,
   run from the reviewed staged package.

The whole-filesystem walk on lab02 has not been timed. Rehearse `observe`
during staging verification, outside the window, to confirm it finishes well
inside 300 seconds. That rehearsal is read-only, but its output is not
planning evidence.

### Review of PR #358 and coordinator decisions, 17 November 2026

An independent review of PR #358 checked both scripts against this mapping.
Nothing was run on lab02, the parent or the endpoint. The review confirmed
these points:

- Both scripts are read-only. They run only `systemctl show`, `nft list ruleset`,
  `iptables-save` and `ip6tables-save`.
- The coordinator's dangling-GID rule is implemented exactly.
- The anchor skip excludes only the four anchors' contents.
- Freshness, the CP hash binding and the planner schema hold.
- On the endpoint, `/proc/locks` prints the kernel's major and minor in hex.
  The script compares them with `os.major`/`os.minor` of `st_dev`, which is the
  correct Linux decoding.

The review fixed these fail-open gaps:

- A private namespace could hide evidence, so the namespace check above was
  added.
- Only thread-group leaders were scanned. Every thread is now checked, because
  credentials are per thread and a zombie leader hides the executable of its
  live threads.
- A reused thread ID with a pinned number was missed.
- Any error reading `/proc/<pid>/exe` was treated as "no executable".
- Cgroups owned by 61002 or a runtime ID were not checked, because `/sys` is
  outside the walk.
- A missing `passwd`, `group`, `shadow` or `gshadow` file passed.
- Imports wrote `__pycache__` into the staged package.

These residual limits remain and fail closed or need review:

- The walk crosses into every mount except `/proc` and `/sys`. A FUSE or
  network mount that root cannot read makes `account_absent` false. Listing an
  autofs mount point would mount it. The rehearsal must show neither.
- A mount that covers an ancestor of a source is not detected. Review the
  rehearsal's mount table.
- Legacy-only `iptables` rules are visible only through `iptables-legacy-save`,
  which is not run. This matches the teardown's own firewall check.
- On btrfs or overlay, `st_dev` can differ from the superblock device that
  `/proc/locks` prints. The endpoint check then refuses, which is fail-closed.

The coordinator decided these points for phase 2:

- **(a) Staging is approved.** Copy the operator observation (step 1) into the
  root-only lab02 working directory as a 0600 file. Create one new private
  root-only (0700) output directory on the endpoint for step 4. It must be
  outside the service's installation, state and transition directories. Both
  are file writes, not installations or witness changes.
- **(b) A rehearsal is approved.** Run `observe` read-only on lab02 once,
  outside the window, to measure the walk. Write its output to the working
  directory under a name that marks it as a rehearsal. It is never planning
  evidence.
- **(c) Strictness stays.** A reused PID or thread ID, an extra cgroup, a unit
  link, an unexpected residue path or an unreadable path keeps a field false.
  If that blocks the window, stop and report it. Do not loosen or edit any
  check in the field.

### Phase 2b checklist

Run every step from the staged, manifest-verified package with `python3 -B`.
Stop at the first failure. Never re-run a refused step with changed code.

1. Verify that the merge commit holds the pinned bytes of both scripts. Then
   build the fourteen-file package and write its manifest.
2. Stage on lab02 and verify the manifest there. Stage the endpoint package in
   its new root-only directory and verify it there.
3. Rehearse `observe` on lab02, as in (b). Record how long the walk takes and
   which residue paths it lists. Continue only if it takes well under 300 s.
   The residue must be exactly the three reviewed paths. Every field must be
   true except where a known cause is reviewed first.
4. In the window, run steps 1 to 4 of
   [Use in the phase 2 window](#use-in-the-phase-2-window), all within
   300 s of each other:
   - the operator check, then stage it as in (a);
   - `d03-cp-observe` and `observe`;
   - `observation`, then the collector;
   - the endpoint observer.
5. Run the planner within 300 s of both observation times.
6. Archive the raw files and record every output hash. The plan keeps
   `execution_allowed: false`. Archival still needs its separate execution
   review and a fresh window.

## Status, 17 November 2026 19:06 UTC: phase 2b complete

The [phase 2b report](../reports/failed-d03-witness-retirement-phase2b-2026-11-17.md)
covers this run. Every checklist step passed on the first attempt, with no refusals
and no reruns.

**Pins and staging.** The merge commit `f5db89f9` holds both pinned script hashes.
`d03-cp-observe` reproduced `ed709d41…`. The fourteen-file package has manifest
`f0534cd3…` and was verified in place on lab02 and on the endpoint.

**Rehearsal.** The `observe` rehearsal walked the filesystem in 3.5 s. All fields
were true, and the residue was exactly the three reviewed paths.

**Window.** All observations were taken between 19:05:45.207 and 19:05:50.555, within
5.4 s of each other. The planner ran at 19:05:50.758.

**Plan.** The plan `48145917…` has `execution_allowed: false`. It binds terminal
`31fb0dd0…` and endpoint `4d9497d6…`.

`archive_network_d03_witness.py` has **not** been run. The next steps are the
separate execution review, then a fresh window. Both must happen before step 2 (M3)
reinstalls on lab02.

## Execution review, 17 November 2026

**Decision: APPROVE**, under the phase 3 conditions below. This approval is for the
evidence and procedure only. The phase 2b plan `48145917…` keeps
`execution_allowed: false`, and its evidence is now stale. It cannot be used for
the archive. Nothing has been archived, and the witness service is unchanged.

**Signed off:** independent execution-review agent (Claude Opus 5.5),
17 November 2026. The reviewer did not access lab02, the LAN parent or the
endpoint. It worked only from the repository and from read-only, hash-checked
copies in the operator's private run directory
(`labop-witness-2b-window-20261117-1/` and
`agents-cloud-tools/witness-d03-phase2b-20261117/`).

### What the review verified

| # | Check | Result |
| --- | --- | --- |
| 1 | Tool bytes | **Pass.** The local observer copy and both local rebuilds hash to `ed709d41…`. Local reproductions of the validator from `a0432516`, and the recovery `bin/` copy, hash to `1c9e9c26…`. The manifest hashes to `f0534cd3…` and has 14 lines. The local package passes 14 of 14, and every line equals `git show f5db89f9:scripts/lab/<file>`. The two glue-script lines are `0c6b9745…` and `ccb2e331…`, and the other twelve equal the phase 1 tables. Inside the window, the lab02 payload re-checked the observer and validator hashes and the manifest before and after the run. The endpoint payload re-checked its manifest against an inline copy of the same 14 lines. `terminal.json` records `validator_sha256` `1c9e9c26…` |
| 2 | CP snapshot | **Pass.** `cp-observation.json` hashes to `5dca2340…`. It records `transaction_read_only` `on`, isolation `repeatable read` and `in_recovery` false. The cleanup and peer deletion are both `succeeded` and completed. A test run in `golang:1.27.3` called the PR #347 package's own `evaluate` on the stored rows and the typed receipts (`2f2060bd…`). It recomputed `OrdinaryResumeCleanupResult.SHA256()` as `d8c153a4…`, and the stored `DeleteReceipt` as valid, with digest `8d2cf52e…` equal to the stored `receipt_sha256`. The recomputed acceptance equals `cp-acceptance.json` (`57bec6ad…`) byte for byte. Both machines are `deleted`/`deleted`, with reservation and compute released and no active checkpoints. Unreleased machine and checkpoint reservations are both 0. `cp_acceptance` is identical in `cp-acceptance.json`, `observation.json` and `terminal.json` |
| 3 | Absence | **Pass.** `absence-observation.json` hashes to `b4d68ef7…`. Its structure follows the [field mapping](#field-mapping), and `derive` recomputes all eight booleans as `true`, equal to the stored `derived`. The residue is exactly `/run/agents-cloud-fleet-identity.lock`, `/run/agents-cloud-helper-network.lock` and `/run/netns`, all `root`-owned with GID 61002. The scan has 0 violations, nothing unreadable and four `root:root` 0700 anchors. Install paths and mounts are both empty. The rehearsal (`3a5e9f32…`) gives the same result |
| 3a | `/var/lib/agents-cloud` mount | **Accepted as baseline.** The [fresh-m0-02 bring-up report](../reports/fresh-m0-lab-02-2026-11-16.md) records it as the new XFS data disk, filesystem `4e860713…`, persisted across a reboot on 16 November. The private `lab-data-boundary-inspect` output from 16 November shows `/dev/vdb` XFS at that path. The d03 run launched on 17 November at 08:15:41 UTC. The mount is not one of the 13 teardown sources or `/run/agents-cloud-helper`. It is an ancestor of four sources and one anchor, never under them, so `install_paths.mounts` is correctly empty. The sources were checked absent on the mounted filesystem itself |
| 4 | Operator | **Pass.** `operator-observation.json` (`6d415e92…`) binds parent observation `7c4f824b…` to baseline `e0ee8c13…`. That baseline is the `labop-teardown3-parent-after` file. `parent_baseline_preserved` is true, and PIDs 48179 and 48189 are absent. The parent collector `parent-observe.py` hashes to `9c2fc155af9505bcb91546200cb736b6ca376c8e9ff384cdeff73478238e26a1` and is unchanged since the teardown used it |
| 5 | Endpoint | **Pass.** `endpoint.json` (`4d9497d6…`) shows machine `049e0856…`, unit `6c5be204…` and binary `a1a5ae8e…`. It shows run `d03ddde7…` at sequence 8249, `journal_authenticated` and `lock_binding_verified` both true, state entries `owner.lock` and `state.json`, and service PID 45134 with start ticks 15902706 |
| 6 | Plan | **Pass.** `plan.json` (`48145917…`) has `execution_allowed: false` and `requires_separate_execution_review: true`. It binds terminal `31fb0dd0…` and endpoint `4d9497d6…`, and its embedded endpoint equals `endpoint.json`. Measured from the parent observation, the other observations came at +0.17 s (operator), +1.30 s (CP), +1.74 s (absence) and +5.35 s (endpoint). The plan was created at +5.55 s |
| 7 | Deviations | **Both accepted.** See below |
| 8 | Secrets | **Pass.** PR #360 and the shared records contain no DSN, credential bytes or digest, ticket, journal MAC or manifest content. No local raw output matches a DSN, password or key pattern. `endpoint.json` holds only the credential *path* and a whole-file journal hash. Neither is shared in Git |

The review also replayed the operator-side and lab-side assembly offline, using
the recorded inputs and timestamps. It ran on Python 3.9.6, 3.11.15 and 3.12.3
(the hosts' version). Each version reproduced `operator-observation.json`,
`observation.json` and `plan.json` byte for byte. Each also accepted
`terminal.json` with the planner's `validate_terminal`.

**Deviation (a), typed receipts made before the window: accepted.** The CP
observer bound `receipts_sha256` `2f2060bd…`, the bytes it read. Inside the
window, the collector re-ran validator `1c9e9c26…` on the unchanged receipts.
It recorded `receipt_input_sha256` `ce4c1483…`, and its `typed_receipts` equals
`typed-receipts.json` exactly. `evaluate` recomputes every digest from the CP
rows, not from that file. So the timing could not change any bound value.

**Deviation (b), operator steps on Python 3.11.15: accepted.** The three outputs
are byte-identical on 3.9.6, 3.11.15 and 3.12.3. So the interpreter version
could not change any bound value.

### Phase 3 conditions

Phase 3 is the archive window. Before it starts, and before execution-order
step 2 (M3) begins on lab02, all of the following must hold:

1. **Unchanged tools, checked in place.** On lab02, the workdir package passes
   `sha256sum -c --strict` against manifest `f0534cd3…`. `d03-cp-observe` hashes
   to `ed709d41…`, the validator copy to `1c9e9c26…` and the report copy to
   `8a17711d…`. On the endpoint, the staged package passes the same 14-line
   manifest. Neither package contains `__pycache__`. On the operator machine,
   `parent-observe.py` hashes to `9c2fc155…`.
2. **Unchanged hosts.** Lab02 is on boot `d7a1d856-0f6c-4926-9782-064907e41b68`,
   with nothing installed and M3 not started. The endpoint has machine ID
   `049e085666244635bd3195e5bf230590`, its service is active with `NRestarts=0`,
   and PID 45134 has start ticks 15902706. It has exactly the seven pinned
   transition directories and no `failed-d03ddde7a37f4c9e528131d0dde59bf1`
   target. The receipts file still hashes to `ce4c1483…`. If
   `typed-receipts.json` is reused, it must still hash to `2f2060bd…`.
3. **Approved staging.** These writes are approved; each is an exclusive create:
   - lab02: one new root 0700 output directory in the workdir;
   - endpoint: one new root 0700 directory,
     `/opt/agents-cloud-witness-d03-f5db89f9088d/archive-window/`, holding:
     - a root 0400 single-link copy of the report, re-verified as `8a17711d…`;
     - the fresh `terminal.json` (root 0400, single-link, hash re-verified
       against the lab02 output);
     - the fresh `endpoint.json`.

   The report copy may be staged before the window. Never overwrite or reuse
   the phase 2b outputs.
4. **Fresh observations.** Rerun the phase 2b window sequence with the same
   pinned bytes and `python3 -B`:
   1. the parent observation and the `operator` check, then stage the operator
      file as 0600;
   2. `d03-cp-observe`, then `observe`, then `observation`, then the collector;
   3. transfer the terminal file to the endpoint;
   4. the endpoint observer, with `--output` in `archive-window/`;
   5. the planner, run for the record.

   Each must succeed. The plan must again say `execution_allowed: false` and bind
   the fresh terminal and endpoint hashes. The new parent, operator, CP, absence
   and endpoint observation times must all fall within 300 s of the archive
   start. Start the archive no later than **270 s** after the earliest of them,
   which is the terminal's `observed_at`.
5. **Archive command.** Run exactly this, as root on the endpoint:

   ```sh
   D=/opt/agents-cloud-witness-d03-f5db89f9088d
   python3 -B $D/pkg/archive_network_d03_witness.py \
     --report $D/archive-window/result.json \
     --terminal-evidence $D/archive-window/terminal.json \
     --endpoint-observation $D/archive-window/endpoint.json \
     --expected-machine-id 049e085666244635bd3195e5bf230590 \
     --expected-unit-sha256 6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9
   ```

   Run it once. Record its full stdout, which is the durable archive receipt.

**Stop conditions before the archive.** Stop and change nothing if any of these
happens:

- any step exits non-zero, prints `accepted: false`, `assembled: false` or
  `observed: false`, or reports any `false` field;
- the residue is not exactly the three reviewed paths, or the scan finds any
  violation or unreadable path;
- any hash or manifest check fails, or `__pycache__` appears;
- the boot ID or the endpoint PID or start ticks differ;
- the endpoint sequence is below 8249, or it changes between the observation and
  the archive. The archive itself also checks that the journal hash and sequence
  are unchanged;
- an eighth transition directory or a `failed-d03…` target appears;
- the parent comparison is not preserved, or an operator PID exists;
- 270 s pass before the archive starts.

A stop caused only by timing can be retried in a new window with the same
bytes. Record the refusal first. Any other stop needs a new review. Never edit
code, and never loosen a check in the field.

**Stop conditions during and after the archive.** If the archive exits non-zero
or is interrupted, do not rerun it. Do not start the service, restore the state
or generate an identity. Read the durable phase under
`/var/lib/agents-cloud-endpoint-transitions/failed-d03ddde7a37f4c9e528131d0dde59bf1/`
read-only, and stop for review.

**On success.** Record these in a phase 3 report:

- the archive receipt;
- every fresh input and output hash;
- a read-only post-check: the service is stopped, the state directory has moved
  into the archive, the credential is preserved and no new identity exists.

M3 may start only after that report.

## Status, 17 November 2026 19:26 UTC: phase 3 stopped before the archive

The [phase 3 report](../reports/failed-d03-witness-retirement-phase3-2026-11-17.md)
covers this window. `archive_network_d03_witness.py` was **not** run. The witness
service, state, credential and transitions are unchanged.

**Pre-window checks and staging passed.** Lab02 got `archive-window-1/`. The
endpoint got `archive-window/` with the 0400 report copy.

**The window passed.** It ran on the pinned bytes, and every tool succeeded:
parent, `operator`, `d03-cp-observe`, `observe`, `observation`, the collector
and the endpoint observer. Every field was true. The residue was exactly the
three reviewed paths, and the endpoint was at sequence 8249, PID 45134.

**The stop.** About 5.5 s after the earliest observation, the operator driver's
own transfer check failed, as `endpoint_transfer_hash`. Its `grep` also matched
the `stat` line, so its expected value was wrong. The actual bytes match: both
sides hash to `4c643819…`.

**Why it was not retried.** This was a hash-check stop, not a timing stop, so a
field retry is not allowed. Before a retry, a new review must:

- accept the driver fix, which the report proposes;
- approve restaging, because `archive-window/` now holds this window's stale
  `terminal.json` and `endpoint.json`. The report recommends renaming it to
  `archive-window-attempt-1/` and creating a fresh `archive-window/`, so the
  approved command text stays unchanged;
- approve a new lab02 output directory.

Execution-order step 1 stays open. M3 must not start.

## Phase 3 driver and restaging, 17 November 2026

The first phase 3 window stopped before the archive. The cause was the private,
unreviewed operator driver: its `endpoint_transfer_hash` check took the expected
hash with `grep 'archive-window/endpoint.json$' | cut -c1-64`. That matched both
the `sha256sum` line and the `stat` line, so the expected value had two lines.
Every pinned tool had passed, and the bytes matched.

This section adds source only. Nothing here has run on lab02, the parent or the
endpoint. **Phase 3 needs a new execution review before any retry.** That review
must approve the driver bytes, the restaging plan below and the deviations
listed at the end.

### Driver

| Purpose | Path |
| --- | --- |
| Driver | `scripts/lab/witness_d03_phase3_driver.py` |
| Tests (fake hosts) | `scripts/lab/test_witness_d03_phase3_driver.py` |

**Hash pinned at merge.** The reviewer fills this in from the merged revision:

| File | Merge commit | SHA-256 |
| --- | --- | --- |
| `witness_d03_phase3_driver.py` | `2d8e2a00f80b0211d00ed589ee7c2bbfe942c22d` (PR #370; bytes last changed in `fbbb49aa`) | `301e9820d628c7d4281437dee86db2e888fff039227d75adcc3101358cf5b52f` |

**The driver's bytes are part of the execution review.** The private
orchestration files used in the first window are retired. Before each
subcommand, the operator checks that the copy being run hashes to the value
above, and records that hash in the phase 3 report:
`git show <merge-sha>:scripts/lab/witness_d03_phase3_driver.py | sha256sum`.
If it differs, stop. The remote helper and every remote payload are generated
from these bytes. Each run writes the exact rendered payloads into its new
record directory, so the reviewed source fully determines what is sent.

**Bytes changed after the archive (LAB-11, 3 December 2026).** The phase 3
retry ran on, and archived with, the bytes pinned above. Since then, the
driver's two earliest-timestamp gates (`terminal_observed_at_is_earliest` and
`gate_times`) also take the CP snapshot's `observed_at`, as the lab02 assembler
already did. A CP time that is missing, malformed or later than the lab02
absence observation stops `gate_lab02` as `cp_observed_at`. The current file
therefore no longer hashes to `301e9820…`, and the pin check above stops on it.
The test file no longer hashes to the `1383a5cb…` pinned by execution review 2
either. The executed bytes stay verifiable with `git show 2d8e2a00…`. Any reuse
of the driver needs a new execution review and a new pin.

Run the tests with
`python3 -m unittest discover -s scripts/lab -p test_witness_d03_phase3_driver.py`.
They drive the real driver, the real bash payloads and the real helper against
fake hosts: a fake `ssh` that runs `bash -s`, a fake QGA runner, a fake
`systemctl`, fake pinned tools, and fake `/proc` and `/etc` files.

**Subcommands.** Each is invoked separately, and each takes a new
`--record-dir` that must not exist:

| Subcommand | Writes | What it does |
| --- | --- | --- |
| `precheck` | Nothing remote | Pre-window checks on all three machines. It reports the state of `archive-window/`, `archive-window-attempt-1/` and the lab02 output directory |
| `restage` | The restaging below | Separately invoked. Refuses if any target name already exists |
| `window` | The approved window writes, then the archive | Fresh observations, every gate, then the approved archive command, exactly once |

Operator invocation, using the private paths from the first window
(`$T=$HOME/.local/share/agents-cloud-tools`,
`$E=$HOME/.local/share/agents-cloud-network-run-d03ddde7`):

```sh
python3 scripts/lab/witness_d03_phase3_driver.py <precheck|restage|window> \
  --record-dir $E/labop-witness-3-<step>-20261117-2 \
  --tools-dir $T/witness-d03-phase3-20261117 \
  --parent-observe $T/parent-observe.py \
  --qga-runner $T/fresh-m0-02-33oqxraz/qga.py \
  --operator-python $HOME/.local/bin/python3.11 \
  --lab02-outdir archive-window-2 \
  [--report-copy $E/labop-witness-2b-window-20261117-1/result.json]     # restage only
  [--phase2b-window $E/labop-witness-2b-window-20261117-1]              # window only
```

`--endpoint-ssh` defaults to the `agents-cloud-network-test` alias, and
`--host-python` (which runs `parent-observe.py` and the QGA runner) defaults to
`python3`. The tools directory holds the hash-verified 14-file `pkg/` and
`package-manifest.sha256`. The endpoint manifest is sent inline from that file,
after its hash is checked. Exit status: 0 done; 1 stopped and the archive was
**not** run; 4 the archive was dispatched and did not report success, or its
outcome is unknown. After exit 4, never rerun: follow the stop conditions during
and after the archive.
Ctrl-C, SIGTERM or SIGHUP after dispatch also exits 4. Treat any run that
printed `MARK archive_dispatch`, or whose record directory holds
`archive-dispatched`, as dispatched: unless it ended with exit 0 and
`ARCHIVE_DONE`, never rerun `window`.

**Pins the driver enforces.** These are the same values as the phase 3
conditions, in full, plus one new pin, the QGA runner:

| Pin | SHA-256 or value |
| --- | --- |
| Failed report | `8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a` |
| Package manifest (14 lines) | `f0534cd31f7f23b58483b18019b172534c57933d491cee32ab43e2503a7dfca1` |
| `parent-observe.py` | `9c2fc155af9505bcb91546200cb736b6ca376c8e9ff384cdeff73478238e26a1` |
| QGA runner `fresh-m0-02-33oqxraz/qga.py` (new pin) | `47478b0b1a1f531a4f986e6ffceff6d56bb840a9c582fe12f03df1176f48860e` |
| Parent baseline | `e0ee8c13a774435375a7ddc7e192a6782fa7d0a7add13dcc3a29626aca58deed` |
| `d03-cp-observe` | `ed709d411d0bd710c6ac989b3c78be3b6560721b8409235fb46e4ebd4c8d2b5c` |
| Validator copy | `1c9e9c26793dfca2529a1bc451d4d0634946d04d0593eec55413a994828a03b0` |
| Typed receipts | `2f2060bd6c60d8c4db9809e6c4956a6265feb277c9cd8a58b497105eb9d71562` |
| Receipts | `ce4c1483c4b2e0247a154db5f1b95f92efb1a9b66d0113ff9391180998fb7cdb` |
| Endpoint unit | `6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9` |
| Endpoint binary | `a1a5ae8eee3c0b1e9ea2d351286f1f1751ecd7b8587a35033a6c6c8ad3140ade` |
| Endpoint journal (unchanged since phase 2b) | `4ab3e61266bef1aecea37a08a2441bccaa47af1f10e84d38abe8f0b5c5baf879` |
| Lab02 | boot `d7a1d856-0f6c-4926-9782-064907e41b68`, VM `cb9d447f-5fc1-4e42-9358-4db0d7925d83` |
| Endpoint | machine `049e085666244635bd3195e5bf230590`, PID 45134, start ticks 15902706, sequence 8249, the seven transition directories |
| Attempt-1 `endpoint.json` (0600) | `4c643819177b0bee831a7f5025552d6f4a0b807b60ec69a630cd790d4d236d46` |
| Attempt-1 `terminal.json` (0400) | `5f37d8f536ed246aff0b5148e990ceb6fbb0dd1bc24eeeecbed26e945dfa0dcc` |
| Attempt-1 `result.json` (0400) | the failed report hash above |

### Extraction audit

Every extraction and comparison in the old driver and its payloads was audited
for the same class of fault. The new driver does no `grep`, `cut` or `awk`
parsing of remote output. Each remote step runs one embedded helper, run as
`python3 -I`, which prints a fixed line grammar:
`MARK`, `CHECK_OK`, `STATE`, `TOOL`, `REPORT`, `PUT_OK`, `MKDIR_OK`,
`RENAME_OK`, `CHMOD_OK`, `ELAPSED`, `STOP`, `PAYLOAD_OK` and GNU `sha256sum`
lines. The driver then applies these rules:

- every output line must match exactly one form, or the window stops;
- any `STOP` line, a non-zero exit, or a missing or non-final
  `PAYLOAD_OK <kind>` stops the window;
- each value comes from exactly one line;
- every hash is exactly 64 lowercase hex digits;
- each transferred file is checked three ways: the helper's hash, the remote
  `sha256sum` line and the decoded local bytes.

`precheck` uses the same transports and grammar, so an unexpected output line,
for example from a login profile under QGA, shows up there first, read-only,
rather than in the window.

| # | Old code | Fault | Fix |
| --- | --- | --- | --- |
| 1 | `ES=$(grep 'archive-window/endpoint.json$' … \| cut -c1-64)` | Also matched the `stat` line: two lines, so a false stop. Unanchored, `.` unescaped, no exactly-one check | `sha256sum_hash` takes only a full `^<64 hex>  <exact name>$` line and requires exactly one. The payload no longer prints `stat` lines, and a `stat` line now fails the grammar |
| 2 | `TS=$(grep ' terminal.json$' …)`, and the same for `absence-observation.json` | Same pattern. Safe only because of the leading space. No exactly-one or hex check | As in 1, with each file's name relative to the output directory |
| 3 | `grep -q '^LAB02_OK$'` | Did not require it to be last or unique. The lab02 payload printed `LAB02_OK` even after `sha256sum`, `stat` or `base64` failed, because those exit statuses were ignored | `PAYLOAD_OK` must be the single final line, there must be no `STOP` line, and the exit status must be 0. Every remote command exits through `\|\| stop` |
| 4 | Endpoint window payload | `sha256sum`, `stat` and `base64` exit statuses ignored, and no success marker | As in 3 |
| 5 | `decode.py` | `b64decode` without `validate`. Extra fields and unexpected names accepted. The exit status went unchecked inside a pipeline | `REPORT` JSON with an exact name set and exact keys. Strict base64. Size and hash re-checked |
| 6 | `render.py` and the `*_PLACEHOLDER` templates | Values were not validated: a multi-line or empty hash would render into the archive payload. Relied on `assert` | No text placeholders. Arguments are base64 JSON. The archive render refuses any value that is not 64 lowercase hex |
| 7 | `awk '{print $22}' /proc/45134/stat` | Miscounts if the process name contains spaces or `)` | Fields are counted after the last `") "` |
| 8 | `python3 -I -c $(printf '%q' …)` over `ssh` | Quoting depends on the remote login shell | Every call goes through `ssh … 'bash -s'` with the script on stdin. Each embedded path must match `/[A-Za-z0-9_./-]*` and is double-quoted. The helper is assigned in single quotes and contains none |
| 9 | Tool summaries printed raw | `accepted`/`observed`/`assembled` were never parsed, and a false value was caught only through the exit status | Each tool's stdout must be exactly one JSON object line, and its flags must be exactly `true`/`false`. Its reported hash must equal the transferred bytes |
| 10 | Local `shasum -c --quiet` | Not `--strict`, so malformed lines were ignored. The manifest was used before its own hash was checked. The entry count was not checked locally | One manifest check everywhere: the file hash first, then exactly 14 well-formed unique lines, then the directory entries equal to the names, then each hash |
| 11 | `test ! -e endpoint.json` | A dangling symlink passes `-e` | `lexists`. Every file is opened with `O_NOFOLLOW` and must be regular |
| 12 | `gate.py times` | No lower bound: a future `observed_at` passed | Requires `0 <= elapsed <= 240` locally. The endpoint re-checks `0 <= elapsed <= 270` from the staged `terminal.json` itself, so no rendered `T0` |
| 13 | `cp` of the baseline and report | Not exclusive, and followed symlinks | Exclusive `O_EXCL\|O_NOFOLLOW` copies, each hash-checked |
| 14 | `precheck-lab02.sh` `grep -c ': OK$'` | `sha256sum -c` exit status dropped. Pre-checks were read by eye | Pre-checks are machine-checked and fail closed |
| 15 | Archive outcome | Remote stops and archive output were mixed | Only a clean precheck `STOP` (exit 1, no `ARCHIVE_STDOUT_BEGIN`) counts as "not run". Anything else after dispatch exits 4, "do not rerun" |

### Restaging plan (for approval; not executed)

The approved archive command reads fixed paths in `archive-window/`, which now
holds the stale attempt-1 `terminal.json` and `endpoint.json`. The restaging
keeps the approved command text identical:

1. **Endpoint**, all in one `restage` call:
   1. Refuse unless the host checks pass. These are the machine ID, the
      manifest, no `__pycache__`, the service active and running with PID 45134,
      `NRestarts=0`, start ticks 15902706, exactly the seven transition
      directories, and no `failed-d03…` target.
   2. Refuse if `archive-window-attempt-1/` exists, even as a symlink.
   3. Refuse unless `archive-window/` is root 0700 and holds exactly the three
      attempt-1 files, with the hashes and modes above, each single-link.
   4. Rename `archive-window/` to `archive-window-attempt-1/` with
      `renameat2(RENAME_NOREPLACE)`, then fsync the parent. A plain `rename(2)`
      would replace an existing empty directory.
   5. Make it read-only: files 0400, directory 0500. Re-verify every hash.
   6. Create a fresh root 0700 `archive-window/` (exclusive), and stage the
      report copy into it as root 0400, single-link and hash-checked. The copy
      comes from the operator's hash-verified phase 2b copy, as in the first
      window.
2. **Lab02.** Refuse if `archive-window-2/` exists, before the endpoint is
   touched. After the endpoint step, create it as a new, empty root 0700
   directory. `archive-window-1/` is left untouched.
3. Run `precheck`. It must report `archive_window staged`, `attempt1 preserved`
   and `lab02_outdir empty`.
4. Run `window --lab02-outdir archive-window-2` under the phase 3 conditions.

If `restage` stops partway, run `precheck` and stop for review. Do not rerun
`restage` by hand. A second `restage` refuses at step 1.2 or step 2.

### Deviations from the first window, for approval

- **Combined endpoint call.** Staging `terminal.json` and running the endpoint
  observer happen in one endpoint call, in the approved order. The staging
  re-checks that `archive-window/` holds only the report copy.
- **Stricter checks.** The service must also be `SubState=running`. The
  endpoint sequence must equal 8249, not merely be at least 8249. The QGA
  runner is pinned. The lab02 pin checks also run in `precheck`.
- **Archive timing.** The archive pre-check computes elapsed time from the
  staged `terminal.json`'s `observed_at`, not from a rendered epoch. The
  operator also refuses to dispatch after 240 s.
- **Attempt-1 read-only.** `archive-window-attempt-1/` is made read-only
  (0500/0400) after the rename. No bytes change.
- **Umask.** Window and staging payloads set `umask 077`. The archive payload
  keeps the session umask, as the approved archive template did.
- **Remote stderr.** CP and collector stderr stay on lab02. Only their byte
  counts are reported, so no DSN fragment can reach the operator output.

## Execution review 2, 17 November 2026

**Decision: APPROVE** the phase 3 retry, with the driver pinned below and the
procedure in this section. Nothing has been run by this review. The archive has
not run, and the witness service is unchanged.

**Signed off:** independent execution-review agent (Claude Opus 5.5),
17 November 2026. The reviewer did not access lab02, the LAN parent or the
endpoint. It worked from the repository and from the operator's private,
read-only records of the first windows (`labop-witness-2b-window-20261117-1/`,
`labop-witness-3-window-20261117-1/`, `labop-witness-3-window-lab02-20261117-1/`
and `agents-cloud-tools/witness-d03-phase3-20261117/`).

### Pinned hashes

| Item | Value |
| --- | --- |
| `witness_d03_phase3_driver.py` at merge `2d8e2a00f80b0211d00ed589ee7c2bbfe942c22d` | `301e9820d628c7d4281437dee86db2e888fff039227d75adcc3101358cf5b52f` |
| `test_witness_d03_phase3_driver.py` at the same merge | `1383a5cbbf4f408076a7da192c53612f8f948edab044606d9905f7088a859c17` |
| QGA runner `fresh-m0-02-33oqxraz/qga.py` | `47478b0b1a1f531a4f986e6ffceff6d56bb840a9c582fe12f03df1176f48860e`, **confirmed**: the operator's copy hashes to it |
| Every other pin | Unchanged: see [Pins the driver enforces](#driver) and [Phase 3 conditions](#phase-3-conditions) |

### What the review verified

- **PR #362 report.** Accurate. It checks out against the private attempt-1
  records: the times and offsets, every fresh-output and payload hash, and the
  stop cause. Running the old pipeline,
  `grep 'archive-window/endpoint.json$' | cut -c1-64`, on the real
  `endpoint-call.out` yields the hash plus
  `600 root:root 1 783 /opt/agents-cloud-witness-d03-f5db89f9088d/a`. The
  report contains no secrets, and its links resolve. Merged at `af27152d`.
- **The 15 audited defects are fixed.** Each row of the
  [extraction audit](#extraction-audit) was checked in the code:
  - Remote output is never parsed with `grep`, `cut` or `awk`.
  - Every line must match one of the fixed forms. A `STOP` line, a non-zero
    exit, or a missing or non-final `PAYLOAD_OK <kind>` stops the run.
  - Each value comes from exactly one line, and every hash must be 64
    lowercase hex digits.
  - Every file is checked three ways: the helper's hash, its `sha256sum` line
    and the decoded bytes. Each tool's own reported hash must also match.
  - Every remote call is `bash -s` on stdin, and no command inside the script
    reads that stdin.
  - The helper is single-quoted and contains no `'`. Paths are validated
    against `SAFE_PATH` and double-quoted.
  - `/proc/<pid>/stat` is split at the last `") "`, so field 22 is `rest[19]`.
  - Time is bounded on both sides: 0–240 s locally before dispatch, and 0–270 s
    on the endpoint. The endpoint takes `observed_at` from the staged
    `terminal.json`, whose hash it checks in the same call.
  - Every create is exclusive and does not follow links.
    `renameat2(RENAME_NOREPLACE)` is used for the rename.
  - The archive text equals phase 3 condition 5 byte for byte, including
    `python3 -B`. It is dispatched once per process, behind a guard. The
    `archive-dispatched` file is written before dispatch.
- **No false stop on real data.** Run offline under Python 3.9.6, the driver's
  own gates accept every real input:
  - `gate_lab02`, `gate_endpoint` and `gate_times` accept attempt 1's real
    lab02 raw files, `operator-observation.json` and `endpoint.json`;
  - the tool-summary checks accept attempt 1's real `cp`, `observe`,
    `observation` and collector stdout lines;
  - `gate_plan` accepts the real phase 2b plan, terminal and endpoint.

  The lab02 window payload is about 24 KB. That is well under the QGA argument
  limit, even after JSON and shell escaping.
- **Tests.** Run as
  `python3 -B -m unittest discover -s scripts/lab -p test_witness_d03_phase3_driver.py`
  on macOS Python 3.9.6: 112 tests pass. The regression fixture now uses lines
  1–5 of attempt 1's real `endpoint-call.out` verbatim. Line 6 carried
  `endpoint.json` as base64, so a stand-in replaces it to keep that content out
  of Git.
- **No secrets in the output.** CP and collector stderr stay on lab02, and only
  their sizes are printed. Tool stdout is the tools' summary JSON. Remote
  stderr goes only to the private record directory.

**Fixes made by this review** (commit `fbbb49aa`, merged with PR #370):

1. **Interrupts after dispatch.** Ctrl-C, SIGTERM or SIGHUP after dispatch used
   to end in a traceback, with an exit status that was neither 1 nor 4. It now
   exits 4 with `ARCHIVE_OUTCOME_UNKNOWN`. Before dispatch, it exits 1 with
   `STOP interrupted`.
2. **The local check.** The local helper check appended a synthetic
   `PAYLOAD_OK`. An empty exit-0 helper run would therefore have passed. The
   check now also requires the helper's own `CHECK_OK local`.
3. **New tests** cover:
   - an interrupt before dispatch and after dispatch;
   - a rerun after exit 4: it stops at the lab02 pins (`outdir_not_empty`)
     and never dispatches again;
   - the `CHECK_OK local` requirement.

### Rulings on the behaviour changes

None of these weakens a stop condition or changes what the archive receives.
The archive still reads the same three fixed paths, with the same argv, under
the same session umask.

| Change | Ruling |
| --- | --- |
| Endpoint staging of `terminal.json` and the observer in one call | **Approved.** The order is unchanged: stage, then observe. The staging is still an exclusive 0400 create, re-verified for hash, owner and link count, into an `archive-window/` that must hold only the report copy |
| `SubState=running` and sequence exactly 8249 | **Approved.** Both are strictly stronger. A changed sequence was already a stop |
| Remote time check reads `observed_at` from the staged `terminal.json` | **Approved.** This is the T0 that condition 4 defines. Its bytes are hash-checked in the same helper call, and a lower bound is added. The pinned archive tool still checks −30 to 300 s freshness of both observations itself |
| Attempt-1 directory made read-only (0500/0400) | **Approved.** Modes only. Every hash is re-verified after the change, and the directory is not an archive input |
| Archive keeps the session umask | **Approved.** This is identical to the approved template (`f7c1a372…`) |
| CP and collector stderr kept on lab02, byte counts reported | **Approved.** Strictly less output. A non-zero count is not a stop condition, but the operator must record it in the report |

### Residual limits (accepted, fail closed or procedural)

- **Connection loss.** The archive runs in the SSH session, as the approved
  template did. A lost connection can interrupt it. The driver exits 4, and the
  archive's durable phases govern. Use a stable operator connection.
- **QGA uses a login shell.** The runner runs `bash -lc`. Any profile output
  breaks the grammar and stops the run. `precheck` would show this first, as a
  read-only run.
- **`precheck` does not enforce states.** It prints them, and the operator must
  check them as below. `window` itself enforces every state the archive
  depends on.
- **Any stop after the endpoint call needs a new review.** By then
  `archive-window/` and `archive-window-2/` hold that attempt's files. A retry
  therefore needs restaging that this review does not approve, and that
  includes a stop caused only by timing.

### Retry procedure

Run each step once, in order. Use a new `--record-dir` for each step, and stop
at the first failure.

0. **Pin check.** Confirm both of these:
   - `git show 2d8e2a00f80b0211d00ed589ee7c2bbfe942c22d:scripts/lab/witness_d03_phase3_driver.py | sha256sum`
     prints `301e9820…`;
   - the copy being run has the same hash.

   Record both in the phase 3 report. The driver checks the QGA runner
   (`47478b0b…`), `parent-observe.py`, the manifest and every other pin
   itself.
1. **`precheck`** must exit 0 with `PRECHECK_OK`, and must print exactly these
   states:
   - `STATE lab02 lab02_outdir absent`;
   - `STATE endpoint archive_window attempt1_stale`;
   - `STATE endpoint attempt1 absent`.
2. **`restage --report-copy <phase 2b result.json copy> --lab02-outdir archive-window-2`**
   must exit 0 with `RESTAGE_OK`. If it stops, run `precheck`, record both
   outputs and stop for review. Never rerun `restage`.
3. **`precheck`** must exit 0, and must print exactly these states:
   - `STATE lab02 lab02_outdir empty`;
   - `STATE endpoint archive_window staged`;
   - `STATE endpoint attempt1 preserved`.
4. **`window --lab02-outdir archive-window-2 --phase2b-window <phase 2b window dir>`**,
   started promptly after step 3, under the
   [phase 3 conditions](#phase-3-conditions). Read the result by exit status:
   - **Exit 0** with `ARCHIVE_DONE`: record the full archive stdout as the
     receipt, with every hash the driver printed. Then do the read-only
     post-check and write the phase 3 report. M3 may start only after that
     report.
   - **Exit 1** (`STOP … (archive NOT run)`): change nothing. Record the
     refusal, run `precheck` and stop for review. Do not rerun `window` or
     `restage`, and never edit code or loosen a check in the field.
   - **Exit 4**, or any interrupt or unexpected end after
     `MARK archive_dispatch` or the `archive-dispatched` file: **never rerun.**
     Do not start the service, restore state or generate an identity. Read the
     durable phase under
     `/var/lib/agents-cloud-endpoint-transitions/failed-d03ddde7a37f4c9e528131d0dde59bf1/`
     read-only, and stop for review.
   - **Exit 2** is a usage error, and nothing ran. Correct the arguments
     against this section and repeat the step.

Execution-order step 1 stays open until that report records a successful,
verified archive.

## Status, 17 November 2026 20:15 UTC: phase 3 retry archived

The [phase 3 retry report](../reports/failed-d03-witness-retirement-phase3-retry-2026-11-17.md)
covers this run. It followed the retry procedure above exactly, once:

- **Step 0.** The driver at `2d8e2a00` and the executed copy both hash to
  `301e9820…`. The QGA runner is `47478b0b…`.
- **Steps 1 to 3.** `precheck`, `restage` (`RESTAGE_OK`) and `precheck` each
  printed exactly the required states.
- **Step 4.** `window` exited 0 with `ARCHIVE_DONE`. The archive started about
  6.1 s after the earliest observation.

The receipt says `phase: archived`, sequence 8249, `new_run_id: null` and
`credential_generated: false`. It hashes to `62eeabff…`, and so does the durable
`phase.json`.

The read-only post-check passed:

- the service is stopped;
- the state directory is now `failed-d03ddde7…/old-state`;
- the credential is preserved and byte-equal to `old.credential`;
- no new identity exists.

**Execution-order step 1 is DONE.** Lab02 is released for step 2 (M3). The
original d03 run stays failed (`original_run_passed: false`), and the archive
confers no acceptance. The endpoint unit remains enabled but stopped, and the
archived d03 identity must never restart. See the
[boot-behaviour review](#endpoint-boot-behaviour-after-the-archive-17-november-2026)
below.

## Endpoint boot behaviour after the archive, 17 November 2026

This is a read-only review of the repository source and documents. The reviewer
did not access the endpoint, the lab hosts or the private records. It answers
one question: what does `agents-cloud-network-endpoint.service` do at the next
endpoint boot, given the archived layout?

**The layout after the archive.**

- The unit is `6c5be204…`. It is `enabled` (`WantedBy=multi-user.target`) but
  stopped.
- `/var/lib/ac-net-fixture/state` is absent. It now lives at
  `failed-d03ddde7…/old-state`, inside the root 0700 transitions directory.
- `/var/lib/ac-net-fixture` is `root:ac-net-fixture` 0750.
- There is no `fresh/` directory.
- The d03 credential is still at its run path.

### What happens at boot

The unit has `ExecStart=<release binary> --listen 0.0.0.0:80 --state-dir
/var/lib/ac-net-fixture/state --credential-file <d03 run credential> --run-id
d03ddde7…`. It also has `Restart=on-failure` and `RestartSec=3`. It has no
`StateDirectory=`, `ExecStartPre=`, `StartLimit*` or tmpfiles entry. Its
template is
[`service.unit`](../reports/evidence/hetzner-network-endpoint/service.unit), and
`make_unit` changes only `ExecStart=`.

1. systemd starts the unit as `ac-net-fixture`. `ReadWritePaths=/var/lib/ac-net-fixture`
   still exists, so the namespace setup succeeds.
2. `lab-network-endpoint` calls `labnetwork.NewServer`
   (`internal/labnetwork/server.go`). The run ID is valid. `ReadSecret` succeeds,
   because the d03 credential is still in place.
3. `canonicalPath(StateDirectory)` calls `filepath.EvalSymlinks` on a missing
   path. That fails, and `NewServer` returns `ErrPrivateFile` before any `Lstat`,
   `OpenRoot`, lock or journal access.
4. `main` prints only `lab network endpoint failed; inspect owned configuration
   and journal` and exits 1. `net.Listen` runs only after `NewServer` succeeds,
   so nothing ever listens on port 80.
5. `Restart=on-failure` restarts it 3 s later. Assume systemd's default start
   limit of 10 s and 5 starts, which the unit does not override. Then at most 4
   starts fit in any 10 s window, so the limit is never reached. The unit loops
   indefinitely, failing closed about every 3 s. It shows as `activating
   (auto-restart)`/`failed` with `NRestarts` growing, and it adds a log line
   each time. This assumes the endpoint's `system.conf` has not changed the
   default, which this review could not observe.

**What does not happen.**

- **No recreated state.** The binary never creates its state directory. Only
  root can create entries in the root-owned 0750 parent. No `StateDirectory=` or
  tmpfiles rule would create it either.
- **No new identity.** The binary has no code that generates a run ID or key.
  Only `activate_fresh_failed_witness.py` does that, and only as root after its
  own checks.
- **No stale data served.** No listener opens. The archived journal is in a root
  0700 directory that the service user cannot reach.

**Safety.** On its own, a boot is fail-closed and safe for the archive. Two side
effects matter, though:

- **The post-check baseline is lost.** After a boot, the service is no longer
  `inactive`/`dead` with `NRestarts=0`. Every later read-only check must then
  explain the loop.
- **It races a future fresh activation.** `FailedArchiveHost.stopped()` accepts
  `ActiveState` other than `active` with `MainPID=0`. That includes the gap
  between `auto-restart` attempts. `activate()` then creates the empty 0700
  `ac-net-fixture` state directory *before* it replaces the unit and runs
  `daemon-reload`. If the old d03 unit is looping, a restart in that gap would
  find an empty owned state directory and the d03 credential. It would then
  initialise a fresh journal for the archived run `d03ddde7…` and listen on
  port 80, which **restarts the archived identity**. The following `start` would
  be a no-op, and activation would fail after its 20 s deadline, leaving
  `phase: configured`.

**Options considered.**

- **(a) Leave as is.** Rejected. A boot alone is safe, but an unplanned reboot
  (for example provider maintenance) leaves a loop that a future activation can
  race.
- **(b) Disable the unit.** **Recommended.** `systemctl disable` removes only
  the `multi-user.target.wants` symlink. It leaves the unit bytes (`6c5be204…`),
  `FragmentPath` and the empty `DropInPaths` unchanged, so every existing
  `unit_and_binary` and `runtime()` check still holds. It is reversible with
  `systemctl enable`.
- **Masking: rejected.** The fragment is itself
  `/etc/systemd/system/agents-cloud-network-endpoint.service`, so
  `systemctl mask` fails because that file already exists. Moving the fragment
  or adding a drop-in such as `Restart=no` would break the unit hash and the
  `FragmentPath`/`DropInPaths` checks.
- **(c) A source change.** Not needed now. Any future fresh-activation review
  must, however, require `UnitFileState=disabled` and `SubState=dead` with
  `NRestarts=0` before `activate()`. It must also decide whether the fresh unit
  is enabled after activation, because `activate()` only runs `start`.

<a id="pending-action-disable-the-endpoint-unit-not-executed"></a>

### Action: disable the endpoint unit (executed 17 November 2026)

**Status: executed.** This reviewed action ran once on 17 November 2026 at
20:22:35 UTC, as a separate step. Every precondition and post-check passed. See
the [status record](#status-endpoint-unit-disabled-17-november-2026). The unit is
now `disabled`, so a reboot of the endpoint no longer starts the archived d03
unit. The procedure below is kept as reviewed.

**Preconditions.** Check these read-only, as root over the documented alias
`agents-cloud-network-test`. Stop and change nothing if any of them differs:

- `/etc/machine-id` is `049e085666244635bd3195e5bf230590`;
- `systemctl show agents-cloud-network-endpoint.service -p ActiveState -p
  SubState -p MainPID -p NRestarts -p UnitFileState -p FragmentPath -p
  DropInPaths` prints exactly:
  - `inactive`, `dead`, `0`, `0`, `enabled`;
  - `/etc/systemd/system/agents-cloud-network-endpoint.service`;
  - an empty `DropInPaths`.

  If `NRestarts` is non-zero or the unit is `activating` or `failed`, the
  endpoint has rebooted. Stop for a new review: the loop then needs a reviewed
  `systemctl stop` first;
- the unit file hashes to
  `6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9`, and no
  `.pending` file exists;
- `/var/lib/ac-net-fixture/state` is absent;
- `failed-d03ddde7a37f4c9e528131d0dde59bf1/phase.json` hashes to
  `62eeabffd47cde88b22a89ef334e63325644417ce2d092650a31ac237b4f6f90`, and has no
  `fresh/` child;
- there are exactly 8 transition directories;
- no other transition operation is running.

**Command.** Run it once:

```sh
ssh agents-cloud-network-test 'systemctl disable agents-cloud-network-endpoint.service'
```

Do not add `--now`, `mask`, a drop-in or a unit edit.

**Post-check (read-only).** All of these must hold:

- `UnitFileState=disabled`;
- `/etc/systemd/system/multi-user.target.wants/agents-cloud-network-endpoint.service`
  is absent;
- `ActiveState=inactive`, `SubState=dead`, `MainPID=0` and `NRestarts=0`;
- the unit still hashes to `6c5be204…`, with an empty `DropInPaths`;
- `phase.json` still hashes to `62eeabff…`;
- the state directory is still absent;
- nothing listens on port 80.

Record the result as a status section in this runbook. A later fresh activation
decides, in its own review, whether to enable the new unit.

#### Status: endpoint unit disabled (17 November 2026)

All times are UTC. Every check ran as root over the documented alias
`agents-cloud-network-test`. Only the one command below changed anything.

**Preconditions (read-only, 20:22:32).** All matched:

- machine ID `049e085666244635bd3195e5bf230590`;
- `ActiveState=inactive`, `SubState=dead`, `MainPID=0`, `NRestarts=0`,
  `UnitFileState=enabled`;
- `FragmentPath=/etc/systemd/system/agents-cloud-network-endpoint.service` and an
  empty `DropInPaths`;
- the unit hashes to `6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9`,
  and no `.pending` file exists;
- the `multi-user.target.wants` symlink was present;
- `/var/lib/ac-net-fixture/state` is absent;
- `phase.json` hashes to
  `62eeabffd47cde88b22a89ef334e63325644417ce2d092650a31ac237b4f6f90`, and there is
  no `fresh/` child;
- there are exactly 8 transition directories;
- no transition, witness, activation, archive or endpoint process was running,
  and nothing listened on port 80.

**Command (20:22:35, once).** `systemctl disable agents-cloud-network-endpoint.service`
exited 0. It printed only `Removed
"/etc/systemd/system/multi-user.target.wants/agents-cloud-network-endpoint.service"`.
No `--now`, `mask`, drop-in, unit edit, start, stop or reboot was used.

**Post-check (read-only, 20:22:41).** All held:

- `UnitFileState=disabled`;
- the `multi-user.target.wants` symlink is absent;
- `ActiveState=inactive`, `SubState=dead`, `MainPID=0`, `NRestarts=0`;
- the unit still hashes to `6c5be204…`, with the same `FragmentPath`, an empty
  `DropInPaths` and no `.pending` file;
- `phase.json` still hashes to `62eeabff…`, with no `fresh/` child;
- the state directory is still absent;
- there are still 8 transition directories;
- nothing listens on port 80.

The archive is unchanged and the archived d03 identity stays stopped. A reboot
is now safe for the archive. The fresh-activation preconditions in option (c)
still apply.

# Failed d03 witness retirement: phase 2b evidence and plan

This is phase 2b of the [failed-d03 witness retirement](../runbooks/failed-d03-witness-retirement.md#phase-2b-checklist).
It follows the [phase 1 plan](failed-d03-witness-retirement-plan-2026-11-17.md).

**Outcome:** every checklist step passed on the first attempt. Nothing refused, and no
step was rerun. The planner returned `execution_allowed: false` with
`requires_separate_execution_review: true`.

**Not done:** `archive_network_d03_witness.py` was **not** run. Nothing was retired or
archived on the endpoint, and the witness service was not touched.

**Unchanged:**

- the failed report `8a17711d…`, still root 0644, single-link;
- the typed receipts `ce4c1483…`;
- the consumed journal, which is still at sequence 8249.

**Boundaries kept:**

- Lab02 was not rebooted. Its boot was `d7a1d856…` at every call.
- Lab02 writes were limited to the approved root-only working directory.
- Endpoint writes were limited to one new root-only staging directory.
- Lab01, the parent and unrelated services were not changed.
- No cloud resources were created.

All times are UTC on 17 November 2026.

## Pins and builds

**Script pins at the merge commit.** Integration head `f5db89f9088da59fff0da86a37ba6ffd7018834b`
(merge of PR #358) holds the exact pinned bytes of both glue scripts:

| File | SHA-256 at `f5db89f9` |
| --- | --- |
| `observe_network_d03_absence.py` | `0c6b97455c1a575bffb733e1a1c41352638578f80ee06e49e3b357a090d36442` |
| `observe_network_d03_endpoint.py` | `ccb2e331f85ffee0638ae12102300e50e5232fcc47636c50f9c7f32ebd222d2a` |

The other twelve package files also match the [phase 1 tables](failed-d03-witness-retirement-plan-2026-11-17.md#tool-revisions)
byte for byte.

**CP observer.** `d03-cp-observe` was built from `2a27a7370c1744e2d7f26721f881b85d9f2d70ed`
with `golang:1.27.3` and `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath`.
It was built twice, each time from a fresh module cache. Both builds gave
`ed709d411d0bd710c6ac989b3c78be3b6560721b8409235fb46e4ebd4c8d2b5c`, the reviewed
hash. Only those bytes were staged.

**Package.** The package is the fourteen files from `f5db89f9`.

| Artifact | SHA-256 |
| --- | --- |
| Manifest (`sha256sum` format, 14 lines) | `f0534cd31f7f23b58483b18019b172534c57933d491cee32ab43e2503a7dfca1` |
| Package tar (ustar, root-owned entries) | `6402c42c5686587f8a2b87a22ca790e2d43e8d99818c86fdc2318b374c5de916` |

## Staging (approved writes only)

**Lab02**, through the UUID-pinned QGA path via the LAN parent, boot `d7a1d856…`.

The working directory was created with an exclusive `mkdir`, root 0700:
`/opt/agents-cloud-lab/recovery-a0432516-20261117/private/witness-retirement-f5db89f9088d`.
It is outside every teardown source, anchor and `install_paths_absent` path. It is
also outside `STAGE/bin/`, so its executables are not owned lineages.

Uploads used QGA file writes pinned to the UUID, into that directory only. They were
verified, then renamed in place.

| File | Mode | SHA-256 |
| --- | --- | --- |
| `d03-cp-observe` | 0500 | `ed709d41…` |
| `failed-network-terminal` (validator copy, single-link, from `bin/`) | 0500 | `1c9e9c26793dfca2529a1bc451d4d0634946d04d0593eec55413a994828a03b0` |
| `result.json` (report copy) | 0400 | `8a17711d…` |
| `package.tar` | 0400 | `6402c42c…` |
| `package-manifest.sha256` | 0400 | `f0534cd3…` |
| `pkg/` (14 files) | 0700 directory, 0400 files | `sha256sum -c --strict`: 14 of 14 OK |

The report copy was made without touching the original. Its mode, inode, mtime and
ctime are unchanged, and it is still 0644.

**Typed receipts.** The validator copy ran with `receipts.json` on stdin. It exited 0
with empty stderr. Its stdout went to `typed-receipts.json` (0600), hash
`2f2060bd6c60d8c4db9809e6c4956a6265feb277c9cd8a58b497105eb9d71562`. This is the
CP observer's `--typed-receipts` input. It was made at 19:03, during staging and
before the window. It is a deterministic transform of the unchanged receipts.

**Endpoint**, documented root alias. The staging directory is
`/opt/agents-cloud-witness-d03-f5db89f9088d` (root 0700, exclusive create). It is
outside the service's installation, state (`/var/lib/ac-net-fixture`), transition
(`/var/lib/agents-cloud-endpoint-transitions`) and credential directories.

- `package.tar` is 0400 and hashes to `6402c42c…`.
- `pkg/` is 0700 with 14 files at 0400. `sha256sum -c --strict` against the
  manifest passed 14 of 14.
- `out-window/` is a new, empty root 0700 directory: the private output directory
  from decision (a).

**Pre-staging read-only checks:**

- Endpoint: machine `049e085666244635bd3195e5bf230590`, service active, MainPID
  45134, `NRestarts=0`, seven transition directories and no `failed-d03…` target.
- Lab02: preserved inputs hash correctly, and the DSN file is root 0600. Only its
  metadata was read.

## Rehearsal (outside the window)

`observe` ran read-only on lab02 at 19:03:48. Its output is
`rehearsal-absence-observation-1.json`, hash
`3a5e9f3257abf338e4f21f7fbc1f296759110172c1a489cb7328d71f55c15a8b`. It is not
planning evidence.

| Check | Result |
| --- | --- |
| Walk time | **3.5 s** from `observed_at` to `completed_at`, 151,716 entries, well under 300 s |
| Fields | All eight derived fields `true` |
| Residue | Exactly `/run/agents-cloud-fleet-identity.lock`, `/run/agents-cloud-helper-network.lock` and `/run/netns` |
| Filesystem | `violation_count` 0, `unreadable` empty |
| Anchors | All four `root:root` 0700 |
| Processes | 171 scanned, none flagged. Named PIDs 4268, 19789, 4462 and 17967 absent |
| Cgroups | 45 directories, none owned or VMM-named |
| Namespaces | No netns entries. Links exactly `enp1s0` and `lo` |
| Units | All four `not-found`, `inactive`, `dead`, `MainPID=0`, with no fragment, drop-in or unit path |
| Forwarding | All four sysctls `0`. No nft lines and no appended iptables or ip6tables rules |
| Package | Manifest still verified afterwards, with no `__pycache__` |

**Mount table review** (a residual limit from the PR #358 review):

- No FUSE, network or root-unreadable mount appeared.
- The only autofs mount is `/proc/sys/fs/binfmt_misc`, under the pruned `/proc`.
- One mount covers an ancestor of a teardown source: `/var/lib/agents-cloud`. It is
  the lab data volume (xfs on `/dev/vdb`). It was recorded at lab bring-up in
  `fresh-m0-02` `lab-data-boundary-inspect`, before the d03 installation existed,
  so it is not owned by d03. The sources under it are checked absent on the mounted
  filesystem.
- `/var/lib/agents-cloud/local-object-store` (ext4 on a loop device) is the
  preserved object store, which is not a source.
- `/run/netns` is an empty tmpfs mount and one of the three reviewed residue paths.

## Window

A single driver ran the six steps in order and would have stopped at the first
failure. Every package script ran with `python3 -B` from a package whose manifest
had just been verified:

- lab02 and the endpoint: their staged packages, on Python 3.12.3;
- operator machine: its local copy of the same package, on Python 3.11.15.

| Step | Where | Started | Result |
| --- | --- | --- | --- |
| Parent observation (`parent-observe.py`) | Operator → parent | 19:05:44.890 | Observed at 19:05:45.207 |
| `operator` | Operator | 19:05:45.264 | `preserved_and_absent: true`. The baseline `e0ee8c13…` is preserved, and operator PIDs 48179 and 48189 are absent |
| Stage operator file as 0600 | Lab02 workdir | 19:05:45.424 | Hash re-verified in place, then set to 0600 |
| `d03-cp-observe` | Lab02 | 19:05:46.499 | `accepted: true`. Observed at 19:05:46.507 |
| `observe` | Lab02 | 19:05:46.905 | All fields true, 3 residue paths. Observed at 19:05:46.941 and completed at 19:05:48.027 (1.1 s) |
| `observation` | Lab02 | 19:05:48.047 | `assembled: true` |
| Collector | Lab02 | 19:05:48.106 | `assembled: true` |
| Endpoint observer | Endpoint | 19:05:50.483 | Sequence 8249. Observed at 19:05:50.555 |
| Planner | Operator | 19:05:50.713 | `prepared_only: true`, `execution_allowed: false`. Created at 19:05:50.758 |

**Compliance.** The earliest observation is the parent observation, at 19:05:45.207.
That is the `observed_at` of `observation.json` and `terminal.json`. The latest is the
endpoint observation, at 19:05:50.555.

- All observation times fall within **5.4 s** of each other, against a 300 s limit.
- The planner ran 5.6 s after the earliest observation and 0.2 s after the
  endpoint observation.
- Every remote step started after the operator dispatched it, so the host clocks
  were consistent with the window's order. No observation came near the 30 s
  future-skew allowance.
- Before and after the window, lab02 boot was `d7a1d856…` and both staged packages
  matched their manifests with no bytecode written.
- CP observer, collector and validator stderr were empty.

## Results

**CP observation.** `cp-observation.json` (`5dca2340…`) records this snapshot:

- the transaction was `transaction_read_only = on` with isolation `repeatable read`;
- schema `node_smoke_614ebe8acf34` in database `agents_cloud_test`;
- 0 unreleased machine reservations and 0 unreleased checkpoint reservations;
- exactly two machines, both with desired and observed state `deleted`.

`cp-acceptance.json` (`57bec6ad…`) holds the following. `observation.json` and
`terminal.json` carry the same values.

- cleanup `b712121121c63c64adc965268ac2124e`, with `cleanup_sha256` `d8c153a4…`;
- peer delete `e5d11ca4939d0ce70a07ead7243cdf00`, with `peer_delete_sha256` `8d2cf52e…`;
- `primary_deleted` and `peer_deleted` both true;
- remaining machine and checkpoint holds both 0.

**Absence.** In `observation.json`, all nine `ABSENCE` booleans are `true`. The
other three keys are:

- `observation_sha256` = `b4d68ef7…`, the exact retained raw bytes;
- `installation_plan_sha256` = `beec032c9904fa145dcdfff601106a72795b3f26582989ac5e13163dcd82b735`;
- `controller_qga_pid` = 4268.

The raw observation lists exactly the three reviewed residue paths. The walk scanned
151,722 entries.

**Endpoint.** The observation shows:

- machine `049e0856…` and unit `6c5be204…`;
- binary `a1a5ae8eee3c0b1e9ea2d351286f1f1751ecd7b8587a35033a6c6c8ad3140ade`;
- run `d03ddde7a37f4c9e528131d0dde59bf1`, sequence 8249;
- `journal_authenticated` and `lock_binding_verified` both true;
- state entries exactly `owner.lock` and `state.json`;
- service PID 45134 with start ticks 15902706, the same as phase 1.

The observer also checked the full history: seven pinned directories, four nested
identities and the sequence-1045 archive. It confirmed no `failed-d03…` target
exists, that `/proc/locks` shows a single exclusive FLOCK held by the service PID,
and that a second runtime and journal read was identical.

**Plan.** The plan (`48145917…`) contains:

- `execution_allowed: false` and `requires_separate_execution_review: true`;
- `original_run_passed: false`, 12 of 100 cycles recorded, `new_run_id: null`;
- `credential_generated: false`;
- archive target `/var/lib/agents-cloud-endpoint-transitions/failed-d03ddde7a37f4c9e528131d0dde59bf1`;
- `report_sha256` `8a17711d…`, `terminal_evidence_sha256` `31fb0dd0…`,
  `endpoint_evidence_sha256` `4d9497d6…`;
- an embedded endpoint object equal to the endpoint observation.

## Output hashes

| File | Location | SHA-256 |
| --- | --- | --- |
| `parent-observation.json` | Operator window directory | `7c4f824b6c83175f85bff110147aa7cc7b12ecddf2fb7b87c142f181377c677f` |
| `parent-baseline.json` (copy of `labop-teardown3-parent-after`) | Operator window directory | `e0ee8c13a774435375a7ddc7e192a6782fa7d0a7add13dcc3a29626aca58deed` |
| `operator-observation.json` | Operator, and lab02 workdir (0600) | `6d415e92f7326eaf2ef9c273b7fc120b3f22333035eeb224c6368ab1b3a21921` |
| `cp-window/cp-observation.json` | Lab02 workdir (0400) | `5dca23405ca9284840cd21cae8341aaa6037ee67a7c89a165f14517137145164` |
| `cp-window/cp-acceptance.json` | Lab02 workdir (0400) | `57bec6adb39bbe3dd288d2e95dc2deaa343d115e2cbe686a4b2bcce20acacae2` |
| `absence-observation.json` | Lab02 workdir (0600) | `b4d68ef7b47960fffb06c2f51602d641c5d1dedbe53f1034cb4c0c8ff7d25f3c` |
| `observation.json` | Lab02 workdir (0600) | `005c33a56e5331a89f4956f2adb411e4d82ff1ea09e60fe5917156cae8ed7cbb` |
| `terminal.json` | Lab02 workdir (0400), operator copy (0400) | `31fb0dd06a1f1af8d0b3a84df2cad1c5259944b38ce6ae5d2252580e32ffad5a` |
| `endpoint.json` | Endpoint `out-window/` (0600), operator copy (0400) | `4d9497d616ab7dc7b093904b7b1294d8d437814664be3b8a0f648f455a945493` |
| `plan.json` | Operator window directory (0400) | `481459171fac84695f34032327d8a8ea180ff850f8d99b8e126bdb88aac83037` |
| `rehearsal-absence-observation-1.json` | Lab02 workdir (0600). **Not evidence** | `3a5e9f3257abf338e4f21f7fbc1f296759110172c1a489cb7328d71f55c15a8b` |
| `typed-receipts.json` | Lab02 workdir (0600) | `2f2060bd6c60d8c4db9809e6c4956a6265feb277c9cd8a58b497105eb9d71562` |

**Retention.** The raw files stay in place in the protected lab02 working directory
and the endpoint `out-window/`.

Hash-verified 0400 copies of every lab02 output listed above are kept in the
operator's private run directory, under `labop-witness-2b-window-20261117-1/lab02-raw/`.
The planning inputs and plan sit next to them in that window directory.

**Orchestration payloads.** The operator-side shell and Python that staged files and
sequenced the window only call the pinned tools above. They are private, in
`agents-cloud-tools/witness-d03-phase2b-20261117/`.

| Payload | SHA-256 |
| --- | --- |
| Window driver | `40af75e3c8e87da9f7caca40a80e9c2fd9228417f5503e4643b803840a18ca69` |
| Lab02 window payload, rendered | `55a023784ceefecc04626ba1f8b027e73227b7a92c4abaccf9898c5e4735ccee` |
| Endpoint window payload | `827537c36dc26684b42b0767a6fe302e36c1cd39cc9a6f934e4e2d2cf66e3528` |
| UUID-pinned upload helper | `ac0a0ec24bccdc335388255804a80cce9c8d982bad5249808ae90c1d4df6e234` |
| Rehearsal payload | `64cc206ab577e1a65fcd952fe6cf6b8331d07bbfb67b3369786145892ea9cdc1` |

Lab QGA evidence directories are under `agents-cloud-network-run-d03ddde7/labop-witness-2b-*`.

Nothing private is in Git. This report has no DSN, credential, credential digest,
ticket, journal MAC or manifest content.

## Refusals and deviations

**Refusals:** none. No check was loosened, no code was edited, and no step was
rerun.

**Deviations** for the execution review to accept or reject:

- The validator's typed-receipts output was produced during staging, about 2.5
  minutes before the window, not inside it. It is a pure function of the unchanged
  receipts file, and the collector re-runs the validator inside the window.
- The operator check and the planner ran on the operator machine with Python
  3.11.15. The lab02 and endpoint steps used Python 3.12.3. The scripts support
  Python 3.9 and later.

## What the execution review must verify

1. **Tool bytes.** The observer bytes are `ed709d41…`, reproduced from `2a27a737`.
   The validator copy is `1c9e9c26…`. The fourteen package files match manifest
   `f0534cd3…` on lab02, on the endpoint and on the operator machine.
2. **CP snapshot.** Review the raw `cp-observation.json` (`5dca2340…`):
   - read-only, repeatable read;
   - the cleanup and deletion rows and their statuses;
   - the stored receipts re-hash to `d8c153a4…` and `8d2cf52e…`;
   - both machines are deleted and released, and holds are 0.

   `cp-acceptance.json` must equal `cp_acceptance` in `observation.json` and
   `terminal.json`.
3. **Absence.** Review the raw absence observation (`b4d68ef7…`) against the
   [field mapping](../runbooks/failed-d03-witness-retirement.md#field-mapping).
   Confirm:
   - the three residue paths match the dangling-GID decision;
   - the `/var/lib/agents-cloud` data-volume mount is accepted as baseline;
   - the operator observation (`6d415e92…`) binds parent observation
     `7c4f824b…` to baseline `e0ee8c13…`.
4. **Endpoint.** The endpoint observation (`4d9497d6…`) shows the pinned machine,
   unit and binary, sequence 8249 (minimum 8249), an authenticated journal, a
   verified lock binding, and PID 45134 with start ticks 15902706.
5. **Plan.** The plan (`48145917…`) binds terminal `31fb0dd0…` and endpoint
   `4d9497d6…`, and keeps `execution_allowed: false`.
6. **Deviations.** Accept or reject the two deviations above.
7. **The archival window.** It is a separate and later action. Before
   `archive_network_d03_witness.py`, all of the following must hold:
   - the operator, CP, absence, collector and endpoint observations are taken
     again, all within 300 s of the archive run;
   - lab02 is still on boot `d7a1d856…` with no installation, so step 2 (M3) has
     not started;
   - the endpoint still has PID 45134, sequence 8249 or later, and no `failed-d03…`
     target.

   Then, as root on the endpoint, run `archive_network_d03_witness.py` from the
   staged package with the report copy and the fresh terminal and endpoint inputs, plus
   `--expected-machine-id 049e085666244635bd3195e5bf230590 --expected-unit-sha256 6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9`.
   Today's evidence will be stale by then and cannot be reused. The
   [execution review](../runbooks/failed-d03-witness-retirement.md#execution-review-17-november-2026)
   gives the exact command and stop conditions.
8. **No secrets.** Confirm that no credential bytes or digest, DSN, ticket, journal
   MAC or manifest content appears in any shared record.

## Execution review

The independent execution review **approved** proceeding to phase 3 under fixed
conditions. It verified all eight items above from hash-checked local copies and the
repository, and it accepted both deviations. Its sign-off, the phase 3 conditions
and the exact archive command are in the
[runbook](../runbooks/failed-d03-witness-retirement.md#execution-review-17-november-2026).
This report's plan still says `execution_allowed: false`, and nothing has been archived.

## Blockers

None for this phase. The execution review has approved. Archival is now gated only
on a fresh window that meets its conditions. Retirement must still finish before execution-order step 2 (M3)
reinstalls services on lab02.

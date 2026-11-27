# lab02 M5 payloads

Used only by [the M5 installed transition runbook](../../../docs/runbooks/m5-lab02-installed-transition.md).
This directory holds the read-only observation payloads of gap **G5**, the
minimal candidate payloads of gap **G16** ([below](#minimal-linux-candidate-gap-g16-runbook-b3))
and the release verify payload of gap **G11a** ([below](#release-verify-gap-g11a-runbook-b2)).
The fault (G4) and delivery/handoff (G7) payloads are added by their own PRs and
listed by them.

Every payload is sent once through the UUID-pinned QGA runner, as in the fresh
cycle (`compose <out.sh> <payload> KEY=VALUE…`, then `send <evidence-dir> <out.sh>`).
The operator **prepends** the `KEY=VALUE` lines named in the file's header; the
composed payload is what is sent, and the report records its SHA-256 next to the
file's pin. Each payload:

1. validates every prepended value with a fixed pattern and refuses
   (`refused: …`, exit 2) before anything else runs;
2. checks root, the hostname `agents-cloud-m0-02` and the SMBIOS UUID
   `cb9d447f-5fc1-4e42-9358-4db0d7925d83`;
3. for a database read, selects the product database before printing anything:
   `DB=` names it, otherwise the host must hold exactly one `ac_m3_`/`ac_m5_`
   database (as `observe-terminal.sh` does for `ac_m3_`);
4. reads only. SQL runs in one `REPEATABLE READ READ ONLY` transaction as the
   `postgres` OS user (peer authentication) with `SET LOCAL` timeouts. Files are
   opened without following a final symlink and with size bounds; no file is
   written, no unit is changed (`systemctl show` only);
5. prints no secret: no key, certificate, CSR, ticket, request or retirement key,
   receipt or command body, acceptance grant or process environment. Values are
   IDs, digests, phases, kinds, MiB figures, PIDs, inodes and times, each checked
   against a fixed form (otherwise printed as `invalid`). Output is bounded.

Paths: the root workspace is the installed smoke profile's `workspace`
(`/etc/agents-cloud-services/smoke-profile.json`). The installed helper runs the
persistent fleet, so a machine's checkpoint store, `persistent-checkpoints` and
`persistent-ownership` are in its owner workspace `<workspace>/fleet/<owner>`
(`internal/hostruntime/fleet.go`, `PersistentFleet.manager`); the qualification
captures stay in the root workspace. The node state is `<data_dir>/service-agent`
(bound to `/var/lib/agents-cloud-node` in the node unit): `STATE=` selects
`/var/lib/agents-cloud/m5-desktop-runtime/service-agent` (the M5 installation,
G3) and defaults to `/var/lib/agents-cloud/service-agent` (M3); no other value
is accepted.

| File | Prepend | What it prints | Runbook |
| --- | --- | --- | --- |
| `observe-qualification.sh` | optional `DB=`, optional `CHECKPOINT=<32 hex>`, optional `OWNER=<32 hex>` (only with `CHECKPOINT`; the fleet owner), optional `STATE=` (one of the two node state paths above) | helper retirement policy, resource policy, reserve and capacity; running helper and node executable SHA-256; node `identity.json` qualification progress (allowlisted fields only); every capture/acceptance in `<workspace>/qualification-provenance/` with root/lane helper, resource envelope, lane generation, typed provenance digest, `accepted_at`, `valid_until`, age and remaining seconds; `newest_acceptance`, `pending_at_node`; each readable capture's root and lane preflight digests (`  root_preflight=`, `lane_preflight=`, `preflight_root_equals_lane=`; `none` when the key is absent) and `preflight_digests distinct=<n> newest_accepted_lane=` over the printed captures (REV_S3: W3″ E.4, W4″ H.3, W5″ before I.2); `retention_incomplete lines=<n> shown=<m> last_at= last_prune= last_outcome= last_class= last_consecutive_incomplete= last_non_deferred=` and one `  retention_event n= at= prune= outcome= class= consecutive_incomplete= non_deferred=` line for each of the newest 16, from this boot's helper journal (whole `log.Printf` lines `YYYY/MM/DD HH:MM:SS {"event":"qualification_retention_incomplete",…}`, fixed words and counts only; a completed prune logs nothing, so `last_` is the newest incomplete prune, not the current state, and `non_deferred` leaves out the deferrals that `consecutive_incomplete` counts; `retention_incomplete=unreadable <reason>` otherwise); CP node row, newest 40 qualification rows and pending challenges. The file section prints at most 320 lines (48 accepted captures, the selection and every summary line fit). With `CHECKPOINT`, the E.4 source selection from the one store that holds the checkpoint (`<workspace>/fleet/<owner>/checkpoint-artifacts` on the installed fleet, found as `observe-ownership.sh` does, or the root store), whose manifest must name that owner as `source.disk_owner_operation_id`: `checkpoint_store`, `manifest_owner`, `source_challenge_id`, `source_provenance_sha256`, then `source_preflight=` (the selected capture's lane digest; `none` without a selection). Fail-closed (exit 3, last line `observation=refused …`): an unreadable node identity prints `pending_at_node=unreadable`, never `none`; a selection without one complete, bound store prints `source_selection=refused <reason>` and no `source_` line | D.8, E.3, E.4, F.2, H.2, H.3, I.2 |
| `observe-ownership.sh` | `CHECKPOINT=<32 hex>`, optional `OWNER=<32 hex>` | the store: `owner=<owner> source=prepended` or `source=discovered` (the one fleet owner, or the unowned root store, holding the checkpoint; otherwise only `owner=none` or `owner=ambiguous` and the candidates); `<CHECKPOINT>.ownership.json`: metadata, version, revision, phase, resume, retired attempts or transition proof, file and typed digests, and the record verbatim as `ownership_json=` (F.4's `expected_ownership`) when every value has a fixed form; the manifest's digest, source, boot, resources and sizes; workspace entries (names and metadata only) for the checkpoint and every operation it names, including resume intents and prepared/launched journals | F.1, F.3, F.4, I.2 |
| `observe-runtime.sh` | optional `OPERATION=<32 hex>` | helper/node/network units, main executable SHA-256 and cgroup inodes; the helper's delegated cgroup tree with inodes; jailer and Firecracker processes (UIDs, start ticks, cgroup and inode, `/dev/kvm` descriptors, bounded arguments); every `/dev/kvm` holder; every process in the runtime UID range; fleet entries, and the `persistent-ownership` journals of the root and of every fleet owner workspace, with `persistent_ownership_total` (prepared and launched counts) printed first; with `OPERATION` only, `===RESUME-EVENTS` before the scans: this boot's helper `checkpoint_resume_failure` events and node `helper_call … checkpoint_resume` lines for that operation (fixed-form fields; one line each for the first 32 per unit, stage, class and outcome only as the emitted enums, others `<unlisted>`; journal entries split at `\n` only), for the F.3 clear gate, then a bounded summary of **all** of them: `resume_summary` lines per (bucket, stage, class, probe) and per node outcome with count and first/last time, at most 24 helper and 8 node groups, and `resume_summary_total` (`complete=`, `events=`, `groups=`, `shown=`, `truncated=`); summary values are only the emitted enums, others print as `<unlisted>` | E.4, F.3 (clear gate), G, H.2, J.1, K.3 |
| `observe-holds.sh` | `MACHINE=<32 hex>`, optional `DB=` | machine, machine reservation, checkpoints, checkpoint reservations, cold sources, resume/transition attempts and copy releases, retirements (retry ownership version/revision/phase/attempts) and executions, disposals and executions, transition preparations, policies, attempts (with the launch preparation's `launch_preparation_expires_at` and `canceled`), G18 cancellations (`TRANSITION-CANCELLATIONS`, migration 0068: outcome, `preparation_issued`, `canceled_at`, the incarnation's `transition_canceled_at`), grants, lifecycle and owner observations; `OPEN-HOLDS` for the machine and `NODE-HOLDS` beside `node_capacities`, by the product's admission accounting | E.4, F.5, G, I.4, J.3, K.2, K.3, the `admitted_not_launched` settlement |
| `observe-suspend.sh` | `OWNER=<32 hex>` (the fleet owner, the source operation), `CHECKPOINT=<32 hex>`, `SUSPEND_OP=<32 hex>` (not `OWNER`) | what a suspend cut after `Pause` leaves (W3″ E.4 stop, draft #784), from files and `/proc` only; paths from REV_S3 `3cadf7d1`, W = `<workspace>/fleet/<OWNER>` and the workspace the G3 one (`m5_lab02_install.py:100,125,127`) and the smoke profile's: `suspend_intent present= size= mode= uid= checkpoint_matches= start_op_matches= issued_at=` (W/`persistent-checkpoints/<SUSPEND_OP>.suspend-intent.json`, `persistent_checkpoint_manager.go:54,175`; only `checkpoint_id`, `source.start_operation_id` and `issued_at` are parsed, the IDs print only as yes/no, no other field); `suspend_receipt present=` (`<SUSPEND_OP>.suspended.json`, `persistent_checkpoint_manager.go:58`; lstat only); `capture_dir present= entries=<name:size,…>` (W/`checkpoint-captures/<CHECKPOINT>`, `checkpoint_backend_linux.go:136-147`; at most 16 names, `none` when empty); `jail_snapshot memory_bytes= state_bytes=` (W/`persistent-disks/<OWNER>/jails/firecracker/<OWNER>/root/checkpoint-<CHECKPOINT>-{memory,state}.bin`, `persistent_linux.go:129,200-201`, `checkpoint_backend_linux.go:169-176`; lstat only, `absent` when missing); `vmm_paused pid= vcpu_threads= utime_stime_delta=` (the one `firecracker` process, found by `/proc/<pid>/status` as `observe-runtime.sh` does, in cgroup `/system.slice/agents-cloud-helper.service/persistent/<OWNER>` with `--id <OWNER>`, `cgroup.go:3,6`, `persistent_linux.go:127`; utime+stime of its `fc_vcpu N` threads over two reads of `/proc/<pid>/task/*/stat` 5 s apart, `0` when paused, `threads_changed` when the vCPU threads differ, `pid_changed` when after the second read that PID is no longer the same session Firecracker by start ticks, name, cgroup and `--id`); `artifact_store ck_present= ownership_present=` (W/`checkpoint-artifacts/<CHECKPOINT>` and its `.ownership.json`, `persistent_checkpoint_manager.go:166`, `internal/checkpoint/store.go:392,397`). Expected on the diagnosis: intent present, no receipt, capture directory present and empty, `memory_bytes=536870912`, delta `0`, `ck_present=no`. Directories are opened without following a symlink, each relative to its verified parent; the helper's own directories must be root-owned and not group- or other-writable, the intent and receipt root-owned `0600` regular files of at most 65536 bytes (`journal.go:153`). A missing path prints `present=no`/`absent`; an unsafe one `present=unsafe reason=<why>` and exit 3 (`observation=refused …`), as does a workspace that is not the G3 one. Never opens a socket (`api.socket`, `vsock.sock`), never reads the receipt, the snapshot files or any other content, writes nothing | E.4 (W3″ stop, before the re-freeze decision) |
| `disk-survey.sh` | nothing | where lab02's disk space goes (M5-H11 sizing): every real filesystem (`df` bytes/human/inodes, tmpfs apart), ext/xfs/vfat mounts with options, `lsblk -b` (name, size, type, filesystem, serial, mount points), loop devices and backing files, swap; per XFS mount `xfs_info`, project-quota state and report (IDs and blocks); journal disk usage; `du -x` of the root filesystem's top-level directories and bounded `du -x --max-depth` (≤ 3) of `/var/lib`, the data XFS, `/opt`, `/srv`, `/home`, `/root`, `/var/log`, `/var/cache`, `/tmp`, `/var/tmp`, `/usr`, `/boot`, Docker/containerd/PostgreSQL/snapd when present; allocated and apparent totals of the data XFS and `/opt/agents-cloud-lab`; every recovery anchor (mode, owner, totals, depth-2 `du`); every `*.dump` below `/opt/agents-cloud-lab` and the anchors; every file over 256 MiB on every real filesystem, `/` included (size, allocated blocks, path). Sizes, modes and paths only: no file content, no write, no quota or mount change. Lowered priority (`renice 19`, `ionice` idle), a 1,200 s whole-survey budget, each `du`/`find` under `timeout -k 10` of at most 300 s, and `budget_exhausted=` lines for whatever the budget skips | [sizing report](../../../docs/reports/m5-lab02-disk-sizing-2026-11-19.md), before M5-H11 |

## Minimal Linux candidate (gap G16, runbook B.3)

M5-H3 chose the minimal Linux profile. These payloads build and verify, in W1,
one minimal candidate from release A's guest agent with the unchanged
`build-linux-rootfs.sh` in `--network-rebind` mode (the restricted-network
checkpoint needs the guest's `network-rebind-v1` capability). They follow the
fresh-cycle desktop builder payloads (C.3–C.5) and the rules above, except that
the stage and build payloads change lab02 (each refuses a rerun).

| File | Prepend | Kind | What it does |
| --- | --- | --- | --- |
| `minimal-stage.sh` | `REL`, `DAY` | mutating, refuses a rerun | creates `/opt/agents-cloud-lab/linux-build-$REL-$DAY` (root `0700`) for the five builder inputs |
| `minimal-admission.sh` | `REL`, `DAY`, `AGENT_SHA` | mutating (build stage only), idempotent | copies release A's `bin/guest-agent` into the stage; checks the six files and their pins, the 19 November teardown receipt, no M3/M5 installation path or unit, no builder unit, the builder's tools, host pins, keyring, base directory, 12 GiB free and 4 GiB available memory; `ADMISSION_OK` |
| `minimal-build.sh` | `REL`, `DAY`, `AGENT_SHA` | mutating, refuses a rerun (`build.started`) | runs `build-linux-rootfs.sh "$S/guest-agent" --network-rebind` once; `builder_exit=` |
| `minimal-verify.sh` | `CANDIDATE`, `AGENT_SHA` | read-only | candidate checks (sums, agent, the builder's copies of its pinned inputs and BusyBox and the manifest's `inputs` equal to the pins, no cache staging or provenance, sizes, exact manifest, rebind unit and profile, file stream, no preview, the guest commands G8 needs, base and snapshot signatures) and the pins for the G3 pin PR; `CANDIDATE_OK` |

Tests: `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_minimal.py`
(no network, no root; runs the payloads on the fresh-cycle relocated root with
fakes for `debugfs`, `gpgv` and the builder, and runs the runbook's E.2a guest
memory gate as printed).

## Observation payload tests

Tests: `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_observe.py`
(no network, no root, no database). Under `/bin/bash` 3.2 they check every
refusal before the host check, then run each payload past the host check on a
relocated temporary root (lab02's identity files, a fake `/proc`, cgroup tree,
service configuration, node state and workspace) with fakes for `id`,
`systemctl` and `runuser`, so every later refusal, the database selection, the
SQL shape, the allowlisted output and the secret exclusions are exercised.
`observe-suspend.sh` gets the common refusal, host and read-only tests there and
its own in `test_m5_lab02_observe_suspend.py` (same harness and command, `-p
test_m5_lab02_observe_suspend.py`): every field, the refusal of symlinks, wrong
kind, owner or mode, `present=no` for missing paths, a real 5 s vCPU sample, and a
before/after snapshot of the whole relocated tree with listening `api.socket` and
`vsock.sock` that must never see a connection. Pins
are in the runbook's [pin table](../../../docs/runbooks/m5-lab02-installed-transition.md#pins-of-the-committed-m5-files).

`disk-survey.sh` has its own tests:
`/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_disk_survey.py`.
They check the text (read-only commands only, every `du`/`find` one-filesystem,
time-bounded within one survey budget and depth-bounded, lowered priority, no
here-document, every section bounded), the host refusals before any command,
and then run it on a relocated temporary root with fakes for `id`, `df`,
`findmnt`, `lsblk`, `losetup`, `swapon`, `xfs_info`, `xfs_quota`, `journalctl`,
`stat`, `renice`, `ionice`, `timeout`, `du` and `find` (the `du` and
`find` fakes walk the tree as GNU `du`/`find` do for the payload's flags and
refuse any other flag), comparing the whole tree before and after.

## Release verify (gap G11a, runbook B.2)

`release-verify.sh` is fresh-cycle C.2's `scripts/lab/m3_lab02_fresh/release-verify.sh`
with the release version as a composed input. The fresh-cycle payload derives
`v0.0.0-lab+m3.$REL` itself and so refuses an M5 release; it is unchanged. The
stage is the same `/opt/agents-cloud-lab/release-m3-$REL-$DAY` (fresh-cycle
`release-stage.sh`), whose `extracted/` the G3 tool, `minimal-admission.sh` and
`handoff-stage.sh` read. Tests: `scripts/lab/test_m5_lab02_release_verify.py`.

| File | Prepend | Kind | What it does |
| --- | --- | --- | --- |
| `release-verify.sh` | `REL`, `DAY`, `VER` (`v0.0.0-lab+m5.$REL` or `v0.0.0-lab+m3.$REL`), `ARCHIVE_SHA`, `MANIFEST_SHA`, `SIG_SHA`, `COMPANION_SHA`, `KEY_SHA` | mutating (stage only); refuses a rerun once `extracted/` exists | checks the six uploads (nothing else, single-link regular files) and their hashes, including the pinned `verify-bootstrap.py`; the independent bootstrap verifies the companion without running it; refuses `v0.0.0-lab+other` and the other profile tag's version; only then the companion's `release verify` and `release extract`. Installs nothing; the stage holds only the public key |
